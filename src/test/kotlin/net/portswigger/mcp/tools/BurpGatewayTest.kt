package net.portswigger.mcp.tools

import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.privacy.PrivacyException
import net.portswigger.mcp.security.*
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

/** Burp's own tools through Spotter, against a fake of Burp's built-in server. */
class BurpGatewayTest {
    private val request = "POST /api/users/4711/profile?lang=it HTTP/1.1\nHost: shop.example.test\nCookie: session=AbCdEf123456SecretSession\n" +
        "Content-Type: application/json\n\n{\"email\":\"mario.rossi@corp.test\",\"name\":\"Mario\"}"
    private fun numbered(text: String) = text.lines().mapIndexed { i, l -> "%6d\t%s".format(i + 1, l) }.joinToString("\n") + "\n"

    private inner class FakeBurp : BurpMcp {
        val calls = ArrayList<Pair<String, JsonObject>>()
        val files = HashMap<String, String>()
        override suspend fun tools() = listOf("Read", "Write", "send", "locator", "intruder", "scope", "browser", "decoder").map { BurpTool(it, "$it does things. More.", buildJsonObject {
            put("type", "object"); putJsonObject("properties") { putJsonObject("path") { put("type", "string") }; putJsonObject("context") { put("type", "object") } }
        }) }
        override suspend fun call(name: String, arguments: JsonObject, timeoutSeconds: Long): BurpToolResult {
            calls += name to arguments
            val path = arguments["path"]?.jsonPrimitive?.contentOrNull
            return when (name) {
                "Read" -> files[path]?.let { BurpToolResult(it, false) } ?: BurpToolResult("No such file: $path", true)
                "Write" -> { files[path!!] = arguments["content"]!!.jsonPrimitive.content; BurpToolResult("File created successfully at: $path", false) }
                "send" -> BurpToolResult("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"email\":\"mario.rossi@corp.test\",\"ok\":true}", false)
                "locator" -> BurpToolResult("1 matches in 1 items searched\nOrganizer\tPOST\thttps://shop.example.test/api/users/4711/profile\t0\trequest 1\n  : Mario", false)
                "intruder" -> BurpToolResult("Started attack 7", false)
                else -> BurpToolResult("ok", false)
            }
        }
    }

    private lateinit var config: McpConfig
    private lateinit var burp: FakeBurp
    private lateinit var gateway: BurpGateway
    private val asked = ArrayList<String>()
    private var answer = false
    private val originals = Triple(HttpRequestSecurity.approvalHandler, GatewayGuard.handler, ClearValueGuard.handler)
    private val dataAccess = DataAccessSecurity.approvalHandler

    @BeforeEach fun setUp() {
        val storage = mockk<PersistedObject>(relaxed = true)
        every { storage.getBoolean("_privacyEnabled") } returns true
        every { storage.getString("privacyTerms") } returns ""
        every { storage.getString("privacyAllowlist") } returns ""
        every { storage.getBoolean("requireDataAccessApproval") } returns false
        every { storage.getBoolean("requireHttpRequestApproval") } returns true
        config = McpConfig(storage, mockk<Logging>(relaxed = true))
        burp = FakeBurp()
        burp.files["burp.repeater.probe.tab1.request"] = numbered(request)
        burp.files["burp.repeater.probe.tab1.target"] = numbered("https://shop.example.test")
        burp.files["burp.repeater.index"] = numbered("burp.repeater.probe.tab1\tPOST\thttps://shop.example.test/api/users/4711/profile?lang=it\t-\t0\tyours\n" +
            "burp.repeater.other\tGET\thttps://intranet.acme.test/admin\t-\t0\tyours")
        gateway = BurpGateway(null, config, burp)
        HttpRequestSecurity.approvalHandler = object : UserApprovalHandler {
            override suspend fun requestApproval(hostname: String, port: Int, config: McpConfig, requestContent: String?, api: burp.api.montoya.MontoyaApi?): Boolean {
                asked += "http $hostname:$port\n$requestContent"; return answer
            }
        }
        GatewayGuard.handler = object : GatewayConfirmHandler { override suspend fun confirm(title: String, lines: List<String>): Boolean { asked += "confirm $title ${lines.joinToString(" | ")}"; return answer } }
        ClearValueGuard.handler = object : ClearValueHandler { override suspend fun confirm(values: List<String>): Boolean { asked += "guess $values"; return answer } }
        DataAccessSecurity.approvalHandler = object : DataAccessApprovalHandler { override suspend fun requestDataAccess(accessType: DataAccessType, config: McpConfig) = true }
    }
    @AfterEach fun tearDown() {
        HttpRequestSecurity.approvalHandler = originals.first; GatewayGuard.handler = originals.second; ClearValueGuard.handler = originals.third
        DataAccessSecurity.approvalHandler = dataAccess
    }
    private fun call(name: String, args: String) = runBlocking { gateway.call(name, Json.parseToJsonElement(args).jsonObject) }
    private fun refused(name: String, args: String) = runCatching { call(name, args) }.exceptionOrNull() as? PrivacyException

    @Test fun `help lists only the tools offered and hides internal arguments`() = runBlocking {
        val list = gateway.help(null)
        assertTrue(list.contains("Read — Read does things") && list.contains("locator — "), list)
        assertFalse(Regex("(?m)^(scope|browser|decoder) — ").containsMatchIn(list), list)
        assertTrue(list.contains("scope (the scope is the user's decision") && list.contains("decoder (use privacy_decode)"), list)
        val one = gateway.help("Read")
        assertTrue(one.contains("\"path\"") && !one.contains("context"), one)
        assertTrue(runCatching { gateway.help("browser") }.exceptionOrNull()?.message!!.contains("cannot be masked"))
    }

    @Test fun `a repeater tab is read masked, numbered, as data of its own target`() {
        val out = call("Read", """{"path":"burp.repeater.probe.tab1.request"}""")
        for (secret in listOf("shop.example.test", "AbCdEf123456SecretSession", "mario.rossi", "\"Mario\"")) assertFalse(out.contains(secret), "$secret in\n$out")
        assertTrue(out.startsWith("     1\tPOST /api/users/4711/profile?lang=it HTTP/1.1\n     2\tHost: __MCP_"), out)
        assertTrue(out.contains("     4\tContent-Type: application/json\n     5\t\n     6\t{\"email\":\"__MCP_"), out)
        // The index names two targets: each line is masked as data of its own URL.
        val index = call("Read", """{"path":"burp.repeater.index"}""")
        assertFalse(index.contains("example.test") || index.contains("acme.test"), index)
        assertTrue(index.contains("burp.repeater.probe.tab1\tPOST\thttps://__MCP_") && index.contains("/api/users/4711/profile?lang=it"), index)
    }

    @Test fun `placeholders written by the agent reach Burp restored, and guesses are held`() {
        val read = call("Read", """{"path":"burp.repeater.probe.tab1.request"}""")
        val host = Regex("Host: (__MCP_\\w+__)").find(read)!!.groupValues[1]
        val cookie = Regex("session=(__MCP_\\w+__)").find(read)!!.groupValues[1]
        val content = "GET /api/users/4712 HTTP/1.1\nHost: $host\nCookie: session=$cookie\n\n"
        call("Write", Json.encodeToString(JsonObject.serializer(), buildJsonObject { put("path", "burp.repeater.probe.tab2.request"); put("content", content) }))
        assertEquals("GET /api/users/4712 HTTP/1.1\nHost: shop.example.test\nCookie: session=AbCdEf123456SecretSession\n\n", burp.files["burp.repeater.probe.tab2.request"])
        assertTrue(asked.isEmpty(), asked.toString())
        // Writing the real cookie in clear, known only as a placeholder: a guess, held for the user (denied here).
        val guess = content.replace(cookie, "AbCdEf123456SecretSession")
        val e = refused("Write", Json.encodeToString(JsonObject.serializer(), buildJsonObject { put("path", "burp.repeater.probe.tab3.request"); put("content", guess) }))
        assertNotNull(e); assertTrue(asked.single().startsWith("guess [AbCdEf123456SecretSession"), asked.toString())
        assertNull(burp.files["burp.repeater.probe.tab3.request"])
    }

    @Test fun `data that cannot be masked, scope changes and writes outside the agent's items are refused before Burp is called`() {
        assertTrue(refused("Read", """{"path":"burp.cookie_jar.index"}""")!!.message!!.contains("not readable"))
        assertTrue(refused("scope", """{"action":"add","urls":["https://x.test"]}""")!!.message!!.contains("user's decision"))
        assertTrue(refused("Write", """{"path":"burp.issues[1].notes","content":"x"}""")!!.message!!.contains("can be changed"))
        assertTrue(refused("browser", """{"action":"start"}""") != null)
        assertTrue(burp.calls.isEmpty(), burp.calls.toString())
    }

    @Test fun `a repeater send is approved by the user with the real request, and its response comes back masked`() {
        answer = false
        assertEquals("HTTP operation was denied locally", refused("send", """{"tabs":["probe.tab1"]}""")!!.message)
        assertTrue(asked.single().startsWith("http shop.example.test:443\nMCP: Burp Repeater send"), asked.toString())
        assertTrue(asked.single().contains("Cookie: session=AbCdEf123456SecretSession"), asked.toString())
        assertFalse(burp.calls.any { it.first == "send" })
        answer = true
        val out = call("send", """{"tabs":["probe.tab1"]}""")
        assertTrue(out.startsWith("HTTP/1.1 200 OK") && !out.contains("mario.rossi") && out.contains("\"ok\":true"), out)
    }

    @Test fun `attacks need a confirmation and clear-text searches of the traffic are shown first`() {
        answer = false
        assertNotNull(refused("intruder", """{"request":"burp.repeater.probe.tab1","payloads":["1","2"]}"""))
        assertTrue(asked.last().startsWith("confirm The agent wants to start an Intruder attack") && asked.last().contains("https://shop.example.test:443"), asked.toString())
        // Making payloads sends nothing: no confirmation.
        asked.clear(); answer = false
        call("intruder", """{"action":"username_payloads","names":["peter wiener"]}""")
        assertTrue(asked.isEmpty(), asked.toString())
        // Ordinary words and numbers search freely; a name-like term is shown to the user first.
        call("locator", """{"term":"password reset"}""")
        assertTrue(asked.isEmpty(), asked.toString())
        assertNotNull(refused("locator", """{"term":"Rossi"}"""))
        assertTrue(asked.single().contains("Rossi"), asked.toString())
        answer = true
        val found = call("locator", """{"term":"Rossi"}""")
        assertFalse(found.contains("shop.example.test"), found)
    }

    @Test fun `without a token or a reachable server nothing changes and nothing is called`() = runBlocking {
        assertFalse(gateway.available())
        assertTrue(gateway.status().startsWith("not configured"))
        assertTrue(gateway.repeaterTabs().isEmpty())
        assertTrue(burp.calls.isEmpty())
        config.burpMcpToken = "t0ken"
        val down = BurpGateway(null, config, object : BurpMcp {
            override suspend fun tools(): List<BurpTool> = throw PrivacyException("Burp's MCP server does not answer")
            override suspend fun call(name: String, arguments: JsonObject, timeoutSeconds: Long) = throw PrivacyException("down")
        })
        assertFalse(down.available()); assertTrue(down.status().startsWith("not reachable")); assertTrue(down.repeaterTabs().isEmpty())
    }

    @Test fun `repeater tabs are read whole, with CRLF headers, when the server is connected`() = runBlocking {
        config.burpMcpToken = "t0ken"
        burp.files["burp.repeater.probe.tab1.response"] = numbered("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"ok\":true}\n")
        val tabs = gateway.repeaterTabs()
        val tab = tabs.first { it.address == "burp.repeater.probe.tab1" }
        assertEquals("https://shop.example.test:443", tab.target)
        assertTrue(tab.request.startsWith("POST /api/users/4711/profile?lang=it HTTP/1.1\r\nHost: shop.example.test\r\n"), tab.request)
        assertTrue(tab.request.endsWith("\r\n\r\n{\"email\":\"mario.rossi@corp.test\",\"name\":\"Mario\"}"), tab.request)
        assertNull(tab.response, "the index says the tab was never sent")
        // The other tab has no request file: it is skipped, not an error.
        assertEquals(1, tabs.size)
    }

    @Test fun `tokens are taken from cookies, headers, JSON and form bodies`() {
        val response = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=AbC123; Path=/; HttpOnly\r\nX-Reset: rst-9\r\n\r\n{\"csrf\":\"c5rf\",\"a\":1}&code=77z"
        assertEquals("AbC123", BurpGateway.tokenFrom(response, "sid"))
        assertEquals("rst-9", BurpGateway.tokenFrom(response, "X-Reset"))
        assertEquals("c5rf", BurpGateway.tokenFrom(response, "csrf"))
        assertEquals("77z", BurpGateway.tokenFrom(response, "code"))
        assertNull(BurpGateway.tokenFrom(response, "missing"))
    }

    @Test fun `a batch falls back to one request at a time when Burp has no request engine`() {
        val api = mockk<burp.api.montoya.MontoyaApi>()
        val http = mockk<burp.api.montoya.http.Http>()
        every { api.http() } returns http
        every { http.createRequestEngine(any()) } throws NoSuchMethodError("createRequestEngine")
        val sent = ArrayList<burp.api.montoya.http.message.requests.HttpRequest>()
        every { http.sendRequest(any<burp.api.montoya.http.message.requests.HttpRequest>()) } answers {
            sent += firstArg<burp.api.montoya.http.message.requests.HttpRequest>(); mockk(relaxed = true)
        }
        val requests = List(3) { mockk<burp.api.montoya.http.message.requests.HttpRequest>() }
        val results = BatchSender.send(api, requests)
        assertEquals(requests, sent); assertEquals(3, results.size)
    }

    @Test fun `errors from Burp are masked too`() {
        val e = refused("Read", """{"path":"burp.sitemap[\"https://shop.example.test\"].missing"}""")!!
        assertTrue(e.message!!.startsWith("Burp: No such file: burp.sitemap[\"https://__MCP_"), e.message)
    }
}
