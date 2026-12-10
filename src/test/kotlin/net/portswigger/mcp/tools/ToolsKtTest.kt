// Modified by the Spotter fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.TaskExecutionEngine
import burp.api.montoya.collaborator.*
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.core.ByteArray
import burp.api.montoya.http.Http
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpProtocol
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import burp.api.montoya.proxy.Proxy
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import burp.api.montoya.utilities.Base64Utils
import burp.api.montoya.utilities.RandomUtils
import burp.api.montoya.utilities.URLUtils
import burp.api.montoya.utilities.Utilities
import io.mockk.*
import java.net.InetAddress
import java.time.ZonedDateTime
import java.util.Optional
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import net.portswigger.mcp.KtorServerManager
import net.portswigger.mcp.ServerState
import net.portswigger.mcp.TestSseMcpClient
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.schema.HttpRequestResponse
import net.portswigger.mcp.schema.toSerializableForm
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import java.net.ServerSocket
import javax.swing.JTextArea

class ToolsKtTest {
    
    private val client = TestSseMcpClient()
    private val api = mockk<MontoyaApi>(relaxed = true)
    private val serverManager = KtorServerManager(api)
    private val testPort = findAvailablePort()
    private var serverStarted = false
    private val config: McpConfig
    private val mockHeaders = mutableListOf<HttpHeader>()
    private val capturedRequest = slot<HttpRequest>()
    private var privacyMode = false
    private var privacyAllowlist = ""

    init {
        val persistedObject = mockk<PersistedObject>().apply {
            every { getBoolean("enabled") } returns true
            every { getBoolean("configEditingTooling") } returns true
            every { getBoolean("requireHttpRequestApproval") } returns false
            every { getBoolean("requireDataAccessApproval") } returns false
            every { getBoolean("_alwaysAllowHttpHistory") } returns false
            every { getBoolean("_alwaysAllowWebSocketHistory") } returns false
            every { getBoolean("_alwaysAllowOrganizer") } returns false
            every { getBoolean("_privacyEnabled") } answers { privacyMode }
            every { getString("host") } returns "127.0.0.1"
            every { getString("_autoApproveTargets") } returns ""
            every { getString("privacyTerms") } returns ""
            every { getString("privacyAllowlist") } answers { privacyAllowlist }
            every { getInteger("port") } returns testPort
            every { setBoolean(any(), any()) } returns Unit
            every { setString(any(), any()) } returns Unit
            every { setInteger(any(), any()) } returns Unit
            every { setBoolean("_privacyEnabled", any()) } answers { privacyMode = secondArg() }
        }
        val mockLogging = mockk<Logging>().apply {
            every { logToError(any<String>()) } returns Unit
            every { logToOutput(any<String>()) } returns Unit
        }

        config = McpConfig(persistedObject, mockLogging)
        
        mockkStatic(HttpHeader::class)
        mockkStatic(burp.api.montoya.http.HttpService::class)
        mockkStatic(HttpRequest::class)
    }

    private fun CallToolResult?.expectTextContent(
        expected: String? = null,
    ): String {
        assertNotNull(this, "Tool result cannot be null")
        val result = this!!

        val content = result.content
        assertNotNull(content, "Tool result content cannot be null")

        val nonNullContent = content
        assertEquals(1, nonNullContent.size, "Expected exactly one content element")

        val textContent = nonNullContent.firstOrNull() as? TextContent
        assertNotNull(textContent, "Expected content to be TextContent")

        val text = textContent!!.text
        assertNotNull(text, "Text content cannot be null")

        if (expected != null) {
            assertEquals(expected, text, "Text content doesn't match expected value")
        }

        return text!!
    }

    private fun setupHttpHeaderMocks() {
        every { HttpHeader.httpHeader(any<String>(), any<String>()) } answers {
            val name = firstArg<String>()
            val value = secondArg<String>()
            mockk<HttpHeader>().also {
                every { it.name() } returns name
                every { it.value() } returns value
                mockHeaders.add(it)
            }
        }

        every { burp.api.montoya.http.HttpService.httpService(any(), any(), any()) } answers {
            val host = firstArg<String>()
            val port = secondArg<Int>()
            val secure = thirdArg<Boolean>()
            mockk<burp.api.montoya.http.HttpService>().also {
                every { it.host() } returns host
                every { it.port() } returns port
                every { it.secure() } returns secure
            }
        }
    }
    
    @BeforeEach
    fun setup() {
        setupHttpHeaderMocks()

        serverManager.start(config) { state ->
            if (state is ServerState.Running) serverStarted = true
        }

        runBlocking {
            var attempts = 0
            while (!serverStarted && attempts < 30) {
                delay(100)
                attempts++
            }
            if (!serverStarted) throw IllegalStateException("Server failed to start after timeout")

            client.connectToServer("http://127.0.0.1:${testPort}")
            assertNotNull(client.ping(), "Ping should return a result")
        }
    }

    private fun findAvailablePort() = ServerSocket(0).use { it.localPort }

    @AfterEach
    fun tearDown() {
        runBlocking { if (client.isConnected()) client.close() }
        serverManager.stop {}
    }

    @Nested
    inner class NativePrivacyTests {
        private fun history(): Triple<HttpRequest, ProxyHttpRequestResponse, String> {
            val request=mockk<HttpRequest>(); val item=mockk<ProxyHttpRequestResponse>(); val proxy=mockk<Proxy>()
            val response=mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            val body="{\"memo\":\"canary later secret\",\"q\":\"hello\"}"
            val raw="POST /api HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer canary-token\r\nContent-Type: application/json\r\nContent-Length: ${body.toByteArray().size}\r\n\r\n$body"
            every { api.proxy() } returns proxy; every { proxy.history() } returns listOf(item)
            every { item.id() } returns 123; every { item.finalRequest() } returns request
            every { request.isInScope } returns true; every { request.method() } returns "POST"
            every { request.url() } returns "https://example.test/api"; every { request.toString() } returns raw
            every { item.response() } returns response; every { response.statusCode() } returns 200
            every { response.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"password\":\"canary later secret\",\"result\":\"ok\"}"
            return Triple(request,item,raw)
        }
        private suspend fun reference(): String {
            val listed=client.callTool("privacy_list_http_history",mapOf("offset" to 0,"count" to 1)).expectTextContent()
            assertFalse(listed.contains("example.test")); assertFalse(listed.contains("canary"))
            return rowsOf(listed)[0][0]
        }
        /** Compact listing rows: reference method status type host path. */
        private fun rowsOf(text: String): List<List<String>> {
            assertTrue(text.startsWith("["), text)
            return text.lines().drop(1).filter { it.isNotBlank() && !it.startsWith(" ") && !it.startsWith("reference ") }.map { it.split(' ') }
        }
        @Test fun `history rows carry the masked host and the allowlist applies without invalidating references`() = runBlocking {
            config.privacyEnabled=true
            val (source,_,raw)=history()
            every { source.toString() } returns raw.replace("{\"memo\"", "{\"orderId\":\"ORD-7\",\"memo\"")
            suspend fun document(ref: String): String {
                val receipt=Json.parseToJsonElement(client.callTool("privacy_prepare_http_exchange",mapOf("reference" to ref)).expectTextContent()).jsonObject
                val page=client.callTool("privacy_read_document",mapOf("document" to receipt.getValue("requestDocument").jsonPrimitive.content)).expectTextContent()
                return net.portswigger.mcp.privacy.pageContent(page)
            }
            val listed=client.callTool("privacy_list_http_history",mapOf("offset" to 0,"count" to 1)).expectTextContent()
            assertFalse(listed.contains("example.test"))
            val row=rowsOf(listed)[0]
            val host=row[4]
            val ref=row[0]
            assertEquals(listOf("POST","200","json","/api"), listOf(row[1],row[2],row[3],row[5]))
            assertTrue(Regex("__MCP_[0-9a-f]{8}_HOST_[0-9a-f]{12}__").matches(host), host)
            val before=document(ref)
            assertTrue(before.contains("Host: $host"), before); assertFalse(before.contains("ORD-7"))
            privacyAllowlist="key:orderId"
            val after=document(ref)
            assertTrue(after.contains("\"orderId\":\"ORD-7\""), after); assertFalse(after.contains("canary"))
            assertTrue(after.contains("Host: $host"))
            assertEquals(host, rowsOf(client.callTool("privacy_list_http_history",mapOf("offset" to 0,"count" to 1)).expectTextContent())[0][4])
            privacyAllowlist=""
            verify(exactly=0) { api.http() }
        }
        private fun entry(id: Int, method: String, path: String, status: Int?, type: String?, body: String = ""): ProxyHttpRequestResponse {
            val request=mockk<HttpRequest>(); val item=mockk<ProxyHttpRequestResponse>()
            every { item.id() } returns id; every { item.finalRequest() } returns request
            every { request.isInScope } returns true; every { request.method() } returns method; every { request.path() } returns path
            every { request.url() } returns "https://example.test$path"; every { request.toString() } returns "$method $path HTTP/1.1\r\nHost: example.test\r\n\r\n"
            if (status == null) every { item.response() } returns null else {
                val response=mockk<burp.api.montoya.http.message.responses.HttpResponse>()
                every { item.response() } returns response; every { response.statusCode() } returns status.toShort()
                every { response.toString() } returns "HTTP/1.1 $status X\r\n" + (type?.let { "Content-Type: $it\r\n" } ?: "") + "\r\n$body"
            }
            return item
        }
        private fun proxyHistory(items: List<ProxyHttpRequestResponse>) {
            val proxy=mockk<Proxy>(); every { api.proxy() } returns proxy; every { proxy.history() } returns items
        }
        @Test fun `history filters by method status type path and masked content without exposing originals`() = runBlocking {
            config.privacyEnabled=true
            proxyHistory(listOf(
                entry(1,"GET","/api/users/profile",200,"application/json; charset=utf-8","{\"title\":\"needle-ok\",\"result\":\"fine\"}"),
                entry(2,"POST","/api/login",401,"application/json","{\"password\":\"Sup3rSecret-Value\"}"),
                entry(3,"GET","/static/app.js",200,"text/javascript","var a=1;"),
                entry(4,"CONNECT","example.test:443",null,null),
                entry(5,"GET","/admin",null,null)))
            suspend fun list(args: Map<String,Any>) = client.callTool("privacy_list_http_history",args).expectTextContent()
            fun paths(text: String) = rowsOf(text).map { it[5] }
            val all=list(mapOf("count" to 50))
            assertTrue(all.startsWith("[proxy: 4 rows; items 0-5 of 5; end]\nreference method status type host path\n"), all)
            assertEquals(listOf("/api/users/profile","/api/login","/static/app.js","/admin"), paths(all))
            assertEquals(listOf("json","json","script","none"), rowsOf(all).map { it[3] })
            assertEquals(listOf("200","401","200","-"), rowsOf(all).map { it[2] })
            assertEquals(listOf("/api/login"), paths(list(mapOf("method" to "post"))))
            assertEquals(listOf("/api/login","/admin"), paths(list(mapOf("method" to "POST,GET","status" to "4xx,none"))))
            assertEquals(listOf("/api/users/profile","/static/app.js"), paths(list(mapOf("status" to "200-299"))))
            assertEquals(listOf("/static/app.js"), paths(list(mapOf("type" to "script"))))
            assertEquals(listOf("/api/users/profile","/api/login"), paths(list(mapOf("pathRegex" to "^/api/"))))
            assertEquals(listOf("/admin"), paths(list(mapOf("pathContains" to "ADMIN"))))
            val found=list(mapOf("contentContains" to "NEEDLE-ok"))
            assertEquals(listOf("/api/users/profile"), paths(found))
            assertTrue(found.contains("\n  match (response): ") && found.contains("needle-ok"), found)
            // The original secret is masked, so searching for it finds nothing (no oracle); its placeholder can be searched.
            val secret=list(mapOf("contentContains" to "Sup3rSecret-Value"))
            assertTrue(secret.startsWith("[proxy: 0 rows;"), secret); assertFalse(secret.contains("Sup3rSecret"))
            assertEquals(listOf("/api/login"), paths(list(mapOf("contentContains" to "\"password\":\"__MCP_"))))
            // Any method token can be filtered (TRACE, invented verbs); CONNECT is not a request.
            assertEquals(emptyList<String>(), paths(list(mapOf("method" to "TRACE"))))
            for (bad in listOf(mapOf("method" to "CONNECT"), mapOf("method" to "G3T"), mapOf("status" to "2x"), mapOf("type" to "pdf"), mapOf("pathRegex" to "(["), mapOf("contentContains" to "x")))
                assertTrue(client.callTool("privacy_list_http_history",bad)?.isError==true, bad.toString())
            verify(exactly=0) { api.http() }
        }
        @Test fun `history paging uses source positions and content search reports the scan limit`() = runBlocking {
            config.privacyEnabled=true
            proxyHistory((1..105).map { entry(it,"GET","/page/item",200,"text/html","<p>nothing here</p>") })
            val first=client.callTool("privacy_list_http_history",mapOf("count" to 2)).expectTextContent()
            assertTrue(first.startsWith("[proxy: 2 rows; items 0-2 of 105; next offset=2]"), first)
            val second=client.callTool("privacy_list_http_history",mapOf("count" to 2,"offset" to 2)).expectTextContent()
            assertTrue(second.startsWith("[proxy: 2 rows; items 2-4 of 105; next offset=4]"), second)
            assertTrue(rowsOf(first).map { it[0] }.intersect(rowsOf(second).map { it[0] }.toSet()).isEmpty())
            val limited=client.callTool("privacy_list_http_history",mapOf("contentContains" to "absent-text")).expectTextContent()
            assertEquals("[proxy: 0 rows; items 0-100 of 105; scan limit reached; next offset=100]\n", limited)
            assertEquals("[proxy: 0 rows; items 100-105 of 105; end]\n", client.callTool("privacy_list_http_history",mapOf("contentContains" to "absent-text","offset" to 100)).expectTextContent())
            assertTrue(client.callTool("privacy_list_http_history",mapOf("offset" to 106))?.isError==true)
        }
        @Test fun `site map rows are masked and filter by masked host and method`() = runBlocking {
            config.privacyEnabled=true
            fun site(host: String, method: String, path: String): burp.api.montoya.http.message.HttpRequestResponse {
                val request=mockk<HttpRequest>(); val pair=mockk<burp.api.montoya.http.message.HttpRequestResponse>()
                every { pair.request() } returns request; every { pair.response() } returns null
                every { request.isInScope } returns true; every { request.method() } returns method; every { request.path() } returns path
                every { request.url() } returns "https://$host$path"; every { request.toString() } returns "$method $path HTTP/1.1\r\nHost: $host\r\n\r\n"
                every { request.headers() } returns emptyList(); every { request.httpService() } returns null
                return pair
            }
            val siteMap=mockk<burp.api.montoya.sitemap.SiteMap>(); every { api.siteMap() } returns siteMap
            every { siteMap.requestResponses() } returns listOf(site("one.example","GET","/a"),site("two.example","POST","/b"),site("one.example","POST","/c"))
            val all=client.callTool("privacy_list_site_map",emptyMap()).expectTextContent()
            assertFalse(all.contains("one.example")); assertFalse(all.contains("two.example"))
            val rows=rowsOf(all)
            assertEquals(listOf("/a","/b","/c"), rows.map { it[5] })
            val one=rows[0][4]
            assertEquals(one, rows[2][4]); assertNotEquals(one, rows[1][4])
            assertEquals(listOf("/a","/c"), rowsOf(client.callTool("privacy_list_site_map",mapOf("host" to one)).expectTextContent()).map { it[5] })
            assertEquals(listOf("/c"), rowsOf(client.callTool("privacy_list_site_map",mapOf("host" to "https://$one/","method" to "POST")).expectTextContent()).map { it[5] })
            // A guessed real host is never compared with the real authority.
            assertTrue(client.callTool("privacy_list_site_map",mapOf("host" to "one.example")).expectTextContent().startsWith("[site map: 0 rows;"))
            verify(exactly=0) { api.http() }
        }
        @Test fun `a catastrophic path regex fails fast`() {
            // Without the read budget this takes seconds on 27 characters and grows exponentially.
            val filter=RowFilter(null,null,null,null,"(.*a){12}b",null)
            assertThrows(net.portswigger.mcp.privacy.PrivacyException::class.java) { filter.path("/" + "a".repeat(60)) }
            assertTrue(RowFilter(null,null,null,null,"^/a+$",null).path("/" + "a".repeat(60)))
        }
        @Test fun `scope is optional for reading and can still filter`() = runBlocking {
            config.privacyEnabled=true
            val (source,_,_)=history()
            every { source.isInScope } returns false
            val ref=reference()
            assertTrue(client.callTool("privacy_prepare_http_exchange",mapOf("reference" to ref))?.isError!=true)
            assertEquals("[proxy: 0 rows; items 0-1 of 1; end]\n",client.callTool("privacy_list_http_history",mapOf("inScopeOnly" to true)).expectTextContent())
            verify(exactly=0) { api.http() }
        }
        @Test fun `Organizer and captured tool evidence are masked and origin references do not collide`() = runBlocking {
            config.privacyEnabled=true
            val (source,item,_)=history()
            val organizer=mockk<burp.api.montoya.organizer.Organizer>()
            val entry=mockk<burp.api.montoya.organizer.OrganizerItem>()
            every { api.organizer() } returns organizer
            every { organizer.items() } returns listOf(entry)
            every { entry.id() } returns 123
            every { entry.request() } returns source
            every { entry.response() } returns item.response()
            val refs=mutableSetOf(reference())
            for (kind in listOf("organizer","repeater","intruder","scanner","selected")) {
                if(kind!="organizer") config.privateTraffic.add(kind,source,item.response())
                val listed=client.callTool("privacy_list_http_history",mapOf("source" to kind)).expectTextContent()
                assertFalse(listed.contains("canary"));assertFalse(listed.contains("example.test"))
                val ref=rowsOf(listed).first()[0]
                assertTrue(refs.add(ref))
                val receipt=Json.parseToJsonElement(client.callTool("privacy_prepare_http_exchange",mapOf("reference" to ref)).expectTextContent()).jsonObject
                val document=receipt.getValue("requestDocument").jsonPrimitive.content
                val content=client.callTool("privacy_read_document",mapOf("document" to document)).expectTextContent()
                assertFalse(content.contains("canary"));assertFalse(content.contains("example.test"));assertTrue(content.contains("hello"))
            }
            verify(exactly=0) { api.http() }
        }
        @Test fun `restored requests can be staged in Repeater Intruder and Organizer without network traffic`() = runBlocking {
            config.privacyEnabled=true
            val (source,item,_)=history();val ref=reference()
            every { source.headers() } returns emptyList()
            every { item.response() } returns null
            every { api.repeater().sendToRepeater(source,any()) } returns Unit
            every { api.intruder().sendToIntruder(source,any()) } returns Unit
            every { api.organizer().sendToOrganizer(source) } returns Unit
            for(kind in listOf("repeater","intruder","organizer")) {
                client.callTool("privacy_send_to_tool",mapOf("reference" to ref,"destination" to kind)).expectTextContent("Request staged locally")
            }
            assertTrue(config.activity.snapshot().none { it.tool == "local_http_authorization" })
            verify(exactly=1) { api.repeater().sendToRepeater(source,any()) }
            verify(exactly=1) { api.intruder().sendToIntruder(source,any()) }
            verify(exactly=1) { api.organizer().sendToOrganizer(source) }
            verify(exactly=0) { api.http() }
        }
        @Test fun `Scanner audits and issue details remain private through MCP`() = runBlocking {
            config.privacyEnabled=true
            val (source,item,_)=history()
            every { source.headers() } returns emptyList()
            every { source.isInScope } returns false
            every { api.burpSuite().version().edition() } returns BurpSuiteEdition.PROFESSIONAL
            client.close();serverManager.stop {};serverStarted=false
            serverManager.start(config) { state -> if(state is ServerState.Running) serverStarted=true }
            repeat(30) { if(!serverStarted) delay(100) }
            assertTrue(serverStarted);client.connectToServer("http://127.0.0.1:$testPort")
            val audit=mockk<burp.api.montoya.scanner.audit.Audit>(relaxed=true)
            every { api.scanner().startAudit(any<burp.api.montoya.scanner.AuditConfiguration>()) } returns audit
            every { audit.requestCount() } returns 7
            val issue=mockk<burp.api.montoya.scanner.audit.issues.AuditIssue>()
            every { issue.name() } returns "Exposure on example.test"
            every { issue.baseUrl() } returns "https://example.test/api"
            every { issue.detail() } returns "Contact person@example.test"
            every { issue.remediation() } returns "Require authentication"
            every { issue.severity() } returns burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.HIGH
            every { issue.confidence() } returns burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.CERTAIN
            val evidence=mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            every { evidence.request() } returns source;every { evidence.response() } returns item.response()
            every { issue.requestResponses() } returns listOf(evidence)
            every { api.siteMap().issues() } returns listOf(issue)
            mockkStatic(burp.api.montoya.scanner.AuditConfiguration::class)
            every { burp.api.montoya.scanner.AuditConfiguration.auditConfiguration(any<burp.api.montoya.scanner.BuiltInAuditConfiguration>()) } returns mockk()
            try {
                val ref=reference()
                val started=Json.parseToJsonElement(client.callTool("privacy_start_audit",mapOf("reference" to ref,"mode" to "passive")).expectTextContent()).jsonObject
                val id=started.getValue("id").jsonPrimitive.content
                val status=client.callTool("privacy_audit_status",mapOf("id" to id)).expectTextContent()
                assertFalse(status.contains("example.test"));assertTrue(status.contains("7"))
                verify(exactly=1) { audit.addRequest(source) }
                val listed=client.callTool("privacy_list_issues",emptyMap()).expectTextContent()
                assertFalse(listed.contains("example.test"));assertFalse(listed.contains("person"))
                val issueRef=Json.parseToJsonElement(listed).jsonArray.first().jsonObject.getValue("reference").jsonPrimitive.content
                val details=Json.parseToJsonElement(client.callTool("privacy_prepare_issue",mapOf("reference" to issueRef)).expectTextContent()).jsonObject
                val masked=client.callTool("privacy_read_document",mapOf("document" to details.getValue("document").jsonPrimitive.content)).expectTextContent()
                assertFalse(masked.contains("example.test"));assertFalse(masked.contains("person@"));assertTrue(masked.contains("authentication"))
                val pair=Json.parseToJsonElement(client.callTool("privacy_prepare_issue",mapOf("reference" to issueRef,"evidenceIndex" to 0)).expectTextContent()).jsonObject
                assertTrue(pair.containsKey("reference"));assertTrue(pair.containsKey("exchange"))
                client.callTool("privacy_stop_audit",mapOf("id" to id)).expectTextContent("Managed audit deleted")
                verify(exactly=1) { audit.delete() }
            } finally { unmockkStatic(burp.api.montoya.scanner.AuditConfiguration::class) }
        }
        @Test fun `clipboard reference is directly readable through MCP without knowing the mapping`() = runBlocking {
            config.privacyEnabled=true
            val (source,item,_)=history()
            val exported=net.portswigger.mcp.privacy.PrivateSharing.create(config,source,item.response())
            val ref=net.portswigger.mcp.privacy.SharedCopy(exported).reference
            val receipt=Json.parseToJsonElement(client.callTool("privacy_prepare_http_exchange",mapOf("reference" to ref)).expectTextContent()).jsonObject
            val doc=receipt.getValue("requestDocument").jsonPrimitive.content
            val content=client.callTool("privacy_read_document",mapOf("document" to doc)).expectTextContent()
            assertFalse(content.contains("canary"));assertFalse(content.contains("example.test"));assertTrue(content.contains("hello"))
            verify(exactly=0) { api.http() }
        }
        @Test fun `privacy mode blocks old typed and named raw tools through MCP`() = runBlocking {
            config.privacyEnabled=true
            val suite = api.burpSuite()
            for ((name,args) in listOf("output_user_options" to emptyMap<String,Any>(),"get_proxy_http_history" to mapOf("offset" to 0,"count" to 1))) {
                val result=client.callTool(name,args);assertTrue(result?.isError==true)
            }
            verify(exactly=0) { api.proxy() }; verify(exactly=0) { suite.exportUserOptionsAsJson() }
        }
        @Test fun `MCP exchange stays readable restores values and saves evidence locally`() = runBlocking {
            config.privacyEnabled=true
            val (source,_,raw)=history();val ref=reference()
            val receipt=Json.parseToJsonElement(client.callTool("privacy_prepare_http_exchange",mapOf("reference" to ref)).expectTextContent()).jsonObject
            val masked=net.portswigger.mcp.privacy.pageContent(client.callTool("privacy_read_document",mapOf("document" to receipt.getValue("requestDocument").jsonPrimitive.content,"offset" to 0,"length" to 16000)).expectTextContent())
            assertFalse(masked.contains("canary"));assertFalse(masked.contains("example.test"));assertTrue(masked.contains("hello"))
            val service=mockk<burp.api.montoya.http.HttpService>();every { source.httpService() } returns service
            val sent=mockk<HttpRequest>(); var captured=""
            every { HttpRequest.httpRequest(service,any<String>()) } answers { captured=secondArg();sent }
            every { sent.url() } returns "https://example.test/api";every { sent.toString() } answers { captured }
            val host=mockk<HttpHeader>();every { host.name() } returns "Host";every { host.value() } returns "example.test"
            every { sent.headers() } returns listOf(host);every { sent.hasHeader("Content-Length") } returns true
            val bytes=mockk<ByteArray>();every { sent.body() } returns bytes
            every { bytes.length() } answers { captured.substringAfter("\r\n\r\n").toByteArray().size }
            every { sent.withUpdatedHeader("Content-Length",any<String>()) } answers {
                captured=captured.replace(Regex("Content-Length: [0-9]+"),"Content-Length: ${secondArg<String>()}");sent
            }
            val scope=mockk<burp.api.montoya.scope.Scope>();every { api.scope() } returns scope;every { scope.isInScope(any()) } returns true
            val http=mockk<Http>();every { api.http() } returns http
            val exchange=mockk<burp.api.montoya.http.message.HttpRequestResponse>();every { http.sendRequest(sent) } returns exchange
            val response=mockk<burp.api.montoya.http.message.responses.HttpResponse>();every { exchange.response() } returns response
            every { response.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"email\":\"newperson@customer.test\",\"result\":\"denied\"}"
            mockkStatic(burp.api.montoya.core.Annotations::class)
            val annotation=mockk<burp.api.montoya.core.Annotations>()
            every { burp.api.montoya.core.Annotations.annotations(any<String>()) } returns annotation
            every { exchange.withAnnotations(annotation) } returns exchange
            val organizer=mockk<burp.api.montoya.organizer.Organizer>(relaxed=true);every { api.organizer() } returns organizer
            try {
                val result=client.callTool("privacy_send_http_request",mapOf("reference" to ref,"message" to masked.replace("hello","héllo{{7*7}}"))).expectTextContent()
                val modified=raw.replace("hello","héllo{{7*7}}")
                assertEquals(modified.replace(Regex("Content-Length: [0-9]+"),"Content-Length: ${modified.substringAfter("\r\n\r\n").toByteArray().size}"),captured)
                val document=Json.parseToJsonElement(result).jsonObject.getValue("responseDocument").jsonPrimitive.content
                val responsePage=client.callTool("privacy_read_document",mapOf("document" to document,"offset" to 0,"length" to 16000)).expectTextContent()
                assertFalse(responsePage.contains("newperson"));assertTrue(responsePage.contains("denied"))
                verify(exactly=1) { organizer.sendToOrganizer(exchange) }
            } finally {unmockkStatic(burp.api.montoya.core.Annotations::class)}
        }
        @Test fun `a masked value written in clear is held for the user before any network access`() = runBlocking {
            config.privacyEnabled=true
            val (source,_,_)=history();val ref=reference()
            val receipt=Json.parseToJsonElement(client.callTool("privacy_prepare_http_exchange",mapOf("reference" to ref)).expectTextContent()).jsonObject
            val masked=net.portswigger.mcp.privacy.pageContent(client.callTool("privacy_read_document",mapOf("document" to receipt.getValue("requestDocument").jsonPrimitive.content,"offset" to 0,"length" to 16000)).expectTextContent())
            val service=mockk<burp.api.montoya.http.HttpService>();every { source.httpService() } returns service
            val sent=mockk<HttpRequest>(); var captured=""
            every { HttpRequest.httpRequest(service,any<String>()) } answers { captured=secondArg();sent }
            every { sent.url() } returns "https://example.test/api";every { sent.toString() } answers { captured }
            val host=mockk<HttpHeader>();every { host.name() } returns "Host";every { host.value() } returns "example.test"
            every { sent.headers() } returns listOf(host);every { sent.hasHeader("Content-Length") } returns true
            val bytes=mockk<ByteArray>();every { sent.body() } returns bytes
            every { bytes.length() } answers { captured.substringAfter("\r\n\r\n").toByteArray().size }
            every { sent.withUpdatedHeader("Content-Length",any<String>()) } returns sent
            val scope=mockk<burp.api.montoya.scope.Scope>();every { api.scope() } returns scope;every { scope.isInScope(any()) } returns true
            every { api.organizer() } returns mockk(relaxed=true)
            val original=net.portswigger.mcp.security.ClearValueGuard.handler; val asked=ArrayList<List<String>>()
            net.portswigger.mcp.security.ClearValueGuard.handler=object: net.portswigger.mcp.security.ClearValueHandler {
                override suspend fun confirm(values: List<String>): Boolean { asked+=values; return false }
            }
            try {
                // The client guesses the secret it only knows as a placeholder: the user is asked, a denial sends nothing.
                assertTrue(client.callTool("privacy_send_http_request",mapOf("reference" to ref,"message" to masked.replace("hello","canary later secret")))?.isError==true)
                assertEquals(listOf(listOf("canary later secret")),asked)
                verify(exactly=0) { api.http() }
            } finally { net.portswigger.mcp.security.ClearValueGuard.handler=original }
        }
        @Test fun `the access matrix does not replay state-changing requests unless asked`() = runBlocking {
            config.privacyEnabled=true
            history();val ref=reference()
            val text=client.callTool("privacy_access_matrix",mapOf("references" to listOf(ref))).expectTextContent()
            assertTrue(text.startsWith("[access matrix of "),text)
            assertTrue(text.contains("0 requests × 1 identity, 0 sent, 0 leads, 1 skipped"),text)
            assertTrue(text.contains("| $ref | POST | /api | 200 "),text);assertTrue(text.contains("| skip:unsafe |"),text)
            assertFalse(text.contains("example.test"));assertFalse(text.contains("canary"))
            assertTrue(client.callTool("privacy_access_matrix",mapOf("references" to listOf(ref),"anonymous" to false))?.isError==true)
            assertTrue(client.callTool("privacy_access_matrix",mapOf("references" to listOf(ref,ref)))?.isError==true)
            verify(exactly=0) { api.http() }
        }
        @Test fun `changed evidence and unknown aliases fail before network access`() = runBlocking {
            config.privacyEnabled=true
            val (source,_,raw)=history();val ref=reference()
            every { source.toString() } returns raw + "changed"
            assertTrue(client.callTool("privacy_send_http_request",mapOf("reference" to ref,"message" to "GET / HTTP/1.1\r\n\r\n"))?.isError==true)
            every { source.toString() } returns raw
            assertTrue(client.callTool("privacy_send_http_request",mapOf("reference" to ref,"message" to "GET / HTTP/1.1\r\nHost: __MCP_PRIVATE_unknown__\r\n\r\n"))?.isError==true)
            verify(exactly=0) { api.http() }
        }
    }

    @Nested
    inner class HttpToolsTests {
        @Test
        fun `organizer tool records approved exchange and returns response only`() {
            val scope = mockk<burp.api.montoya.scope.Scope>()
            val http = mockk<Http>()
            val request = mockk<HttpRequest>()
            val exchange = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            val response = mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            val annotations = mockk<burp.api.montoya.core.Annotations>()
            val organizer = mockk<burp.api.montoya.organizer.Organizer>(relaxed = true)
            mockkStatic(burp.api.montoya.core.Annotations::class)
            every { api.scope() } returns scope
            every { scope.isInScope("https://example.test/path") } returns true
            every { HttpRequest.http2Request(any(), any(), any<String>()) } returns request
            every { request.toString() } returns "request"
            every { api.http() } returns http
            every { http.sendRequest(request, HttpMode.HTTP_2) } returns exchange
            every { exchange.response() } returns response
            every { response.statusCode() } returns 200
            every { response.bodyToString() } returns "test response"
            every { burp.api.montoya.core.Annotations.annotations("evidence") } returns annotations
            every { exchange.withAnnotations(annotations) } returns exchange
            every { api.organizer() } returns organizer
            runBlocking {
                val result = client.callTool("send_scoped_http2_to_organizer", mapOf(
                    "url" to "https://example.test/path", "method" to "POST", "headers" to emptyMap<String, String>(), "body" to "{}", "notes" to "evidence"
                )).expectTextContent()
                assertEquals("test response", Json.parseToJsonElement(result).jsonObject.getValue("body").jsonPrimitive.content)
                verify(exactly = 1) { organizer.sendToOrganizer(exchange) }
            }
            unmockkStatic(burp.api.montoya.core.Annotations::class)
        }

        @Test
        fun `organizer tool rejects out of scope without sending`() {
            val scope = mockk<burp.api.montoya.scope.Scope>()
            every { api.scope() } returns scope
            every { scope.isInScope(any()) } returns false
            runBlocking {
                val result = client.callTool("send_scoped_http2_to_organizer", mapOf(
                    "url" to "https://example.test/path", "method" to "POST", "headers" to emptyMap<String, String>(), "body" to "{}", "notes" to "evidence"
                ))
                assertTrue(result?.isError == true)
                verify(exactly = 0) { api.http() }
                verify(exactly = 0) { api.organizer() }
            }
        }

        @Test
        fun `scoped HTTP tool returns structured response for an allowed URL`() {
            val scope = mockk<burp.api.montoya.scope.Scope>()
            val http = mockk<Http>()
            val request = mockk<HttpRequest>()
            val exchange = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            val response = mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            every { api.scope() } returns scope
            every { scope.isInScope("https://example.test/path") } returns true
            every { HttpRequest.http2Request(any(), any(), any<String>()) } returns request
            every { request.toString() } returns "request"
            every { api.http() } returns http
            every { http.sendRequest(request, HttpMode.HTTP_2) } returns exchange
            every { exchange.response() } returns response
            every { response.statusCode() } returns 200
            every { response.bodyToString() } returns "{\"reply\":\"ok\"}"
            runBlocking {
                val result = client.callTool("send_scoped_http2_request", mapOf(
                    "url" to "https://example.test/path", "method" to "POST", "headers" to emptyMap<String, String>(), "body" to "{}"
                )).expectTextContent()
                val json = Json.parseToJsonElement(result).jsonObject
                assertEquals("200", json.getValue("status").jsonPrimitive.content)
                assertEquals("{\"reply\":\"ok\"}", json.getValue("body").jsonPrimitive.content)
            }
        }
        @Test
        fun `scoped HTTP tool rejects out of scope before sending`() {
            val scope = mockk<burp.api.montoya.scope.Scope>()
            every { api.scope() } returns scope
            every { scope.isInScope(any()) } returns false
            runBlocking {
                val result = client.callTool("send_scoped_http2_request", mapOf(
                    "url" to "https://example.test/path", "method" to "POST", "headers" to emptyMap<String, String>(), "body" to "{}"
                ))
                assertTrue(result?.isError == true)
                verify(exactly = 0) { api.http() }
            }
        }
        @Test
        fun `http1 line endings should be normalized`() {
            val httpService = mockk<Http>()
            val httpResponse = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            val contentSlot = slot<String>()

            every { HttpRequest.httpRequest(any(), capture(contentSlot)) } answers {
                val content = secondArg<String>()
                mockk<HttpRequest>().also {
                    every { it.toString() } returns content
                }
            }
            every { api.http() } returns httpService
            every { httpResponse.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nResponse body"
            every { httpService.sendRequest(capture(capturedRequest)) } returns httpResponse

            runBlocking {
                val result = client.callTool(
                    "send_http1_request", mapOf(
                        "content" to "GET /foo HTTP/1.1\nHost: example.com\n\n",
                        "targetHostname" to "example.com",
                        "targetPort" to 80,
                        "usesHttps" to false
                    )
                )

                delay(100)
                val text = result.expectTextContent()
                assertFalse(text.contains("Error"), 
                    "Expected success response but got error: $text")
            }

            verify(exactly = 1) { httpService.sendRequest(any<HttpRequest>()) }
            assertEquals("GET /foo HTTP/1.1\r\nHost: example.com\r\n\r\n", capturedRequest.captured.toString(), "Request body should match")
        }

        @Test
        fun `http1 request should handle no response`() {
            val httpService = mockk<Http>()
            val contentSlot = slot<String>()

            every { HttpRequest.httpRequest(any(), capture(contentSlot)) } answers {
                val content = secondArg<String>()
                mockk<HttpRequest>().also {
                    every { it.toString() } returns content
                }
            }
            every { api.http() } returns httpService
            every { httpService.sendRequest(any()) } returns null

            runBlocking {
                val result = client.callTool(
                    "send_http1_request", mapOf(
                        "content" to "GET /foo HTTP/1.1\r\nHost: example.com\r\n\r\n",
                        "targetHostname" to "example.com",
                        "targetPort" to 80,
                        "usesHttps" to false
                    )
                )

                delay(100)
                result.expectTextContent("<no response>")
            }
        }

        @Test
        fun `http2 request should be formatted properly`() {
            val httpService = mockk<Http>()
            val httpResponse = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            val httpRequest = mockk<HttpRequest>()
            val requestSlot = slot<HttpRequest>()
            val headersSlot = slot<List<HttpHeader>>()
            val bodySlot = slot<String>()

            every { HttpRequest.http2Request(any(), capture(headersSlot), capture(bodySlot)) } returns httpRequest
            every { httpResponse.toString() } returns "HTTP/2 200 OK\r\nContent-Type: text/plain\r\n\r\nResponse body"
            every { api.http() } returns httpService
            every { httpService.sendRequest(capture(requestSlot), HttpMode.HTTP_2) } returns httpResponse

            val pseudoHeaders = mapOf(
                "authority" to "example.com", "scheme" to "https", "method" to "GET", ":path" to "/test"
            )
            val headers = mapOf(
                "User-Agent" to "Test Agent", "Accept" to "*/*"
            )
            val requestBody = "Test body"

            runBlocking {
                val result = client.callTool(
                    "send_http2_request", mapOf(
                        "pseudoHeaders" to Json.encodeToJsonElement(pseudoHeaders),
                        "headers" to Json.encodeToJsonElement(headers),
                        "requestBody" to requestBody,
                        "targetHostname" to "example.com",
                        "targetPort" to 443,
                        "usesHttps" to true
                    )
                )

                delay(100)
                val text = result.expectTextContent()
                assertFalse(text.contains("Error"), 
                    "Expected success response but got error: $text")
            }

            verify(exactly = 1) { HttpRequest.http2Request(any(), any(), any<String>()) }
            
            assertEquals("Test body", bodySlot.captured, "Request body should match")
            
            val pseudoHeaderList = headersSlot.captured.filter { it.name().startsWith(":") }
            val normalHeaderList = headersSlot.captured.filter { !it.name().startsWith(":") }
            
            assertTrue(pseudoHeaderList.any { it.name() == ":scheme" && it.value() == "https" })
            assertTrue(pseudoHeaderList.any { it.name() == ":method" && it.value() == "GET" })
            assertTrue(pseudoHeaderList.any { it.name() == ":path" && it.value() == "/test" })
            assertTrue(pseudoHeaderList.any { it.name() == ":authority" && it.value() == "example.com" })
            
            assertTrue(normalHeaderList.any { it.name() == "user-agent" && it.value() == "Test Agent" })
            assertTrue(normalHeaderList.any { it.name() == "accept" && it.value() == "*/*" })
        }
        
        @Test
        fun `http2 request should handle null response`() {
            val httpService = mockk<Http>()
            val httpRequest = mockk<HttpRequest>()

            every { HttpRequest.http2Request(any(), any(), any<String>()) } returns httpRequest
            every { api.http() } returns httpService
            every { httpService.sendRequest(any(), HttpMode.HTTP_2) } returns null

            val pseudoHeaders = mapOf("method" to "GET", "path" to "/test")
            val headers = mapOf("User-Agent" to "Test Agent")

            runBlocking {
                val result = client.callTool(
                    "send_http2_request", mapOf(
                        "pseudoHeaders" to Json.encodeToJsonElement(pseudoHeaders),
                        "headers" to Json.encodeToJsonElement(headers),
                        "requestBody" to "",
                        "targetHostname" to "example.com",
                        "targetPort" to 443,
                        "usesHttps" to true
                    )
                )

                delay(100)
                result.expectTextContent("<no response>")
            }
        }
        
        @Test
        fun `http2 pseudo headers should be ordered correctly`() {
            val httpService = mockk<Http>()
            val httpResponse = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            val httpRequest = mockk<HttpRequest>()
            val headersSlot = slot<List<HttpHeader>>()

            every { HttpRequest.http2Request(any(), capture(headersSlot), any<String>()) } returns httpRequest
            every { httpResponse.toString() } returns "HTTP/2 200 OK"
            every { api.http() } returns httpService
            every { httpService.sendRequest(any(), HttpMode.HTTP_2) } returns httpResponse

            val pseudoHeaders = mapOf(
                "path" to "/test",
                ":authority" to "example.com", 
                "method" to "GET",
                "scheme" to "https"
            )

            runBlocking {
                val result = client.callTool(
                    "send_http2_request", mapOf(
                        "pseudoHeaders" to Json.encodeToJsonElement(pseudoHeaders),
                        "headers" to Json.encodeToJsonElement(emptyMap<String, String>()),
                        "requestBody" to "",
                        "targetHostname" to "example.com",
                        "targetPort" to 443,
                        "usesHttps" to true
                    )
                )
                
                delay(100)
                assertNotNull(result)
            }
            
            val pseudoHeaderNames = headersSlot.captured
                .filter { it.name().startsWith(":") }
                .map { it.name() }
            
            val expectedOrder = listOf(":scheme", ":method", ":path", ":authority")
            for (i in 0 until minOf(expectedOrder.size, pseudoHeaderNames.size)) {
                assertEquals(expectedOrder[i], pseudoHeaderNames[i],
                    "Pseudo headers should follow the order: scheme, method, path, authority")
            }
        }

        @Test
        fun `create repeater tab http2 should build http2 request`() {
            val repeater = mockk<burp.api.montoya.repeater.Repeater>(relaxed = true)
            val httpRequest = mockk<HttpRequest>()
            val headersSlot = slot<List<HttpHeader>>()
            val bodySlot = slot<String>()

            every { HttpRequest.http2Request(any(), capture(headersSlot), capture(bodySlot)) } returns httpRequest
            every { api.repeater() } returns repeater

            val pseudoHeaders = mapOf(
                "method" to "POST", "path" to "/api/x", "authority" to "example.com", "scheme" to "https"
            )
            val headers = mapOf("Content-Type" to "application/json")
            val requestBody = "{\"k\":\"v\"}"

            runBlocking {
                val result = client.callTool(
                    "create_repeater_tab_http2", mapOf(
                        "tabName" to "h2-tab",
                        "pseudoHeaders" to Json.encodeToJsonElement(pseudoHeaders),
                        "headers" to Json.encodeToJsonElement(headers),
                        "requestBody" to requestBody,
                        "targetHostname" to "example.com",
                        "targetPort" to 443,
                        "usesHttps" to true
                    )
                )

                delay(100)
                assertNotNull(result)
            }

            verify(exactly = 1) { repeater.sendToRepeater(httpRequest, "h2-tab") }
            assertEquals("{\"k\":\"v\"}", bodySlot.captured, "Request body should be passed through unchanged")

            val pseudoHeaderNames = headersSlot.captured.filter { it.name().startsWith(":") }.map { it.name() }
            assertEquals(listOf(":scheme", ":method", ":path", ":authority"), pseudoHeaderNames)
            assertTrue(headersSlot.captured.any { it.name() == "content-type" && it.value() == "application/json" })
        }
    }

    @Nested
    inner class UtilityToolsTests {
        @Test
        fun `url encode should work properly`() {
            val urlUtils = mockk<URLUtils>()
            val utilities = mockk<Utilities>()
            
            every { api.utilities() } returns utilities
            every { utilities.urlUtils() } returns urlUtils
            every { urlUtils.encode(any<String>()) } returns "test+string+with+spaces"
            
            runBlocking {
                val result = client.callTool(
                    "url_encode", mapOf(
                        "content" to "test string with spaces"
                    )
                )
                
                delay(100)
                result.expectTextContent("test+string+with+spaces")
            }
            
            verify(exactly = 1) { urlUtils.encode(any<String>()) }
        }
        
        @Test
        fun `url decode should work properly`() {
            val urlUtils = mockk<URLUtils>()
            val utilities = mockk<Utilities>()
            
            every { api.utilities() } returns utilities
            every { utilities.urlUtils() } returns urlUtils
            every { urlUtils.decode(any<String>()) } returns "test string with spaces"
            
            runBlocking {
                val result = client.callTool(
                    "url_decode", mapOf(
                        "content" to "test+string+with+spaces"
                    )
                )
                
                delay(100)
                result.expectTextContent("test string with spaces")
            }
            
            verify(exactly = 1) { urlUtils.decode(any<String>()) }
        }
        
        @Test
        fun `base64 encode should work properly`() {
            val base64Utils = mockk<Base64Utils>()
            val utilities = mockk<Utilities>()
            
            every { api.utilities() } returns utilities
            every { utilities.base64Utils() } returns base64Utils
            every { base64Utils.encodeToString(any<String>()) } returns "dGVzdCBzdHJpbmc="
            
            runBlocking {
                val result = client.callTool(
                    "base64_encode", mapOf(
                        "content" to "test string"
                    )
                )
                
                delay(100)
                result.expectTextContent("dGVzdCBzdHJpbmc=")
            }
            
            verify(exactly = 1) { base64Utils.encodeToString(any<String>()) }
        }
        
        @Test
        fun `base64 decode should work properly`() {
            val base64Utils = mockk<Base64Utils>()
            val utilities = mockk<Utilities>()
            val burpByteArray = mockk<ByteArray>()
            
            every { api.utilities() } returns utilities
            every { utilities.base64Utils() } returns base64Utils
            every { base64Utils.decode(any<String>()) } returns burpByteArray
            every { burpByteArray.toString() } returns "test string"
            
            runBlocking {
                val result = client.callTool(
                    "base64_decode", mapOf(
                        "content" to "dGVzdCBzdHJpbmc="
                    )
                )
                
                delay(100)
                result.expectTextContent("test string")
            }
            
            verify(exactly = 1) { base64Utils.decode(any<String>()) }
        }
        
        @Test
        fun `generate random string should work properly`() {
            val randomUtils = mockk<RandomUtils>()
            val utilities = mockk<Utilities>()
            
            every { api.utilities() } returns utilities
            every { utilities.randomUtils() } returns randomUtils
            every { randomUtils.randomString(any<Int>(), any<String>()) } returns "1a2b3c1a2b"
            
            runBlocking {
                val result = client.callTool(
                    "generate_random_string", mapOf(
                        "length" to 10,
                        "characterSet" to "abc123"
                    )
                )
                
                delay(100)
                result.expectTextContent("1a2b3c1a2b")
            }
            
            verify(exactly = 1) { randomUtils.randomString(any<Int>(), any<String>()) }
        }
    }
    
    @Nested
    inner class ConfigurationToolsTests {
        @Test
        fun `set task execution engine state should work properly`() {
            val taskExecutionEngine = mockk<TaskExecutionEngine>()
            val burpSuite = mockk<burp.api.montoya.burpsuite.BurpSuite>()
            
            every { api.burpSuite() } returns burpSuite
            every { burpSuite.taskExecutionEngine() } returns taskExecutionEngine
            every { taskExecutionEngine.state = any() } just runs
            
            runBlocking {
                val result = client.callTool(
                    "set_task_execution_engine_state", mapOf(
                        "running" to true
                    )
                )
                
                delay(100)
                result.expectTextContent("Task execution engine is now running")
            }
            
            verify(exactly = 1) { taskExecutionEngine.state = TaskExecutionEngine.TaskExecutionEngineState.RUNNING }
            
            clearMocks(taskExecutionEngine, answers = false)
            
            runBlocking {
                val result = client.callTool(
                    "set_task_execution_engine_state", mapOf(
                        "running" to false
                    )
                )
                
                delay(100)
                result.expectTextContent("Task execution engine is now paused")
            }
            
            verify(exactly = 1) { taskExecutionEngine.state = TaskExecutionEngine.TaskExecutionEngineState.PAUSED }
        }
        
        @Test
        fun `set proxy intercept state should work properly`() {
            val proxy = mockk<Proxy>()
            
            every { api.proxy() } returns proxy
            every { proxy.enableIntercept() } just runs
            every { proxy.disableIntercept() } just runs
            
            runBlocking {
                val result = client.callTool(
                    "set_proxy_intercept_state", mapOf(
                        "intercepting" to true
                    )
                )
                
                delay(100)
                result.expectTextContent("Intercept has been enabled")
            }
            
            verify(exactly = 1) { proxy.enableIntercept() }
            
            clearMocks(proxy, answers = false)
            
            runBlocking {
                val result = client.callTool(
                    "set_proxy_intercept_state", mapOf(
                        "intercepting" to false
                    )
                )
                
                delay(100)
                result.expectTextContent("Intercept has been disabled")
            }
            
            verify(exactly = 1) { proxy.disableIntercept() }
        }
        
        @Test
        fun `config editing tools should respect config settings`() {
            val burpSuite = mockk<burp.api.montoya.burpsuite.BurpSuite>()
            
            every { api.burpSuite() } returns burpSuite
            every { burpSuite.importProjectOptionsFromJson(any()) } just runs
            every { api.logging().logToOutput(any()) } just runs
            
            runBlocking {
                val result = client.callTool(
                    "set_project_options", mapOf(
                        "json" to "{\"test\": true}"
                    )
                )
                
                delay(100)
                result.expectTextContent("Project configuration has been applied")
            }
            
            verify(exactly = 1) { burpSuite.importProjectOptionsFromJson(any()) }
            
            clearMocks(burpSuite, answers = false)
            
            every { config.configEditingTooling } returns false
            
            runBlocking {
                
                val result = client.callTool(
                    "set_project_options", mapOf(
                        "json" to "{\"test\": true}"
                    )
                )
                
                delay(100)
                result.expectTextContent("User has disabled configuration editing. They can enable it in the Spotter tab in Burp by selecting 'Enable tools that can edit your config'")
            }
            
            verify(exactly = 0) { burpSuite.importProjectOptionsFromJson(any()) }
        }
    }

    @Nested
    inner class EditorTests {
        @Test
        fun `get active editor contents should handle no editor`() {
            mockkStatic("net.portswigger.mcp.tools.ToolsKt")
            
            every { getActiveEditor(api) } returns null
            
            runBlocking {
                val result = client.callTool("get_active_editor_contents", emptyMap())
                
                delay(100)
                result.expectTextContent("<No active editor>")
            }
        }
        
        @Test
        fun `get active editor contents should return text`() {
            mockkStatic("net.portswigger.mcp.tools.ToolsKt")
            
            val textArea = mockk<JTextArea>()
            every { getActiveEditor(api) } returns textArea
            every { textArea.text } returns "Editor content"
            
            runBlocking {
                val result = client.callTool("get_active_editor_contents", emptyMap())
                
                delay(100)
                result.expectTextContent("Editor content")
            }
        }
        
        @Test
        fun `set active editor contents should handle no editor`() {
            mockkStatic("net.portswigger.mcp.tools.ToolsKt")
            
            every { getActiveEditor(api) } returns null
            
            runBlocking {
                val result = client.callTool(
                    "set_active_editor_contents", mapOf(
                        "text" to "New content"
                    )
                )
                
                delay(100)
                result.expectTextContent("<No active editor>")
            }
        }
        
        @Test
        fun `set active editor contents should handle non-editable editor`() {
            mockkStatic("net.portswigger.mcp.tools.ToolsKt")
            
            val textArea = mockk<JTextArea>()
            every { getActiveEditor(api) } returns textArea
            every { textArea.isEditable } returns false
            
            runBlocking {
                val result = client.callTool(
                    "set_active_editor_contents", mapOf(
                        "text" to "New content"
                    )
                )
                
                delay(100)
                result.expectTextContent("<Current editor is not editable>")
            }
        }
        
        @Test
        fun `set active editor contents should update text`() {
            mockkStatic("net.portswigger.mcp.tools.ToolsKt")
            
            val textArea = mockk<JTextArea>()
            every { getActiveEditor(api) } returns textArea
            every { textArea.isEditable } returns true
            every { textArea.text = any() } just runs
            
            runBlocking {
                val result = client.callTool(
                    "set_active_editor_contents", mapOf(
                        "text" to "New content"
                    )
                )
                
                delay(100)
                result.expectTextContent("Editor text has been set")
            }
            
            verify(exactly = 1) { textArea.text = "New content" }
        }
    }
    
    @Nested
    inner class PaginatedToolsTests {
        @Test
        fun `history chunk can select the final request`() {
            val proxy=mockk<Proxy>();val item=mockk<ProxyHttpRequestResponse>();val request=mockk<HttpRequest>()
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(item)
            every { item.id() } returns 80
            every { item.finalRequest() } returns request
            every { request.toString() } returns "GET / HTTP/1.1\r\n\r\nfinal-body"
            runBlocking {
                val result=client.callTool("get_proxy_http_history_chunk",mapOf("regex" to ".*","index" to 0,"historyId" to 80,"part" to "request","offset" to 0,"length" to 100,"bodyOnly" to true,"useFinal" to true)).expectTextContent()
                assertEquals("final-body",Json.parseToJsonElement(result).jsonObject.getValue("content").jsonPrimitive.content)
            }
        }
        @Test
        fun `copy history rejects stale fingerprint before Organizer write`() {
            val proxy=mockk<Proxy>();val item=mockk<ProxyHttpRequestResponse>();val request=mockk<HttpRequest>()
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(item)
            every { item.id() } returns 79
            every { item.finalRequest() } returns request
            every { request.toString() } returns "changed"
            runBlocking { val result=client.callTool("copy_history_to_organizer",mapOf("historyId" to 79,"expectedDigest" to "a".repeat(64)));assertTrue(result?.isError==true) }
            verify(exactly=0) { api.organizer() }
        }
        @Test
        fun `copy history exchange to organizer preserves response and annotations`() {
            val proxy = mockk<Proxy>(); val organizer = mockk<burp.api.montoya.organizer.Organizer>()
            val item = mockk<ProxyHttpRequestResponse>(); val request = mockk<HttpRequest>()
            val response = mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            val annotations = mockk<burp.api.montoya.core.Annotations>()
            val exchange = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            mockkStatic(burp.api.montoya.http.message.HttpRequestResponse::class)
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(item)
            every { item.id() } returns 78
            every { item.finalRequest() } returns request
            every { item.response() } returns response
            every { item.annotations() } returns annotations
            every { burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request,response,annotations) } returns exchange
            every { api.organizer() } returns organizer
            every { organizer.sendToOrganizer(exchange) } returns Unit
            runBlocking { client.callTool("copy_history_to_organizer", mapOf("historyId" to 78)).expectTextContent("Copied history item 78 to Organizer") }
            verify(exactly = 1) { organizer.sendToOrganizer(exchange) }
            verify(exactly = 0) { api.http() }
        }
        @Test
        fun `copy history request to organizer does not send network traffic`() {
            val proxy = mockk<Proxy>()
            val organizer = mockk<burp.api.montoya.organizer.Organizer>()
            val item = mockk<ProxyHttpRequestResponse>()
            val request = mockk<HttpRequest>()
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(item)
            every { item.id() } returns 77
            every { item.finalRequest() } returns request
            every { item.response() } returns null
            every { api.organizer() } returns organizer
            every { organizer.sendToOrganizer(request) } returns Unit
            runBlocking { client.callTool("copy_history_to_organizer", mapOf("historyId" to 77)).expectTextContent("Copied history item 77 to Organizer") }
            verify(exactly = 1) { organizer.sendToOrganizer(request) }
            verify(exactly = 0) { api.http() }
        }
        @Test
        fun `organizer evidence body is retrievable by id`() {
            val organizer = mockk<burp.api.montoya.organizer.Organizer>()
            val item = mockk<burp.api.montoya.organizer.OrganizerItem>()
            val response = mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            every { api.organizer() } returns organizer
            every { organizer.items() } returns listOf(item)
            every { item.id() } returns 42
            every { item.response() } returns response
            every { response.toString() } returns "HTTP/1.1 200 OK\r\n\r\nevidence"
            runBlocking {
                val result = client.callTool("get_organizer_message_chunk", mapOf("id" to 42,"part" to "response","offset" to 0,"length" to 100,"bodyOnly" to true)).expectTextContent()
                assertEquals("evidence", Json.parseToJsonElement(result).jsonObject.getValue("content").jsonPrimitive.content)
            }
        }
        @Test
        fun `inventory exposes metadata but excludes query and credentials`() {
            val proxy = mockk<Proxy>()
            val item = mockk<ProxyHttpRequestResponse>()
            val request = mockk<HttpRequest>()
            val service = mockk<burp.api.montoya.http.HttpService>()
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(item)
            every { item.id() } returns 42
            every { item.request() } returns request
            every { item.finalRequest() } returns request
            every { item.response() } returns null
            every { request.httpService() } returns service
            every { service.host() } returns "example.test"
            every { service.port() } returns 443
            every { service.secure() } returns true
            every { request.method() } returns "GET"
            every { request.pathWithoutQuery() } returns "/account"
            every { request.isInScope } returns true
            runBlocking {
                val text = client.callTool("get_proxy_inventory", mapOf("offset" to 0, "count" to 10)).expectTextContent()
                assertTrue(text.contains("example.test"))
                assertTrue(text.contains("/account"))
                assertFalse(text.contains("Authorization"))
                assertTrue(text.contains("42"))
            }
        }

        @Test
        fun `get proxy history should paginate properly`() {
            val proxy = mockk<Proxy>()
            val proxyHistory = listOf(
                mockk<ProxyHttpRequestResponse>(),
                mockk<ProxyHttpRequestResponse>(),
                mockk<ProxyHttpRequestResponse>()
            )
            
            every { api.proxy() } returns proxy
            every { proxy.history() } returns proxyHistory
            
            mockkStatic("net.portswigger.mcp.schema.SerializationKt")
            
            every { proxyHistory[0].toSerializableForm() } returns HttpRequestResponse(
                request = "GET /item1 HTTP/1.1",
                response = "HTTP/1.1 200 OK",
                notes = "Item 1 notes"
            )
            every { proxyHistory[1].toSerializableForm() } returns HttpRequestResponse(
                request = "GET /item2 HTTP/1.1",
                response = "HTTP/1.1 200 OK",
                notes = "Item 2 notes"
            )
            every { proxyHistory[2].toSerializableForm() } returns HttpRequestResponse(
                request = "GET /item3 HTTP/1.1",
                response = "HTTP/1.1 200 OK",
                notes = "Item 3 notes"
            )
            
            runBlocking {
                val result1 = client.callTool(
                    "get_proxy_http_history", mapOf(
                        "count" to 2,
                        "offset" to 0
                    )
                )
                
                delay(100)
                val text1 = result1.expectTextContent()
                assertTrue(text1.contains("GET /item1"))
                assertTrue(text1.contains("GET /item2"))
                assertFalse(text1.contains("GET /item3"))
                
                val result2 = client.callTool(
                    "get_proxy_http_history", mapOf(
                        "count" to 2,
                        "offset" to 2
                    )
                )
                
                delay(100)
                val text2 = result2.expectTextContent()
                assertTrue(text2.contains("GET /item3"))
                
                val result3 = client.callTool(
                    "get_proxy_http_history", mapOf(
                        "count" to 2,
                        "offset" to 3
                    )
                )
                
                delay(100)
                assertEquals("Reached end of items", result3.expectTextContent())
            }
        }

        @Test
        fun `get proxy history should return valid size limited JSON`() {
            val proxy = mockk<Proxy>()
            val historyItem = mockk<ProxyHttpRequestResponse>()
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(historyItem)

            mockkStatic("net.portswigger.mcp.schema.SerializationKt")
            every { historyItem.toSerializableForm() } returns HttpRequestResponse(
                request = "GET / HTTP/1.1\r\nX-Long: ${"\\\"😀".repeat(2_000)}",
                response = "HTTP/1.1 200 OK\r\n\r\n${"😀".repeat(3_000)}",
                notes = "keep me"
            )

            runBlocking {
                val text = client.callTool(
                    "get_proxy_http_history", mapOf("count" to 1, "offset" to 0)
                ).expectTextContent()
                val item = Json.parseToJsonElement(text).jsonObject

                assertTrue(text.length <= 5_000)
                assertEquals(setOf("request", "response", "notes"), item.keys)
                assertTrue(item.getValue("request").jsonPrimitive.content.endsWith("... (truncated)"))
                assertTrue(item.getValue("response").jsonPrimitive.content.endsWith("... (truncated)"))
                assertEquals("keep me", item.getValue("notes").jsonPrimitive.content)
            }
        }
    }
    
    @Nested
    inner class CollaboratorToolsTests {
        private val collaborator = mockk<Collaborator>()
        private val collaboratorClient = mockk<CollaboratorClient>()
        private val collaboratorServer = mockk<CollaboratorServer>()

        @BeforeEach
        fun setupCollaborator() {
            mockkStatic(InteractionFilter::class)

            val burpSuite = mockk<burp.api.montoya.burpsuite.BurpSuite>()
            val version = mockk<burp.api.montoya.core.Version>()
            every { api.burpSuite() } returns burpSuite
            every { burpSuite.version() } returns version
            every { version.edition() } returns BurpSuiteEdition.PROFESSIONAL
            every { burpSuite.taskExecutionEngine() } returns mockk(relaxed = true)
            every { burpSuite.exportProjectOptionsAsJson() } returns "{}"
            every { burpSuite.exportUserOptionsAsJson() } returns "{}"
            every { burpSuite.importProjectOptionsFromJson(any()) } just runs
            every { burpSuite.importUserOptionsFromJson(any()) } just runs

            every { api.collaborator() } returns collaborator
            every { collaborator.createClient() } returns collaboratorClient
            every { collaboratorClient.server() } returns collaboratorServer
            every { collaboratorServer.address() } returns "burpcollaborator.net"

            serverManager.stop {}
            serverStarted = false
            serverManager.start(config) { state ->
                if (state is ServerState.Running) serverStarted = true
            }

            runBlocking {
                var attempts = 0
                while (!serverStarted && attempts < 30) {
                    delay(100)
                    attempts++
                }
                if (!serverStarted) throw IllegalStateException("Server failed to start after timeout")
                client.connectToServer("http://127.0.0.1:${testPort}")
            }
        }

        @AfterEach
        fun cleanupCollaborator() {
            unmockkStatic(InteractionFilter::class)
        }

        private fun mockInteraction(
            id: String,
            type: InteractionType,
            clientIp: String = "10.0.0.1",
            clientPort: Int = 54321,
            customData: String? = null,
            dnsDetails: DnsDetails? = null,
            httpDetails: HttpDetails? = null,
            smtpDetails: SmtpDetails? = null
        ): Interaction {
            val interactionId = mockk<InteractionId>()
            every { interactionId.toString() } returns id

            return mockk<Interaction>().also {
                every { it.id() } returns interactionId
                every { it.type() } returns type
                every { it.timeStamp() } returns ZonedDateTime.parse("2025-01-01T12:00:00Z")
                every { it.clientIp() } returns InetAddress.getByName(clientIp)
                every { it.clientPort() } returns clientPort
                every { it.customData() } returns Optional.ofNullable(customData)
                every { it.dnsDetails() } returns Optional.ofNullable(dnsDetails)
                every { it.httpDetails() } returns Optional.ofNullable(httpDetails)
                every { it.smtpDetails() } returns Optional.ofNullable(smtpDetails)
            }
        }

        @Test
        fun `generate payload should return payload and server info`() {
            val payload = mockk<CollaboratorPayload>()
            val payloadId = mockk<InteractionId>()
            every { payload.toString() } returns "abc123.burpcollaborator.net"
            every { payload.id() } returns payloadId
            every { payloadId.toString() } returns "abc123"
            every { collaboratorClient.generatePayload() } returns payload

            runBlocking {
                val result = client.callTool("generate_collaborator_payload", emptyMap())
                delay(100)
                result.expectTextContent(
                    "Payload: abc123.burpcollaborator.net\n" +
                    "Payload ID: abc123\n" +
                    "Collaborator server: burpcollaborator.net"
                )
            }

            verify(exactly = 1) { collaboratorClient.generatePayload() }
        }

        @Test
        fun `generate payload with custom data should pass custom data`() {
            val payload = mockk<CollaboratorPayload>()
            val payloadId = mockk<InteractionId>()
            every { payload.toString() } returns "custom123.burpcollaborator.net"
            every { payload.id() } returns payloadId
            every { payloadId.toString() } returns "custom123"
            every { collaboratorClient.generatePayload(any<String>()) } returns payload

            runBlocking {
                val result = client.callTool(
                    "generate_collaborator_payload", mapOf(
                        "customData" to "mydata"
                    )
                )
                delay(100)
                result.expectTextContent(
                    "Payload: custom123.burpcollaborator.net\n" +
                    "Payload ID: custom123\n" +
                    "Collaborator server: burpcollaborator.net"
                )
            }

            verify(exactly = 1) { collaboratorClient.generatePayload("mydata") }
        }

        @Test
        fun `get interactions should return dns interaction details`() {
            val dnsDetails = mockk<DnsDetails>().also {
                every { it.queryType() } returns DnsQueryType.A
            }
            val interaction = mockInteraction("int-001", InteractionType.DNS, dnsDetails = dnsDetails)
            every { collaboratorClient.getAllInteractions() } returns listOf(interaction)

            runBlocking {
                val result = client.callTool("get_collaborator_interactions", emptyMap())
                delay(100)
                val text = result.expectTextContent()
                assertTrue(text.contains("\"id\":\"int-001\""))
                assertTrue(text.contains("\"type\":\"DNS\""))
                assertTrue(text.contains("\"queryType\":\"A\""))
                assertTrue(text.contains("\"clientIp\":\"10.0.0.1\""))
            }

            verify(exactly = 1) { collaboratorClient.getAllInteractions() }
        }

        @Test
        fun `get interactions should return http interaction details`() {
            val mockRequest = mockk<burp.api.montoya.http.message.requests.HttpRequest>()
            every { mockRequest.toString() } returns "GET / HTTP/1.1"
            val mockResponse = mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            every { mockResponse.toString() } returns "HTTP/1.1 200 OK"
            val mockRequestResponse = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            every { mockRequestResponse.request() } returns mockRequest
            every { mockRequestResponse.response() } returns mockResponse

            val httpDetails = mockk<HttpDetails>().also {
                every { it.protocol() } returns HttpProtocol.HTTP
                every { it.requestResponse() } returns mockRequestResponse
            }
            val interaction = mockInteraction("int-002", InteractionType.HTTP, httpDetails = httpDetails)
            every { collaboratorClient.getAllInteractions() } returns listOf(interaction)

            runBlocking {
                val result = client.callTool("get_collaborator_interactions", emptyMap())
                delay(100)
                val text = result.expectTextContent()
                assertTrue(text.contains("\"type\":\"HTTP\""))
                assertTrue(text.contains("\"protocol\":\"HTTP\""))
                assertTrue(text.contains("GET / HTTP/1.1"))
                assertTrue(text.contains("HTTP/1.1 200 OK"))
            }

            verify(exactly = 1) { collaboratorClient.getAllInteractions() }
        }

        @Test
        fun `get interactions should return smtp interaction details`() {
            val smtpDetails = mockk<SmtpDetails>().also {
                every { it.protocol() } returns SmtpProtocol.SMTP
                every { it.conversation() } returns "EHLO test\r\n250 OK"
            }
            val interaction = mockInteraction("int-003", InteractionType.SMTP, smtpDetails = smtpDetails)
            every { collaboratorClient.getAllInteractions() } returns listOf(interaction)

            runBlocking {
                val result = client.callTool("get_collaborator_interactions", emptyMap())
                delay(100)
                val text = result.expectTextContent()
                assertTrue(text.contains("\"type\":\"SMTP\""))
                assertTrue(text.contains("\"protocol\":\"SMTP\""))
                assertTrue(text.contains("EHLO test"))
            }

            verify(exactly = 1) { collaboratorClient.getAllInteractions() }
        }

        @Test
        fun `get interactions with payloadId should use filter`() {
            val mockFilter = mockk<InteractionFilter>()
            every { InteractionFilter.interactionIdFilter("abc123") } returns mockFilter
            every { collaboratorClient.getInteractions(mockFilter) } returns emptyList()

            runBlocking {
                val result = client.callTool(
                    "get_collaborator_interactions", mapOf(
                        "payloadId" to "abc123"
                    )
                )
                delay(100)
                result.expectTextContent("No interactions detected")
            }

            verify(exactly = 1) { collaboratorClient.getInteractions(mockFilter) }
        }

        @Test
        fun `get interactions should return no interactions message when empty`() {
            every { collaboratorClient.getAllInteractions() } returns emptyList()

            runBlocking {
                val result = client.callTool("get_collaborator_interactions", emptyMap())
                delay(100)
                result.expectTextContent("No interactions detected")
            }
        }
    }

    @Test
    fun `tool name conversion should work properly`() {
        assertEquals("send_http1_request", "SendHttp1Request".toLowerSnakeCase())
        assertEquals("test_case_conversion", "TestCaseConversion".toLowerSnakeCase())
        assertEquals("multiple_upper_case_letters", "MultipleUpperCaseLetters".toLowerSnakeCase())
    }
    
    @Test
    fun `edition specific tools should only register in professional edition`() {
        val burpSuite = mockk<burp.api.montoya.burpsuite.BurpSuite>()
        val version = mockk<burp.api.montoya.core.Version>()
        
        every { api.burpSuite() } returns burpSuite
        every { burpSuite.version() } returns version
        
        every { version.edition() } returns BurpSuiteEdition.COMMUNITY_EDITION
        runBlocking {
            val tools = client.listTools()
            assertFalse(tools.any { it.name == "get_scanner_issues" })
            assertFalse(tools.any { it.name == "generate_collaborator_payload" })
            assertFalse(tools.any { it.name == "get_collaborator_interactions" })
        }

        every { version.edition() } returns BurpSuiteEdition.PROFESSIONAL

        serverManager.stop {}
        serverStarted = false
        serverManager.start(config) { state ->
            if (state is ServerState.Running) serverStarted = true
        }

        runBlocking {
            var attempts = 0
            while (!serverStarted && attempts < 30) {
                delay(100)
                attempts++
            }
            if (!serverStarted) throw IllegalStateException("Server failed to start after timeout")

            client.connectToServer("http://127.0.0.1:${testPort}")

            val tools = client.listTools()
            assertTrue(tools.any { it.name == "get_scanner_issues" })
            assertTrue(tools.any { it.name == "list_issue_summaries" })
            assertTrue(tools.any { it.name == "get_issue_evidence_chunk" })
            assertTrue(tools.any { it.name == "start_history_audit" })
            val proxy = mockk<Proxy>()
            val history = mockk<ProxyHttpRequestResponse>()
            val historyRequest = mockk<HttpRequest>()
            every { api.proxy() } returns proxy
            every { proxy.history() } returns listOf(history)
            every { history.id() } returns 9
            every { history.request() } returns historyRequest
            every { historyRequest.isInScope } returns false
            val rejected = client.callTool("start_history_audit", mapOf("historyId" to 9,"mode" to "active"))
            assertTrue(rejected?.isError == true)
            verify(exactly = 0) { api.scanner() }
            val siteMap = mockk<burp.api.montoya.sitemap.SiteMap>()
            val issue = mockk<burp.api.montoya.scanner.audit.issues.AuditIssue>()
            val exchange = mockk<burp.api.montoya.http.message.HttpRequestResponse>()
            val response = mockk<burp.api.montoya.http.message.responses.HttpResponse>()
            every { api.siteMap() } returns siteMap
            every { siteMap.issues() } returns listOf(issue)
            every { issue.name() } returns "test finding"
            every { issue.baseUrl() } returns "https://example.test/"
            every { issue.detail() } returns "details"
            every { issue.severity() } returns burp.api.montoya.scanner.audit.issues.AuditIssueSeverity.HIGH
            every { issue.confidence() } returns burp.api.montoya.scanner.audit.issues.AuditIssueConfidence.CERTAIN
            every { issue.requestResponses() } returns listOf(exchange)
            every { exchange.response() } returns response
            every { response.toString() } returns "HTTP/1.1 200 OK\r\n\r\nproof"
            val listText = client.callTool("list_issue_summaries", mapOf("offset" to 0,"count" to 10)).expectTextContent()
            val fingerprint = Json.parseToJsonElement(listText).let { it as kotlinx.serialization.json.JsonArray }[0].jsonObject.getValue("fingerprint").jsonPrimitive.content
            val evidence = client.callTool("get_issue_evidence_chunk", mapOf("issueIndex" to 0,"fingerprint" to fingerprint,"evidenceIndex" to 0,"part" to "response","offset" to 0,"length" to 100,"bodyOnly" to true)).expectTextContent()
            assertEquals("proof", Json.parseToJsonElement(evidence).jsonObject.getValue("content").jsonPrimitive.content)
            assertTrue(tools.any { it.name == "generate_collaborator_payload" })
            assertTrue(tools.any { it.name == "get_collaborator_interactions" })
        }
    }
}
