package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.privacy.HttpMasker
import net.portswigger.mcp.privacy.PrivacyException
import net.portswigger.mcp.privacy.PrivacySession
import net.portswigger.mcp.security.*
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.atomic.AtomicInteger

/** One tool of Burp's built-in MCP server. */
data class BurpTool(val name: String, val description: String, val schema: JsonObject)
data class BurpToolResult(val text: String, val isError: Boolean)
/** An error answered by Burp's server itself; its message may hold real values and is masked before it reaches the client. */
class BurpMcpError(message: String) : Exception(message)

/** Burp's built-in MCP server (the Agents tool), as Spotter uses it. */
interface BurpMcp {
    suspend fun tools(): List<BurpTool>
    suspend fun call(name: String, arguments: JsonObject, timeoutSeconds: Long = 600): BurpToolResult
}

/**
 * Client of Burp's built-in server: MCP 2026-07-28 over HTTP, stateless (no initialize; every request carries its
 * protocol version and client in `_meta`, and its method in the `Mcp-Method` header).
 */
class BurpMcpClient(private val url: () -> String, private val token: () -> String) : BurpMcp {
    private val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    private val ids = AtomicInteger()

    private fun request(method: String, params: JsonObject, name: String?, timeoutSeconds: Long): JsonObject {
        val token = token().ifBlank {
            throw PrivacyException("Burp's built-in MCP server is not connected: ask the user to add an agent in Burp's Agents tool and paste its token in Spotter > Server & permissions")
        }
        val meta = buildJsonObject {
            put("io.modelcontextprotocol/protocolVersion", PROTOCOL)
            putJsonObject("io.modelcontextprotocol/clientInfo") { put("name", "spotter"); put("version", net.portswigger.mcp.BuildInfo.version) }
            putJsonObject("io.modelcontextprotocol/clientCapabilities") {}
        }
        val body = buildJsonObject {
            put("jsonrpc", "2.0"); put("id", ids.incrementAndGet()); put("method", method)
            put("params", JsonObject(params + ("_meta" to meta)))
        }
        val address = runCatching { URI(url()) }.getOrElse { throw PrivacyException("The address of Burp's MCP server set in the Spotter tab is invalid") }
        if (address.host !in setOf("127.0.0.1", "localhost", "::1", "[::1]")) throw PrivacyException("Burp's MCP server must be on this machine (127.0.0.1)")
        val builder = HttpRequest.newBuilder(address).timeout(Duration.ofSeconds(timeoutSeconds))
            .header("Authorization", "Bearer $token").header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream").header("MCP-Protocol-Version", PROTOCOL).header("Mcp-Method", method)
        if (name != null) builder.header("Mcp-Name", name)
        val response = try {
            http.send(builder.POST(HttpRequest.BodyPublishers.ofString(body.toString())).build(), HttpResponse.BodyHandlers.ofString())
        } catch (e: java.net.http.HttpTimeoutException) {
            throw PrivacyException("Burp's MCP server did not answer within $timeoutSeconds s; for long work use the task tool")
        } catch (e: java.io.IOException) {
            throw PrivacyException("Burp's MCP server does not answer: the user must be logged in to Burp with AI features on, and the agent must not be paused")
        }
        val text = response.body().orEmpty()
        val json = if (text.trimStart().startsWith("{")) text
            else text.lineSequence().filter { it.startsWith("data:") }.map { it.substring(5).trim() }.lastOrNull { it.startsWith("{") }.orEmpty()
        val obj = runCatching { Json.parseToJsonElement(json).jsonObject }.getOrNull()
            ?: throw PrivacyException("Burp's MCP server answered HTTP ${response.statusCode()} without a result" +
                if (response.statusCode() == 401 || response.statusCode() == 403) ": the agent token in the Spotter tab is wrong or was regenerated" else "")
        obj["error"]?.let { e -> throw BurpMcpError((e as? JsonObject)?.get("message")?.jsonPrimitive?.contentOrNull ?: "error") }
        return obj["result"] as? JsonObject ?: throw PrivacyException("Burp's MCP server answered without a result")
    }

    override suspend fun tools(): List<BurpTool> = withContext(Dispatchers.IO) {
        (request("tools/list", JsonObject(emptyMap()), null, 30)["tools"] as? JsonArray).orEmpty().mapNotNull { t ->
            val o = t as? JsonObject ?: return@mapNotNull null
            BurpTool(o["name"]?.jsonPrimitive?.contentOrNull ?: return@mapNotNull null, o["description"]?.jsonPrimitive?.contentOrNull.orEmpty(),
                o["inputSchema"] as? JsonObject ?: JsonObject(emptyMap()))
        }
    }

    override suspend fun call(name: String, arguments: JsonObject, timeoutSeconds: Long): BurpToolResult = withContext(Dispatchers.IO) {
        val result = request("tools/call", buildJsonObject { put("name", name); put("arguments", arguments) }, name, timeoutSeconds)
        val text = (result["content"] as? JsonArray).orEmpty().mapNotNull { c ->
            (c as? JsonObject)?.takeIf { it["type"]?.jsonPrimitive?.contentOrNull == "text" }?.get("text")?.jsonPrimitive?.contentOrNull
        }.joinToString("\n")
        BurpToolResult(text, result["isError"]?.jsonPrimitive?.booleanOrNull == true)
    }

    companion object { const val PROTOCOL = "2026-07-28" }
}

/**
 * Burp's own tools (Repeater tabs, Locator, Sequencer, Intruder, Scanner…) offered to the client through Spotter's
 * privacy rules. Arguments get their placeholders restored; every output is masked as data of the target it belongs
 * to; data Spotter cannot mask reliably is not readable; anything that reaches the target is approved locally.
 */
class BurpGateway(private val api: MontoyaApi?, private val config: McpConfig, private val burp: BurpMcp) {
    enum class Kind { READ, SEARCH, WRITE, NETWORK, ACTIVE }

    private val session get() = config.privacySession
    private val targetCache = object : LinkedHashMap<String, String>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?) = size > 500
    }
    @Volatile private var toolCache: Pair<Long, List<BurpTool>>? = null

    private suspend fun tools(): List<BurpTool> {
        toolCache?.takeIf { System.currentTimeMillis() - it.first < 300_000 }?.let { return it.second }
        return burp.tools().also { toolCache = System.currentTimeMillis() to it }
    }

    @Volatile private var availability: Pair<Long, Boolean>? = null
    /**
     * True when Burp's built-in server answers with the token set in the Spotter tab. Never throws: without it (older
     * Burp, Community, logged out, no token) Spotter's own tools work as before. Cached for a minute (20 s when down).
     */
    suspend fun available(): Boolean {
        if (config.burpMcpToken.isBlank()) return false
        availability?.let { (at, ok) -> if (System.currentTimeMillis() - at < if (ok) 60_000 else 20_000) return ok }
        val ok = runCatching { tools().isNotEmpty() }.getOrDefault(false)
        availability = System.currentTimeMillis() to ok
        return ok
    }
    suspend fun status(): String = when {
        config.burpMcpToken.isBlank() -> "not configured: Spotter's own tools only"
        available() -> "connected: Repeater tabs are listed with source=repeater; privacy_sequencer and privacy_burp_tool work"
        else -> "not reachable: Spotter's own tools only"
    }

    /** A Repeater tab as Burp shows it: the target URL, the request and the latest response (null when never sent). */
    data class RepeaterTab(val address: String, val target: String, val request: String, val response: String?)

    /** Repeater tabs of the project, the tester's and the agents' (at most [max]); empty when Burp's server is not available. */
    suspend fun repeaterTabs(max: Int = 50): List<RepeaterTab> {
        if (!available()) return emptyList()
        val index = readRaw("burp.repeater.index", 5_000) ?: return emptyList()
        return index.lines().filter { it.isNotBlank() }.take(max).mapNotNull { line ->
            val cells = line.split('\t')
            if (cells.size < 4 || !cells[0].startsWith("burp.repeater")) return@mapNotNull null
            val target = URL.find(cells[2])?.value?.let { originOf(it) } ?: return@mapNotNull null
            val request = readRaw("${cells[0]}.request")?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            val response = if (cells[3].trim() == "-" || cells[3].isBlank()) null else readRaw("${cells[0]}.response")?.takeIf { it.isNotBlank() }
            RepeaterTab(cells[0], target, crlf(request), response?.let(::crlf))
        }
    }

    /** Burp Sequencer on tokens Spotter collected itself: only the analysis comes back, masked. */
    suspend fun sequencer(origin: String, tokens: List<String>, base64: Boolean): String {
        val result = try {
            burp.call("sequencer", buildJsonObject { putJsonArray("tokens") { tokens.forEach { add(it) } }; put("base64", base64) }, 300)
        } catch (e: BurpMcpError) { throw PrivacyException("Burp: " + mask(e.message.orEmpty(), origin)) }
        val text = mask(result.text, origin)
        if (result.isError) throw PrivacyException("Burp: " + cap(text))
        return cap(text)
    }

    /** The whole text of a file of Burp's data (line numbers removed, every page read), or null when it cannot be read. */
    private suspend fun readRaw(path: String, maxLines: Int = 20_000): String? {
        val out = ArrayList<String>(); var offset = 1
        while (out.size < maxLines) {
            val r = runCatching { burp.call("Read", buildJsonObject { put("path", path); put("offset", offset); put("limit", 2000) }, 60) }.getOrNull() ?: return null
            if (r.isError) return null
            if (r.text.startsWith("(file exists but is empty)")) return out.joinToString("\n")
            var next: Int? = null
            r.text.split('\n').forEach { line ->
                NUMBERED.matchEntire(line)?.let { out += it.groupValues[2] }
                MORE.find(line)?.let { next = it.groupValues[1].toInt() }
            }
            offset = next?.takeIf { it > offset } ?: break
        }
        return out.joinToString("\n")
    }

    /** The available tools (one line each), or one tool's description and arguments. */
    suspend fun help(name: String?): String {
        val all = tools()
        if (name == null) {
            val out = StringBuilder("[Burp's tools through Spotter: call privacy_burp_tool with name and arguments; read privacy_burp_help name=<tool> before the first call of a tool. Placeholders work in every string; outputs are masked.]\n")
            all.filter { it.name in KINDS }.forEach { t ->
                out.append(t.name).append(" — ").append(t.description.replace(Regex("\\s+"), " ").substringBefore(". ").take(160)).append('\n')
            }
            out.append("Not available through Spotter: ").append(all.map { it.name }.filter { it !in KINDS }.joinToString(", ") { "$it (${excluded(it)})" }.ifEmpty { "-" }).append('\n')
            out.append("Not readable: ").append(BLOCKED_ROOTS.joinToString(", ")).append(" (values Spotter cannot mask reliably). Writable: ").append(WRITABLE_ROOTS.joinToString(", ")).append('\n')
            return out.toString()
        }
        val tool = all.firstOrNull { it.name.equals(name.trim(), true) } ?: throw PrivacyException("Unknown tool; call privacy_burp_help without name")
        if (tool.name !in KINDS) throw PrivacyException("${tool.name} is not available through Spotter: ${excluded(tool.name)}")
        val properties = (tool.schema["properties"] as? JsonObject)?.filterKeys { it !in INTERNAL_ARGUMENTS }.orEmpty()
        val schema = JsonObject(tool.schema.filterKeys { it != "properties" } + ("properties" to JsonObject(properties)))
        return "[privacy_burp_tool name=${tool.name}; tool names in this text are other privacy_burp_tool names; ${note(tool.name)}]\n" +
            tool.description.trim() + "\narguments (JSON schema): " + schema
    }

    /** Calls one of Burp's tools under Spotter's rules. */
    suspend fun call(name: String, arguments: JsonObject): String {
        val tool = name.trim()
        val base = KINDS[tool] ?: throw PrivacyException(if (tool.isEmpty()) "name is required" else "$tool is not available through Spotter: ${excluded(tool)}")
        val action = (arguments["action"] as? JsonPrimitive)?.contentOrNull
        val kind = when {
            tool == "intruder" && action != null && action != "attack" -> Kind.READ
            tool == "task" -> if (action == "resume") Kind.ACTIVE else Kind.READ
            else -> base
        }
        // Placeholders back to real values, in every string of the arguments.
        val written = ArrayList<String>(); val origins = LinkedHashSet<String>()
        val restored = restoreJson(JsonObject(arguments.filterKeys { it !in INTERNAL_ARGUMENTS }), written, origins) as JsonObject
        val strings = ArrayList<String>().also { collectStrings(restored, it) }
        val addresses = addresses(tool, restored, strings)
        addresses.forEach { a -> if (BLOCKED_ROOTS.any { a == it || a.startsWith("$it.") || a.startsWith("$it[") }) throw PrivacyException("$a is not readable through Spotter: its values cannot be masked reliably") }
        if (kind == Kind.WRITE) writtenAddresses(tool, restored).forEach { a ->
            if (WRITABLE_ROOTS.none { a == it || a.startsWith("$it.") || a.startsWith("$it[") }) throw PrivacyException("Through Spotter only ${WRITABLE_ROOTS.joinToString(", ")} can be changed")
        }
        dataAccess(tool, restored, addresses)
        // Where the call reaches: the targets of the items it names, and the URLs it gives.
        val targets = LinkedHashSet<String>()
        addresses.forEach { a -> target(a)?.let(targets::add) }
        strings.forEach { s -> URL.findAll(s).forEach { m -> originOf(m.value)?.let(targets::add) } }
        if (tool == "Write") (restored["content"] as? JsonPrimitive)?.contentOrNull?.let(::hostOrigin)?.let(targets::add)
        val clientText = written.filter { !it.startsWith("burp.") }.joinToString("\n")
        if (kind != Kind.READ && clientText.isNotBlank()) guessCheck(clientText, targets + origins)
        if (tool == "locator") searchCheck(arguments, restored)
        when (kind) {
            Kind.NETWORK -> approveNetwork(tool, restored, addresses, targets)
            Kind.ACTIVE -> confirmActive(tool, action, restored, targets)
            else -> {}
        }
        val defaultOrigin = targets.firstOrNull() ?: origins.firstOrNull() ?: FALLBACK_ORIGIN
        val result = try { burp.call(tool, restored) } catch (e: BurpMcpError) {
            throw PrivacyException("Burp: " + mask(e.message.orEmpty(), defaultOrigin, readTarget(tool, addresses)))
        }
        if (kind != Kind.READ && clientText.isNotBlank()) (targets + origins).forEach { session.rememberClientText(it, clientText) }
        val masked = mask(result.text, defaultOrigin, readTarget(tool, addresses))
        if (result.isError) throw PrivacyException("Burp: " + cap(masked))
        return cap(masked).ifEmpty { "(no output)" }
    }

    /** For a single item read, its own target decides how its text is masked. */
    private fun readTarget(tool: String, addresses: List<String>): String? =
        if (tool == "Read" && addresses.size == 1) synchronized(targetCache) { targetCache[addresses[0]] } else null

    private fun restoreJson(element: JsonElement, written: MutableList<String>, origins: MutableSet<String>): JsonElement = when (element) {
        is JsonObject -> JsonObject(element.mapValues { restoreJson(it.value, written, origins) })
        is JsonArray -> JsonArray(element.map { restoreJson(it, written, origins) })
        is JsonPrimitive -> if (!element.isString) element else {
            val text = element.content
            written += text
            if (!text.contains(HttpMasker.PREFIX)) element else {
                val (value, from) = session.restoreAny(text)
                origins += from
                JsonPrimitive(value)
            }
        }
        else -> element
    }

    private fun collectStrings(element: JsonElement, out: MutableList<String>) {
        when (element) {
            is JsonObject -> element.values.forEach { collectStrings(it, out) }
            is JsonArray -> element.forEach { collectStrings(it, out) }
            is JsonPrimitive -> if (element.isString) out += element.content
            else -> {}
        }
    }

    /** Burp addresses the call names: every `burp.…` string, and Repeater tabs given by name. */
    private fun addresses(tool: String, args: JsonObject, strings: List<String>): List<String> {
        val out = LinkedHashSet<String>()
        strings.filter { it.startsWith("burp.") || it == "burp" }.forEach { out += it.trim() }
        fun tab(value: String) = if (value.startsWith("burp.")) value else "burp.repeater.$value"
        if (tool == "send") {
            (args["tabs"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }?.forEach { out += tab(it) }
            (args["tab"] as? JsonPrimitive)?.contentOrNull?.let { out += tab(it) }
        }
        if (tool in setOf("reflect", "csrf_poc", "intruder")) (args["request"] as? JsonPrimitive)?.contentOrNull?.takeIf { !it.contains('\n') && !it.startsWith("burp.") }?.let { out += tab(it) }
        if (tool == "scan") (args["targets"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            ?.filter { !it.contains("://") && !it.startsWith("burp.") }?.forEach { out += tab(it) }
        return out.toList()
    }

    private fun writtenAddresses(tool: String, args: JsonObject): List<String> {
        fun s(key: String) = (args[key] as? JsonPrimitive)?.contentOrNull
        return when (tool) {
            "Write", "Edit" -> listOfNotNull(s("path"))
            "copy" -> listOfNotNull(s("to"))
            "move" -> listOfNotNull(s("from"), s("to"))
            "remove" -> (args["paths"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            else -> emptyList()
        }
    }

    /** The same local permissions as Spotter's own tools: history, Organizer and WebSocket data are asked for once. */
    private suspend fun dataAccess(tool: String, args: JsonObject, addresses: List<String>) {
        val types = LinkedHashSet<DataAccessType>()
        addresses.forEach { a ->
            when {
                a.startsWith("burp.organizer") -> types += DataAccessType.ORGANIZER
                a.startsWith("burp.websockets") -> types += DataAccessType.WEBSOCKET_HISTORY
                a == "burp" || a.startsWith("burp.notes") || a.startsWith("burp.scan_configs") || a.startsWith("burp.bchecks") || a.startsWith("burp.scan_checks") ||
                    a.startsWith("burp.issue_definitions") || a.startsWith("burp.payloads") -> {}
                else -> types += DataAccessType.HTTP_HISTORY
            }
        }
        if (tool == "locator") {
            val sources = (args["sources"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
            if (sources == null || sources.any { it != "organizer" }) types += DataAccessType.HTTP_HISTORY
            if (sources == null || "organizer" in sources) types += DataAccessType.ORGANIZER
        }
        for (type in types) if (!DataAccessSecurity.checkDataAccessPermission(type, config)) throw PrivacyException("Access to Burp's data was denied locally")
    }

    /** Origin of a Burp item: its `.target` file, a site map address, or the Host of its request. Cached. */
    private suspend fun target(address: String): String? {
        synchronized(targetCache) { targetCache[address]?.let { return it } }
        SITEMAP.find(address)?.let { m -> return originOf(m.groupValues[1])?.also { remember(address, it) } }
        if (!ITEM.containsMatchIn(address)) return null
        val item = address.replace(PART, "")
        val candidates = listOf(item, item.replace(Regex("\\.history(\\[\\d+])?$"), "")).distinct()
        for (c in candidates) {
            val text = runCatching { burp.call("Read", buildJsonObject { put("path", "$c.target") }, 30) }.getOrNull()?.takeIf { !it.isError }?.text ?: continue
            URL.find(text)?.let { originOf(it.value) }?.let { remember(address, it); return it }
        }
        val request = runCatching { burp.call("Read", buildJsonObject { put("path", if (address.endsWith(".request")) address else "$item.request"); put("limit", 40) }, 30) }
            .getOrNull()?.takeIf { !it.isError }?.text ?: return null
        return hostOrigin(unnumber(request))?.also { remember(address, it) }
    }
    private fun remember(address: String, origin: String) = synchronized(targetCache) { targetCache[address] = origin }

    /** A clear value the client only knows as a placeholder is a guess: the user decides (as for Spotter's own sends). */
    private suspend fun guessCheck(clientText: String, origins: Set<String>) {
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val found = (origins.ifEmpty { session.knownOrigins().toSet() }).flatMap { session.writtenInClear(it, clientText, terms, allow) }.distinct()
        if (found.isEmpty()) return
        val event = config.activity.begin("local_clear_value_check")
        val allowed = try { ClearValueGuard.handler.confirm(found) } catch (e: Exception) { config.activity.finish(event, "INTERRUPTED"); throw e }
        config.activity.finish(event, if (allowed) "APPROVED" else "DENIED")
        if (!allowed) throw PrivacyException("The call was denied locally")
    }

    /**
     * Locator searches the original traffic, so a match would confirm a guess. Placeholders and ordinary words search
     * freely; any other clear text is shown to the user first.
     */
    private suspend fun searchCheck(original: JsonObject, restored: JsonObject) {
        val term = (original["term"] as? JsonPrimitive)?.contentOrNull ?: return
        val clear = TOKEN.replace(term, " ")
        val unusual = WORD.findAll(clear).map { it.value }.filter { w ->
            !(w.all(Char::isDigit) && w.length <= 9) && w.lowercase() !in SEARCH_VOCABULARY && !HttpMasker.stopword(w) && !HttpMasker.commonWord(w.lowercase())
        }.toList()
        if (unusual.isEmpty()) return
        val shown = (restored["term"] as? JsonPrimitive)?.contentOrNull ?: term
        if (!GatewayGuard.handler.confirm("The agent wants to search all of Burp's traffic (original values) for:", listOf(shown,
                "If it did not get this text from you or from a masked result, it may be guessing: a match would confirm the guess.")))
            throw PrivacyException("The search was denied locally")
    }

    /** Requests to the target: Spotter's host approvals, with the real request shown to the user. */
    private suspend fun approveNetwork(tool: String, args: JsonObject, addresses: List<String>, targets: Set<String>) {
        val action = (args["action"] as? JsonPrimitive)?.contentOrNull ?: "send"
        if (tool == "send" && action == "websocket" && targets.isEmpty()) {
            if (!GatewayGuard.handler.confirm("The agent wants to send a WebSocket message on an open connection:", listOf(args.toString().take(600))))
                throw PrivacyException("HTTP operation was denied locally")
            return
        }
        if (targets.isEmpty()) throw PrivacyException("Could not tell which target this call reaches: name a Repeater tab or a captured request")
        for (origin in targets) {
            val uri = URI(origin)
            val shown = addresses.firstOrNull { a -> synchronized(targetCache) { targetCache[a] } == origin }?.let { a ->
                runCatching { burp.call("Read", buildJsonObject { put("path", if (a.endsWith(".request")) a else "${a.replace(PART, "")}.request") }, 30).text }.getOrNull()?.let(::unnumber)
            }
            val description = when (tool) {
                "reflect" -> "MCP: Burp reflect (one request per parameter)"
                else -> "MCP: Burp Repeater $action through Burp's MCP server"
            } + "\n" + (shown ?: args.toString().take(2000))
            if (!HttpRequestSecurity.checkHttpRequestPermission(uri.host, uri.port, config, description, api)) throw PrivacyException("HTTP operation was denied locally")
        }
    }

    /** Attacks, scans and discovery send many requests: the user confirms each one, whatever the host approvals say. */
    private suspend fun confirmActive(tool: String, action: String?, args: JsonObject, targets: Set<String>) {
        val what = when (tool) {
            "intruder" -> "an Intruder attack"
            "scan" -> when (action) { "crawl" -> "a crawl"; "live_audit" -> "a live audit"; "import_api_definition" -> "an API definition import"; else -> "a Burp Scanner scan" }
            "discover" -> "content discovery"
            "task" -> "resuming a paused task"
            else -> tool
        }
        val lines = listOf("Targets: " + targets.joinToString(", ").ifEmpty { "as set in the request or task" }, "Arguments: " + args.toString().take(800))
        if (!GatewayGuard.handler.confirm("The agent wants to start $what through Burp's MCP server:", lines)) throw PrivacyException("The call was denied locally")
    }

    /**
     * Masks Burp's output. Numbered lines (Read) keep their numbers; an HTTP message is masked as data of its target;
     * anything else line by line, each line as data of the URL it names (or of the previous one).
     */
    internal fun mask(text: String, defaultOrigin: String, itemOrigin: String? = null): String = try {
        val lines = text.split('\n')
        val numbered = lines.map { NUMBERED.matchEntire(it) }
        val isNumbered = numbered.any { it != null } && lines.indices.all { i -> numbered[i] != null || lines[i].isBlank() || lines[i].startsWith("... (") }
        if (!isNumbered) maskContent(text, defaultOrigin, itemOrigin) else {
            val index = lines.indices.filter { numbered[it] != null }
            val content = index.joinToString("\n") { numbered[it]!!.groupValues[2] }
            val masked = maskContent(content, defaultOrigin, itemOrigin).split('\n')
            if (masked.size != index.size) masked.joinToString("\n") else {
                val out = lines.toMutableList()
                index.forEachIndexed { k, i -> out[i] = numbered[i]!!.groupValues[1] + "\t" + masked[k] }
                out.joinToString("\n")
            }
        }
    } catch (e: PrivacyException) {
        "[Spotter withheld this output: it could not be masked safely (${e.message})]"
    }

    private fun maskContent(text: String, defaultOrigin: String, itemOrigin: String?): String {
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val first = text.lineSequence().firstOrNull { it.isNotBlank() }?.trimEnd('\r').orEmpty()
        if (first.startsWith("HTTP/") || MESSAGE_START.matches(first))
            return session.maskText(itemOrigin ?: hostOrigin(text) ?: defaultOrigin, text, terms, allow)
        val lines = text.split('\n')
        val owner = arrayOfNulls<String>(lines.size)
        var current = itemOrigin ?: defaultOrigin
        lines.forEachIndexed { i, line -> URL.find(line)?.let { originOf(it.value) }?.let { current = it }; owner[i] = current }
        val out = lines.toTypedArray()
        lines.indices.groupBy { owner[it]!! }.forEach { (origin, index) ->
            val masked = session.maskText(origin, index.joinToString("\n") { lines[it] }, terms, allow).split('\n')
            if (masked.size == index.size) index.forEachIndexed { k, i -> out[i] = masked[k] }
            else index.forEach { i -> out[i] = session.maskText(origin, lines[i], terms, allow).replace('\n', ' ') }
        }
        return out.joinToString("\n")
    }

    private fun cap(text: String): String {
        if (text.length <= MAX_OUTPUT) return text
        var end = text.lastIndexOf('\n', MAX_OUTPUT).let { if (it < MAX_OUTPUT / 2) MAX_OUTPUT else it }
        // Never cut a placeholder in two.
        TOKEN.findAll(text.substring(maxOf(0, end - 80), minOf(text.length, end + 80))).forEach { m ->
            val start = maxOf(0, end - 80) + m.range.first
            if (start < end && start + m.value.length > end) end = start
        }
        return text.substring(0, end) + "\n[output cut at $end of ${text.length} characters: read less at a time (offset/limit) or narrow the search]"
    }

    companion object {
        /** Burp's tools offered through Spotter, by what they do. Anything else is not offered. */
        val KINDS = mapOf(
            "Read" to Kind.READ, "comparer" to Kind.READ, "sequencer" to Kind.READ, "csrf_poc" to Kind.READ, "task" to Kind.READ,
            "locator" to Kind.SEARCH,
            "Write" to Kind.WRITE, "Edit" to Kind.WRITE, "copy" to Kind.WRITE, "move" to Kind.WRITE, "remove" to Kind.WRITE,
            "send" to Kind.NETWORK, "reflect" to Kind.NETWORK,
            "intruder" to Kind.ACTIVE, "scan" to Kind.ACTIVE, "discover" to Kind.ACTIVE)
        private fun excluded(name: String) = when {
            name.startsWith("browser") -> "pages and DOM data from the browser cannot be masked reliably"
            name == "scope" -> "the scope is the user's decision: ask them"
            name == "decoder" -> "use privacy_decode"
            name == "collaborator" -> "use privacy_collaborator_payload and privacy_collaborator_interactions"
            else -> "not reviewed for privacy yet"
        }
        private fun note(name: String) = when (KINDS[name]) {
            Kind.NETWORK -> "requests to the target are approved by the user in Burp"
            Kind.ACTIVE -> "the user confirms every attack, scan or discovery"
            Kind.SEARCH -> "searching for clear text other than ordinary words asks the user first"
            Kind.WRITE -> "only ${WRITABLE_ROOTS.joinToString(", ")} can be changed"
            else -> "the output is masked"
        }
        val BLOCKED_ROOTS = listOf("burp.cookie_jar", "burp.session", "burp.datasets")
        val WRITABLE_ROOTS = listOf("burp.repeater", "burp.notes", "burp.organizer")
        private val INTERNAL_ARGUMENTS = setOf("context", "llm_model")
        /** Testing vocabulary searched freely in the traffic: it names no person, client or secret. */
        private val SEARCH_VOCABULARY = setOf("password", "passwd", "pwd", "token", "secret", "admin", "administrator", "login", "logout", "signin", "signup",
            "session", "csrf", "xsrf", "jwt", "bearer", "api", "apikey", "auth", "oauth", "saml", "sso", "otp", "mfa", "debug", "stack", "trace", "stacktrace",
            "exception", "error", "sql", "sqlstate", "select", "union", "script", "alert", "onerror", "onload", "eval", "redirect", "callback", "upload",
            "download", "graphql", "swagger", "openapi", "internal", "test", "dev", "staging", "prod", "version", "key", "cookie", "xss", "ssrf", "xxe",
            "idor", "role", "roles", "permission", "permissions", "reset", "forgot", "verify", "token_use", "phpinfo", "env", "config", "backup", "git",
            "http", "https", "json", "xml", "html", "javascript", "iframe", "postmessage", "localstorage", "sessionstorage", "innerhtml", "document")
        const val MAX_OUTPUT = 30_000
        const val FALLBACK_ORIGIN = "https://unknown.invalid:443"
        private val TOKEN = Regex(HttpMasker.TOKEN_PATTERN)
        private val WORD = Regex("[A-Za-z0-9]{3,}")
        private val NUMBERED = Regex("^( *\\d+)\\t(.*)$")
        private val MESSAGE_START = Regex("[A-Za-z]{1,20} \\S+ HTTP/[0-9.]+")
        private val URL = Regex("(?i)\\b(?:https?|wss?)://[^\\s\"'<>`\\\\]+")
        private val SITEMAP = Regex("^burp\\.sitemap\\[\"([^\"]+)\"]")
        /** Addresses of one item (a tab, a history entry, an Organizer item) or of one of its parts. */
        private val ITEM = Regex("^burp\\.(repeater|proxy|organizer|intruder|websockets|tasks|issues)[.\\[]")
        private val PART = Regex("\\.(request|response|target|notes|status|settings)$")
        private fun originOf(url: String): String? = runCatching {
            val scheme = url.substringBefore("://").lowercase().let { if (it == "ws") "http" else if (it == "wss") "https" else it }
            PrivacySession.origin(scheme + "://" + url.substringAfter("://").substringBefore('/').substringBefore('?').substringBefore('#') + "/")
        }.getOrNull()
        /** Origin from a request's Host header: https unless the port is 80. */
        internal fun hostOrigin(request: String): String? {
            val host = Regex("(?im)^Host:[ \\t]*([^\\s]+)").find(request)?.groupValues?.get(1) ?: return null
            return originOf((if (host.endsWith(":80")) "http://" else "https://") + host)
        }
        private fun unnumber(text: String) = text.lines().joinToString("\n") { NUMBERED.matchEntire(it)?.groupValues?.get(2) ?: it }
        private val MORE = Regex("read further with offset (\\d+)")
        /** Burp shows messages with LF and one extra final line break: back to CRLF headers, body unchanged. */
        internal fun crlf(message: String): String {
            val text = message.removeSuffix("\n")
            val split = text.indexOf("\n\n")
            if (split < 0) return text.replace("\n", "\r\n") + "\r\n\r\n"
            return text.substring(0, split).replace("\n", "\r\n") + "\r\n\r\n" + text.substring(split + 2)
        }
        /**
         * The value of token [name] in a raw HTTP response: a Set-Cookie cookie, a header, a JSON field or a name=value
         * pair in the body. Local only: the value never leaves Burp.
         */
        fun tokenFrom(response: String, name: String): String? {
            val split = response.indexOf("\r\n\r\n").let { if (it < 0) response.indexOf("\n\n") else it }
            val head = if (split < 0) response else response.substring(0, split)
            val body = if (split < 0) "" else response.substring(split).trimStart()
            val quoted = Regex.escape(name)
            Regex("(?im)^Set-Cookie:[ \\t]*$quoted=([^;\\r\\n]*)").find(head)?.let { return it.groupValues[1].trim().ifEmpty { null } }
            Regex("(?im)^$quoted:[ \\t]*([^\\r\\n]+)").find(head)?.let { return it.groupValues[1].trim() }
            Regex("\"$quoted\"\\s*:\\s*\"([^\"]{1,4000})\"").find(body)?.let { return it.groupValues[1] }
            return Regex("(?<![A-Za-z0-9_])$quoted=([^&;\\s\"'<>]{1,4000})").find(body)?.groupValues?.get(1)
        }
    }
}
