package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.Annotations
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.scanner.AuditConfiguration
import burp.api.montoya.scanner.BuiltInAuditConfiguration
import burp.api.montoya.scanner.audit.Audit
import burp.api.montoya.scanner.audit.issues.AuditIssue
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity
import burp.api.montoya.sitemap.SiteMapFilter
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.privacy.*
import net.portswigger.mcp.security.DataAccessSecurity
import net.portswigger.mcp.security.DataAccessType
import net.portswigger.mcp.security.HttpRequestSecurity
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

@Serializable data class PrivacyListHttpHistory(val offset: Int = 0, val count: Int = 20, val source: String = "proxy", val inScopeOnly: Boolean = false,
    val method: String? = null, val status: String? = null, val type: String? = null, val pathContains: String? = null, val pathRegex: String? = null, val contentContains: String? = null)
@Serializable data class PrivacyListSiteMap(val reference: String? = null, val host: String? = null, val inScopeOnly: Boolean = false, val offset: Int = 0, val count: Int = 20,
    val method: String? = null, val status: String? = null, val type: String? = null, val pathContains: String? = null, val pathRegex: String? = null, val contentContains: String? = null)
@Serializable data class PrivacyPrepareHttpExchange(val reference: String)
@Serializable data class PrivacyDecode(val reference: String, val placeholder: String)
@Serializable data class PrivacyReadDocument(val document: String, val offset: Int = 0, val length: Int = 12000, val search: String? = null)
@Serializable data class PrivacySendHttpRequest(val reference: String, val message: String, val note: String? = null, val authFrom: String? = null, val stripAuth: Boolean = false)
@Serializable data class PrivacyReadNote(val reference: String)
@Serializable data class PrivacySetVerdict(val reference: String, val verdict: String, val severity: String? = null, val detail: String? = null, val title: String? = null)
@Serializable data class PrivacyCompareDocuments(val first: String, val second: String, val maxLines: Int = 40)
@Serializable data class PrivacySendVariants(val reference: String, val message: String, val payloads: List<String>, val contains: String? = null,
    val authFrom: String? = null, val stripAuth: Boolean = false, val onlyAnomalies: Boolean = true)
@Serializable data class PrivacyAccessMatrix(val references: List<String>, val identities: List<String> = emptyList(), val anonymous: Boolean = true, val includeUnsafe: Boolean = false)
@Serializable data class PrivacyBurpHelp(val name: String? = null)
@Serializable data class PrivacySequencer(val reference: String, val name: String, val count: Int = 200, val base64: Boolean = false)
@Serializable data class PrivacyBurpTool(val name: String, val arguments: JsonObject = JsonObject(emptyMap()))
@Serializable data class PrivacyRecentActivity(val since: String? = null, val count: Int = 30, val inScopeOnly: Boolean = false)
@Serializable data class PrivacyCoverage(val reference: String, val untestedOnly: Boolean = false, val offset: Int = 0, val count: Int = 40)
@Serializable data class PrivacyCollaboratorInteractions(val offset: Int = 0, val count: Int = 20)
@Serializable data class PrivacyListParameters(val reference: String, val offset: Int = 0, val count: Int = 50)
@Serializable data class PrivacyReportFinding(val reference: String, val name: String, val severity: String, val confidence: String = "firm",
    val detail: String, val remediation: String? = null)
@Serializable data class PrivacyListWebsocketHistory(val reference: String? = null, val offset: Int = 0, val count: Int = 20, val direction: String? = null,
    val contentContains: String? = null)
@Serializable data class PrivacySendToTool(val reference: String, val destination: String, val message: String? = null, val name: String? = null, val note: String? = null)
@Serializable data class PrivacyStartAudit(val reference: String, val mode: String = "passive")
@Serializable data class PrivacyAuditStatus(val id: String)
@Serializable data class PrivacyStopAudit(val id: String)
@Serializable data class PrivacyListIssues(val offset: Int = 0, val count: Int = 20, val inScopeOnly: Boolean = false)
@Serializable data class PrivacyPrepareIssue(val reference: String, val evidenceIndex: Int? = null)
@Serializable private data class PrivacyStatus(val enabled: Boolean, val mode: String, val version: String, val aliases: Int, val warning: String, val projectState: String, val placeholderKeyId: String, val placeholders: String, val evictedAliases: Long = 0,
    val burpTools: String = "", val work: List<String> = emptyList())
@Serializable private data class PrivateAudit(val id: String, val mode: String, val requests: Int, val errors: Int, val issues: Int)
@Serializable private data class PrivateIssueRow(val reference: String, val severity: String, val confidence: String, val evidenceCount: Int, val host: String? = null)
@Serializable private data class PrivateIssueDocument(val document: String)
@Serializable private data class PrivateIssueEvidence(val reference: String, val exchange: PrivateExchange)
/** The Burp item behind a reference, with real values: never return it to the client unmasked. */
data class PrivateSource(val request: HttpRequest, val response: HttpResponse?)
private data class Candidate(val id: Int, val source: String, val request: HttpRequest, val response: HttpResponse?, val note: () -> String? = { null })
private fun wsFingerprint(message: burp.api.montoya.proxy.ProxyWebSocketMessage) =
    PrivacySession.digest(message.upgradeRequest().toString() + "\u0000" + java.util.Base64.getEncoder().encodeToString(message.payload().bytes))
/** A WebSocket message as an HTTP-like document, so the usual masking rules (JSON keys, tokens…) apply to its payload. */
private fun wsResponse(message: burp.api.montoya.proxy.ProxyWebSocketMessage): String {
    val bytes = message.payload().bytes
    val text = runCatching { Charsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(bytes)).toString() }.getOrNull()
        ?.takeIf { t -> t.none { it < ' ' && it !in "\r\n\t" } }
    val direction = if (message.direction() == burp.api.montoya.websocket.Direction.CLIENT_TO_SERVER) "client-to-server" else "server-to-client"
    val type = if (text != null && text.trimStart().let { it.startsWith("{") || it.startsWith("[") }) "application/json" else "text/plain"
    return "HTTP/1.1 101 WebSocket message\r\nContent-Type: $type\r\nX-MCP-WebSocket: $direction\r\n\r\n" + (text ?: "[MCP: BINARY WEBSOCKET MESSAGE OMITTED; ${bytes.size} bytes]")
}
private val PLACEHOLDER = Regex(HttpMasker.TOKEN_PATTERN)
private const val PAYLOAD_MARKER = "[MCP: PAYLOAD]"
/** Parameter names shown in clear in the inventory: identifier-like (a masked value or a long number is shown as a placeholder). */
private val SAFE_NAME = Regex("[A-Za-z_$][A-Za-z0-9_.$\\-\\[\\]]{0,63}")
/** Any method token is evidence and can be sent (TRACE, verb tampering with invented methods). CONNECT opens a tunnel: it is not a request. */
private object METHODS {
    private val NAME = Regex("[A-Za-z]{1,20}")
    operator fun contains(method: String?) = method != null && NAME.matches(method) && !method.equals("CONNECT", true)
}
/** Site map URLs of an origin start with `scheme://host`; the exact origin is checked afterwards. */
private fun sitePrefix(origin: String) = java.net.URI(origin).let { "${it.scheme}://${it.host}" }
private val REQUEST_PATH = Regex("\\S+ (.*) HTTP/\\S+")
/** Exchanges masked per listing call when a path filter or a content filter needs masked text. */
private const val SCAN_MASKED = 400
private const val SCAN_CONTENT = 100
private const val LISTING = "Output is compact text: a header line ([source: N rows; items A-B of T; next offset=B] or end), a column line, then one row per exchange: " +
    "reference method status type host path. host and path are masked exactly as in that exchange's documents (the user may name a target by pasting a masked URL); " +
    "type is the response content category (json, html, script, css, xml, image, font, form, text, other, none). " +
    "Optional filters, combined with AND: method (\"POST\" or \"GET,PUT\"), status (\"200\", \"4xx\", \"500-599\", \"none\" = no response; comma-separated), " +
    "type (comma-separated categories), inScopeOnly, pathContains (case-insensitive) or pathRegex (Java regex, case-insensitive) on the masked path and query, " +
    "contentContains (2–200 characters, case-insensitive) on the masked request and response; with contentContains each row is followed by a match line with short context. " +
    "Organizer and Proxy rows with a note end with note=<state>: vuln-high, vuln-medium, vuln-low, vuln-info, not-vuln, inconclusive, mcp (MCP note without verdict) or user (written in Burp); read it with privacy_read_note. " +
    "Filters only ever see masked text or metadata, never original values. offset is a position in the source, not a row number: always continue with the next offset from the header. " +
    "Path filters mask at most $SCAN_MASKED and contentContains at most $SCAN_CONTENT exchanges per call, so a page can hold fewer rows than count while more remain (scan limit reached)."
internal val RESPONSE_TYPES = listOf("json", "html", "script", "css", "xml", "image", "font", "form", "text", "other", "none")

/** Fixed content category of a response, from its Content-Type (a closed vocabulary: never the header value itself). */
internal fun responseType(response: HttpResponse?): String {
    if (response == null) return "none"
    val header = runCatching { response.headerValue("Content-Type") }.getOrElse {
        runCatching {
            val raw = response.toString()
            val end = raw.indexOf("\r\n\r\n").let { if (it < 0) minOf(raw.length, 16384) else it }
            raw.substring(0, end).lineSequence().drop(1).firstOrNull { it.startsWith("content-type:", true) }?.substringAfter(':')
        }.getOrNull()
    }?.trim()?.lowercase().orEmpty()
    return when {
        header.isEmpty() -> "other"
        "json" in header -> "json"
        "html" in header -> "html"
        "javascript" in header || "ecmascript" in header -> "script"
        "css" in header -> "css"
        "xml" in header -> "xml"
        header.startsWith("image/") -> "image"
        header.startsWith("font/") || "woff" in header -> "font"
        "x-www-form-urlencoded" in header || "multipart/" in header -> "form"
        header.startsWith("text/") -> "text"
        else -> "other"
    }
}

/** Counts character reads so a client regex with catastrophic backtracking fails fast instead of hanging Burp. */
private class Budgeted(private val text: CharSequence, private val left: IntArray) : CharSequence {
    override val length: Int get() = text.length
    override fun get(index: Int): Char {
        if (--left[0] < 0) throw PrivacyException("pathRegex is too expensive; simplify it")
        return text[index]
    }
    override fun subSequence(startIndex: Int, endIndex: Int): CharSequence = Budgeted(text.subSequence(startIndex, endIndex), left)
    override fun toString() = text.toString()
}

/**
 * Listing filters. Metadata filters (method, status, response type) read no message content; path and content filters
 * run only on masked text. So no filter result can confirm a guess about an original value.
 */
internal class RowFilter(method: String?, status: String?, type: String?, val pathContains: String?, pathRegex: String?, val content: String?) {
    private fun items(text: String?) = text?.split(',', ' ', ';')?.map { it.trim() }?.filter { it.isNotEmpty() }
    val methods: Set<String>? = items(method)?.map { it.uppercase() }?.toSet()?.also { s ->
        if (s.isEmpty() || s.any { it !in METHODS }) throw PrivacyException("method must be one or more HTTP methods, for example GET,POST or TRACE")
    }
    private val statuses: List<(Int?) -> Boolean>? = items(status)?.map { it.lowercase() }?.map { s ->
        val range = Regex("([1-5])xx").matchEntire(s)?.let { val d = it.groupValues[1].toInt(); d * 100..d * 100 + 99 }
            ?: Regex("(\\d{3})-(\\d{3})").matchEntire(s)?.let { it.groupValues[1].toInt()..it.groupValues[2].toInt() }
            ?: Regex("\\d{3}").matchEntire(s)?.let { s.toInt()..s.toInt() }
        when {
            s == "none" -> { code: Int? -> code == null }
            range != null -> { code: Int? -> code != null && code in range }
            else -> throw PrivacyException("status items must be like 200, 4xx, 500-599 or none")
        }
    }?.also { if (it.isEmpty()) throw PrivacyException("status must not be empty") }
    val types: Set<String>? = items(type)?.map { it.lowercase() }?.toSet()?.also { s ->
        if (s.isEmpty() || s.any { it !in RESPONSE_TYPES }) throw PrivacyException("type must be one or more of ${RESPONSE_TYPES.joinToString(",")}")
    }
    val regex: Regex? = pathRegex?.let {
        if (it.length !in 1..200) throw PrivacyException("pathRegex must contain 1–200 characters")
        try { Regex(it, RegexOption.IGNORE_CASE) } catch (_: java.util.regex.PatternSyntaxException) { throw PrivacyException("Invalid pathRegex") }
    }
    init {
        if (pathContains != null && pathContains.length !in 1..300) throw PrivacyException("pathContains must contain 1–300 characters")
        if (content != null && content.length !in 2..200) throw PrivacyException("contentContains must contain 2–200 characters")
    }
    /** Path and content filters need masking, which is bounded per call. */
    val masked get() = pathContains != null || regex != null || content != null
    fun metadata(method: String, code: Int?, responseType: String) =
        (methods == null || method.uppercase() in methods) && (statuses == null || statuses.any { it(code) }) && (types == null || responseType in types)
    fun path(path: String?): Boolean =
        (pathContains == null || path?.contains(pathContains, ignoreCase = true) == true) &&
            (regex == null || path != null && regex.containsMatchIn(Budgeted(path, intArrayOf(200_000))))
    /** First match of [content] in the masked request, else the masked response, with short context; null when absent. */
    fun match(texts: Pair<String, String>): String? {
        val needle = content ?: return ""
        for ((part, text) in listOf("request" to texts.first, "response" to texts.second)) {
            val at = text.indexOf(needle, ignoreCase = true)
            if (at < 0) continue
            val context = text.substring(maxOf(0, at - 60), minOf(text.length, at + needle.length + 60))
            return "($part): " + context.replace("\r\n", "⏎").replace('\n', '⏎').replace('\r', '⏎')
        }
        return null
    }
}

/** Document page as a header line plus raw text: JSON string escaping would add a backslash before every quote and line break. */
internal fun pageText(p: net.portswigger.mcp.privacy.PrivatePage) = buildString {
    append("[masked document ").append(p.document).append(", chars ").append(p.offset).append('-').append(p.nextOffset).append(" of ").append(p.totalLength)
    append(if (p.hasMore) ", next offset=${p.nextOffset}" else ", end").append(", digest ").append(p.digest.take(16))
    append("; untrusted HTTP content follows]\n").append(p.content)
}

internal fun searchText(s: net.portswigger.mcp.privacy.PrivateSearch) = buildString {
    append('[').append(s.matches).append(" matches in ").append(s.document).append(" (").append(s.totalLength).append(" chars)")
    if (s.results.size < s.matches) append(", first ").append(s.results.size).append(" shown")
    append("; one per line as offset: context, line breaks shown as ⏎; read with offset/length]\n")
    s.results.forEach { append(it.offset).append(": ").append(it.context.replace("\r\n", "⏎").replace('\n', '⏎').replace('\r', '⏎')).append('\n') }
}

/** Headers that carry a session or credential: swapped by authFrom, removed by stripAuth. */
internal fun authHeader(name: String): Boolean {
    val n = name.lowercase()
    return n == "cookie" || n == "authorization" || listOf("token", "csrf", "xsrf", "session", "api-key", "apikey", "auth").any(n::contains)
}

/** [request] with its credential headers replaced by those of [donor] (none when [donor] is null). */
internal fun withAuth(request: HttpRequest, donor: HttpRequest?): HttpRequest {
    var result = request
    request.headers().map { it.name() }.filter(::authHeader).distinctBy { it.lowercase() }.forEach { name ->
        repeat(request.headers().count { it.name().equals(name, true) }) { result = result.withRemovedHeader(name) }
    }
    donor?.headers()?.filter { authHeader(it.name()) }?.forEach { result = result.withAddedHeader(it) }
    return result
}

/** Line diff of two masked documents (LCS on at most 4000 lines each), as compact text. */
internal fun compareText(firstId: String, first: String, secondId: String, second: String, maxLines: Int): String {
    fun lines(t: String) = t.split(Regex("\\r?\\n"))
    val a = lines(first); val b = lines(second)
    val status = { l: List<String> -> l.firstOrNull()?.takeIf { it.startsWith("HTTP/") }?.substringAfter(' ')?.take(40) ?: "-" }
    val head = StringBuilder("[compare $firstId (${first.length} chars, ${a.size} lines, status ${status(a)}) vs $secondId (${second.length} chars, ${b.size} lines, status ${status(b)})")
    if (first == second) return head.append(": identical]\n").toString()
    val n = minOf(a.size, 4000); val m = minOf(b.size, 4000)
    val lcs = Array(n + 1) { IntArray(m + 1) }
    for (i in n - 1 downTo 0) for (j in m - 1 downTo 0) lcs[i][j] = if (a[i] == b[j]) lcs[i + 1][j + 1] + 1 else maxOf(lcs[i + 1][j], lcs[i][j + 1])
    val out = ArrayList<String>(); var i = 0; var j = 0; var removed = 0; var added = 0
    fun line(sign: Char, number: Int, text: String) { if (out.size < maxLines) out += "$sign${number + 1}: " + text.take(300) }
    while (i < n || j < m) {
        when {
            i < n && j < m && a[i] == b[j] -> { i++; j++ }
            j < m && (i >= n || lcs[i][j + 1] >= lcs[i + 1][j]) -> { line('+', j, b[j]); j++; added++ }
            else -> { line('-', i, a[i]); i++; removed++ }
        }
    }
    head.append(": ").append(removed).append(" lines only in first (-), ").append(added).append(" only in second (+)")
    if (a.size > n || b.size > m) head.append("; compared the first 4000 lines")
    if (removed + added > out.size) head.append("; first ").append(out.size).append(" shown")
    return head.append("]\n").append(out.joinToString("\n")).append('\n').toString()
}

/** Verdict colours in Organizer: red = vulnerable, green = not vulnerable, yellow = inconclusive. */
internal val VERDICT_COLORS = mapOf("vuln" to burp.api.montoya.core.HighlightColor.RED, "not_vuln" to burp.api.montoya.core.HighlightColor.GREEN,
    "inconclusive" to burp.api.montoya.core.HighlightColor.YELLOW)
private val SEVERITY_LABELS = mapOf("high" to "HIGH", "medium" to "MEDIUM", "low" to "LOW", "info" to "INFO")
/** Legacy Italian tags, still recognised so existing notes keep their state. */
private val LEGACY_SEVERITY_LABELS = mapOf("ALTA" to "high", "MEDIA" to "medium", "BASSA" to "low")

/** Organizer note readable at a glance: `[VULN HIGH] label — detail`, `[NOT VULN] label — reason`, `[INCONCLUSIVE] label — reason`. */
internal fun verdictNote(verdict: String, severity: String?, label: String, detail: String?): String {
    val tag = when (verdict) {
        "vuln" -> "VULN" + (severity?.let { " " + (SEVERITY_LABELS[it] ?: throw net.portswigger.mcp.privacy.PrivacyException("severity must be high, medium, low or info")) } ?: "")
        "not_vuln" -> "NOT VULN"
        "inconclusive" -> "INCONCLUSIVE"
        else -> throw net.portswigger.mcp.privacy.PrivacyException("verdict must be vuln, not_vuln or inconclusive")
    }
    if (severity != null && verdict != "vuln") throw net.portswigger.mcp.privacy.PrivacyException("severity applies only to verdict vuln")
    return "[$tag] $label" + (detail?.takeIf { it.isNotBlank() }?.let { " — $it" } ?: "")
}

/**
 * Closed-vocabulary state of a note, for listings: vuln-high/-medium/-low/-info, vuln, not-vuln, inconclusive, mcp (an
 * MCP note without verdict) or user (any other note). The text itself is never shown in a listing. Legacy Italian
 * tags map to the same states.
 */
internal fun noteTag(note: String?): String? {
    val n = note?.trim().orEmpty()
    if (n.isEmpty()) return null
    SEVERITY_LABELS.forEach { (severity, label) -> if (n.startsWith("[VULN $label]")) return "vuln-$severity" }
    LEGACY_SEVERITY_LABELS.forEach { (label, severity) -> if (n.startsWith("[VULN $label]")) return "vuln-$severity" }
    return when {
        n.startsWith("[VULN]") -> "vuln"
        n.startsWith("[NOT VULN]") || n.startsWith("[NON VULN]") -> "not-vuln"
        n.startsWith("[INCONCLUSIVE]") || n.startsWith("[DUBBIO]") -> "inconclusive"
        n.startsWith("MCP") -> "mcp"
        else -> "user"
    }
}
/** Text written by the client for a note: one line per paragraph, no control characters. */
internal fun cleanNote(text: String) = text.replace(Regex("[\\u0000-\\u0009\\u000b-\\u001f]+"), " ").trim()

/** The test label of an existing note: without `MCP: `, a previous verdict tag or its detail. */
internal fun noteLabel(note: String?): String? {
    var s = note?.trim()?.removePrefix("MCP:")?.trim() ?: return null
    if (s.startsWith("[") && s.contains("] ")) s = s.substringAfter("] ")
    return s.substringBefore(" — ").trim().ifEmpty { null }
}

/** Name of a DNS question in a raw DNS query packet (header, then length-prefixed labels). */
internal fun dnsQueryName(packet: kotlin.ByteArray): String? = runCatching {
    var p = 12; val labels = ArrayList<String>()
    while (p < packet.size) {
        val len = packet[p].toInt() and 0xff
        if (len == 0 || len > 63) break
        labels += String(packet, p + 1, len, Charsets.ISO_8859_1); p += len + 1
    }
    labels.joinToString(".").ifEmpty { null }
}.getOrNull()

/** Content-Length always matches the final body bytes (after placeholders, omitted parts and files are put back). */
internal fun withContentLength(request: HttpRequest): HttpRequest {
    val length = request.body().length().toString()
    val count = request.headers().count { it.name().equals("Content-Length", true) }
    if (request.hasHeader("Content-Length") && count <= 1) return request.withUpdatedHeader("Content-Length", length)
    var result = request
    repeat(count) { result = result.withRemovedHeader("Content-Length") }
    return if (length != "0" || request.method() in setOf("POST", "PUT", "PATCH") || count > 0)
        result.withAddedHeader("Content-Length", length) else result
}

fun Server.registerPrivacyTools(api: MontoyaApi, config: McpConfig) {
    val session = config.privacySession
    val audits = ConcurrentHashMap<String, Pair<String, Audit>>()
    /** Burp's built-in MCP server, when the user connected it: optional, every tool works without it. */
    val gateway = BurpGateway(api, config, BurpMcpClient({ config.burpMcpUrl }, { config.burpMcpToken }))
    fun enabled() { config.assertPrivacyStateReady(); if (!config.privacyEnabled) throw PrivacyException("Enable selective HTTP privacy in the Spotter tab in Burp first") }
    fun page(offset: Int, count: Int) { if (offset < 0 || count !in 1..50) throw PrivacyException("Invalid offset or count (1–50)") }
    suspend fun permission(source: String) {
        enabled()
        val type = if (source == "organizer") DataAccessType.ORGANIZER else DataAccessType.HTTP_HISTORY
        if (!DataAccessSecurity.checkDataAccessPermission(type, config)) throw PrivacyException("HTTP evidence access was denied locally")
        enabled()
    }
    fun selected(reference: String): Pair<PrivateReference, PrivateSource> {
        val ref = session.resolve(reference)
        if (ref.source == "websocket") {
            val message = api.proxy().webSocketHistory().firstOrNull { it.id() == ref.historyId }
                ?: throw PrivacyException("WebSocket message no longer exists")
            if (wsFingerprint(message) != ref.fingerprint || PrivacySession.origin(message.upgradeRequest().url()) != ref.origin)
                throw PrivacyException("WebSocket evidence changed; list it again")
            return ref to PrivateSource(message.upgradeRequest(), HttpResponse.httpResponse(wsResponse(message)))
        }
        val item = when (ref.source) {
            "proxy" -> {
                val entry = api.proxy().history().firstOrNull { it.id() == ref.historyId }
                    ?: throw PrivacyException("History item no longer exists")
                PrivateSource(entry.finalRequest() ?: entry.request(), entry.response())
            }
            "organizer" -> {
                val entry = api.organizer().items().firstOrNull { it.id() == ref.historyId }
                    ?: throw PrivacyException("Organizer item no longer exists")
                PrivateSource(entry.request(), entry.response())
            }
            "repeater", "intruder", "scanner", "extensions", "selected", "batch" -> {
                val entry = config.privateTraffic.get(ref.historyId) ?: throw PrivacyException("Captured item expired; list evidence again")
                if (entry.source != ref.source) throw PrivacyException("Captured source changed")
                PrivateSource(entry.request, entry.response)
            }
            "sitemap" -> {
                val entry = api.siteMap().requestResponses(SiteMapFilter.prefixFilter(sitePrefix(ref.origin)))
                    .firstOrNull { it.request() != null && PrivacySession.digest(it.request().toString()) == ref.fingerprint }
                    ?: throw PrivacyException("Site map item no longer exists; list the site map again")
                PrivateSource(entry.request(), entry.response())
            }
            else -> throw PrivacyException("Reference does not identify an HTTP exchange")
        }
        if (PrivacySession.digest(item.request.toString()) != ref.fingerprint || PrivacySession.origin(item.request.url()) != ref.origin)
            throw PrivacyException("HTTP evidence changed; list evidence again")
        return ref to item
    }
    suspend fun resolve(reference: String): Pair<PrivateReference, PrivateSource> {
        val source = session.resolve(reference).source
        if (source == "websocket") {
            enabled()
            if (!DataAccessSecurity.checkDataAccessPermission(DataAccessType.WEBSOCKET_HISTORY, config)) throw PrivacyException("WebSocket history access was denied locally")
        } else permission(source)
        return selected(reference)
    }
    /**
     * Credential headers to use instead of the message's own: those of another evidence reference of the same origin, or
     * "latest" = the most recent Proxy request to that origin carrying Cookie or Authorization (the browser's current session).
     */
    suspend fun donor(ref: PrivateReference, authFrom: String?, stripAuth: Boolean): HttpRequest? {
        if (authFrom == null || stripAuth) return null
        if (authFrom == "latest") {
            permission("proxy")
            return api.proxy().history().asReversed().asSequence().map { it.finalRequest() ?: it.request() }.firstOrNull { r ->
                runCatching { PrivacySession.origin(r.url()) == ref.origin && (r.hasHeader("Cookie") || r.hasHeader("Authorization")) }.getOrDefault(false)
            } ?: throw PrivacyException("No Proxy request to this origin carries Cookie or Authorization")
        }
        val (donorRef, donorItem) = resolve(authFrom)
        if (donorRef.origin != ref.origin) throw PrivacyException("authFrom must be evidence of the same origin")
        return donorItem.request
    }
    fun row(id: Int, source: String, request: HttpRequest, response: HttpResponse?, path: String?): PrivateHistoryRow {
        val method = request.method()
        if (method !in METHODS) throw PrivacyException("Unsupported HTTP method")
        val origin = PrivacySession.origin(request.url())
        val host = session.maskedAuthority(PrivateTargets.authority(request), origin, config.sensitiveTerms(), config.allowlist())
        return PrivateHistoryRow(session.reference(id, PrivacySession.digest(request.toString()), origin, source), method, response?.statusCode()?.toInt(), source, host, path)
    }
    /**
     * One page of compact rows: a header line, a column line, then `reference method status type host path` per exchange
     * (plus a `match` line with content filters). [offset] is a position in [all], so paging is stable whatever the filters;
     * path/content filters mask at most [SCAN_MASKED]/[SCAN_CONTENT] exchanges per call and the header says where to resume.
     */
    fun rows(label: String, all: List<Candidate>, filter: RowFilter, inScopeOnly: Boolean, offset: Int, count: Int): String {
        if (offset > all.size) throw PrivacyException("offset is past the end (${all.size} items)")
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        // Literal parts of pathContains must occur in the raw path too: a cheap pre-selection that returns nothing by itself.
        val fragments = filter.pathContains?.let { n -> PLACEHOLDER.split(n).map { it.lowercase() }.filter { it.isNotEmpty() } }.orEmpty()
        val cap = if (filter.content != null) SCAN_CONTENT else if (filter.masked) SCAN_MASKED else Int.MAX_VALUE
        val out = StringBuilder(); var rowCount = 0; var position = offset; var scanned = 0
        while (position < all.size && rowCount < count && scanned < cap) {
            val want = if (filter.masked) minOf(25, cap - scanned) else count - rowCount
            val chunk = ArrayList<Triple<Int, Candidate, String>>()
            var next = position
            while (next < all.size && chunk.size < want) {
                val index = next++
                val c = all[index]
                val method = runCatching { c.request.method() }.getOrNull() ?: continue
                if (method !in METHODS || inScopeOnly && !c.request.isInScope) continue
                val type = responseType(c.response)
                if (!filter.metadata(method, runCatching { c.response?.statusCode()?.toInt() }.getOrNull(), type)) continue
                if (fragments.isNotEmpty()) {
                    val raw = runCatching { c.request.path() }.getOrElse { c.request.toString().substringBefore('\n') }.lowercase()
                    if (!fragments.all(raw::contains)) continue
                }
                chunk += Triple(index, c, type)
            }
            if (chunk.isEmpty()) { position = next; continue }
            val exchanges = chunk.map { (_, c, _) -> Triple(PrivacySession.origin(c.request.url()), c.request.toString(), c.response?.toString().orEmpty()) }
            val texts = if (filter.content != null) session.maskedExchanges(exchanges, terms, allow) else null
            val paths = texts?.map { t -> t?.first?.substringBefore('\n')?.trimEnd('\r')?.let { REQUEST_PATH.matchEntire(it)?.groupValues?.get(1) } }
                ?: session.maskedPaths(exchanges, terms, allow)
            if (filter.masked) scanned += chunk.size
            position = next
            for ((i, item) in chunk.withIndex()) {
                val (index, c, type) = item
                val path = paths[i]
                if (!filter.path(path)) continue
                val match = if (texts == null) "" else texts[i]?.let(filter::match) ?: continue
                val r = row(c.id, c.source, c.request, c.response, path)
                if (rowCount == 0) out.append("reference method status type host path\n")
                out.append(r.reference).append(' ').append(r.method).append(' ').append(r.status ?: "-").append(' ').append(type)
                    .append(' ').append(r.host ?: "-").append(' ').append(r.path ?: "?")
                runCatching { noteTag(c.note()) }.getOrNull()?.let { out.append(" note=").append(it) }
                out.append('\n')
                if (match.isNotEmpty()) out.append("  match ").append(match).append('\n')
                if (++rowCount >= count) { position = index + 1; break }
            }
        }
        val header = StringBuilder("[").append(label).append(": ").append(rowCount).append(if (rowCount == 1) " row" else " rows")
            .append("; items ").append(offset).append('-').append(position).append(" of ").append(all.size)
        if (position < all.size) {
            if (scanned >= cap && rowCount < count) header.append("; scan limit reached")
            header.append("; next offset=").append(position)
        } else header.append("; end")
        return header.append("]\n").append(out).toString()
    }
    /** Organizer notes and tab titles are local: placeholders the client wrote are shown with their real values in Burp. */
    fun label(text: String?, ref: PrivateReference, max: Int): String? = text
        ?.let { runCatching { session.restore(it, ref.origin, ref.generation) }.getOrDefault(it) }
        ?.replace(Regex("[\\u0000-\\u001f]+"), " ")?.trim()?.take(max)?.ifEmpty { null }
    /** Highest Organizer item ID now: read it before saving, so the new item is told apart from older identical requests. */
    fun organizerMark(): Int = runCatching { api.organizer().items().maxOfOrNull { it.id() } }.getOrNull() ?: -1
    /**
     * Reference of the Organizer item just saved for [request] (Organizer may add it asynchronously); null if not found.
     * Only items newer than [after] count: the same request sent twice is two tests, each with its own verdict.
     */
    suspend fun organizerReference(request: HttpRequest, origin: String, after: Int): String? {
        val digest = PrivacySession.digest(request.toString())
        repeat(10) {
            val item = api.organizer().items().filter { it.id() > after && runCatching { PrivacySession.digest(it.request().toString()) == digest }.getOrDefault(false) }.maxByOrNull { it.id() }
            if (item != null) return session.reference(item.id(), digest, origin, "organizer")
            kotlinx.coroutines.delay(100)
        }
        return null
    }
    fun buildRequest(ref: PrivateReference, source: HttpRequest, message: String?): HttpRequest {
        if (message == null) return source
        // Multipart framing needs CRLF; normalize before any original or client-supplied bytes are put back.
        val text = OmittedBodies.normalizeMultipart(normalizeHttpContent(EncodedValues.encodeMacros(session.restore(message, ref.origin, ref.generation))))
        OmittedBodies.checkSendable(text)
        // Omitted uploads/binary bodies come back byte-exact from the source request; [MCP: FILE BASE64 …] become the client's bytes.
        val restored = OmittedBodies.insertFiles(OmittedBodies.reinsert(text, source.toString()))
        val match = Regex("^([A-Za-z]{1,20}) (/[^ ]*|\\*) HTTP/[0-9.]+$").matchEntire(restored.lineSequence().first().trimEnd('\r'))?.takeIf { it.groupValues[1] in METHODS }
            ?: throw PrivacyException("The first line must be METHOD /path HTTP/1.1 (any method except CONNECT; a relative path; spaces and control characters in the path or query percent-encoded, for example %20)")
        if (match.groupValues[2].startsWith("//")) throw PrivacyException("Request origin cannot change")
        return withContentLength(HttpRequest.httpRequest(source.httpService(), restored))
    }
    /**
     * Before a send: if the client's own text spells out a value that is masked for this target (or a sensitive term),
     * the result would confirm a guess, so the user decides. A denial reads like any other local denial.
     */
    suspend fun confirmClearValues(ref: PrivateReference, clientText: String) {
        val found = session.writtenInClear(ref.origin, clientText, config.sensitiveTerms(), config.allowlist())
        if (found.isNotEmpty()) {
            val event = config.activity.begin("local_clear_value_check")
            val allowed = try { net.portswigger.mcp.security.ClearValueGuard.handler.confirm(found) }
                catch (e: Exception) { config.activity.finish(event, "INTERRUPTED"); throw e }
            config.activity.finish(event, if (allowed) "APPROVED" else "DENIED")
            if (!allowed) throw PrivacyException("HTTP operation was denied locally")
        }
        session.rememberClientText(ref.origin, clientText)
    }
    /**
     * A batch already approved: in parallel with Burp's request engine where available, otherwise one after another.
     * Stops when the call is cancelled or privacy is turned off.
     */
    suspend fun sendBatch(requests: List<HttpRequest>): List<BatchSender.Result> {
        currentCoroutineContext().ensureActive(); enabled()
        val job = currentCoroutineContext()[kotlinx.coroutines.Job]
        return kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            BatchSender.send(api, requests) { job?.isActive == false || !config.privacyEnabled }
        }.also { currentCoroutineContext().ensureActive(); enabled() }
    }
    suspend fun approve(ref: PrivateReference, request: HttpRequest, operation: String, authorizeHttp: Boolean = true) {
        val uri = checkedHttpsUri(request.url())
        if (PrivacySession.origin(uri.toASCIIString()) != ref.origin) throw PrivacyException("Request origin cannot change")
        val hosts = request.headers().filter { it.name().equals("Host", true) }
        if (hosts.size > 1 || hosts.any { PrivacySession.origin("https://${it.value()}") != ref.origin })
            throw PrivacyException("Host header must match the captured origin")
        if (authorizeHttp && !HttpRequestSecurity.checkHttpRequestPermission(uri.host, if (uri.port < 0) 443 else uri.port, config, "$operation\n$request", api))
            throw PrivacyException("HTTP operation was denied locally")
        currentCoroutineContext().ensureActive(); enabled()
        selected(session.reference(ref.historyId, ref.fingerprint, ref.origin, ref.source))
        session.restore("", ref.origin, ref.generation)
    }
    val pluginContext = PrivacyPluginContext(api, config, ::enabled) { reference -> resolve(reference) }
    mcpTool("privacy_status", "Report native masking state. Non-privacy tools are blocked while enabled. Reading evidence does not require Burp scope; inScopeOnly is an optional filter. work lists where the team's work stands (one line per installed plugin, for example a loaded report and its next step): read it before proposing what to do. Tool captures begin when this extension loads. burpTools says whether Burp's built-in MCP server is connected: then Repeater tabs (also unsent) are listed with source=repeater, and privacy_sequencer and privacy_burp_tool (Locator, Intruder attacks, Scanner, discovery…) work; otherwise ask the user for the Copy MCP reference context menu for old/unsent Repeater requests, and Intruder attacks are started by the user in Burp. A local allowlist may keep some values readable (for example short IDs). Placeholders are deterministic per placeholderKeyId: the same value on the same origin keeps the same placeholder across sessions, restarts and restored projects; compare placeholders from earlier notes only when placeholderKeyId is unchanged.") {
        Json.encodeToString(PrivacyStatus(config.privacyEnabled, "selective-http", net.portswigger.mcp.BuildInfo.version, session.aliasCount(), "Heuristic masking; unknown sensitive text may remain. Evidence is local; no browser filtering. Exact origin and local approvals apply to sends and scans.", config.privacyPersistenceStatus(),
            session.keyId(), "Deterministic: equal placeholders mean equal values on the same origin while placeholderKeyId is unchanged. References and documents still expire on a new session; list evidence again. The placeholder category is a hint derived from the value. The local map is bounded: least recently used entries are evicted (evictedAliases) and get the same placeholder when read again; if restoring an older placeholder fails as unknown, prepare an exchange that contains it again.",
            session.evictedCount(), gateway.status(),
            if (config.privacyEnabled) PrivacyPlugins.all.mapNotNull { p -> runCatching { p.status(pluginContext) }.getOrNull()?.trim()?.ifEmpty { null }?.take(500) } else emptyList()))
    }
    mcpTool<PrivacyListHttpHistory>("List HTTP evidence by source: proxy (default), organizer, repeater, intruder, scanner, extensions, selected, batch (privacy_send_variants results), or captured (all observed tools). $LISTING " +
        "For one target's endpoints prefer privacy_list_site_map. Tool captures cover completed requests since extension load, or explicit context-menu sharing of old/unsent requests.") {
        if (source !in setOf("proxy", "organizer", "repeater", "intruder", "scanner", "extensions", "selected", "batch", "captured")) throw PrivacyException("Invalid evidence source")
        val filter = RowFilter(method, status, type, pathContains, pathRegex, contentContains)
        permission(source); page(offset, count)
        // With Burp's built-in server, Repeater tabs themselves are evidence too (also never-sent requests). Without it, nothing changes.
        if (source == "repeater" || source == "captured") runCatching {
            gateway.repeaterTabs().forEach { tab ->
                runCatching {
                    val service = burp.api.montoya.http.HttpService.httpService(tab.target)
                    config.privateTraffic.findOrAdd("repeater", HttpRequest.httpRequest(service, tab.request), tab.response?.let { HttpResponse.httpResponse(it) })
                }
            }
        }
        val candidates = when (source) {
            "proxy" -> api.proxy().history().map { Candidate(it.id(), source, it.finalRequest() ?: it.request(), it.response()) { it.annotations().notes() } }
            "organizer" -> api.organizer().items().map { Candidate(it.id(), source, it.request(), it.response()) { it.annotations().notes() } }
            else -> config.privateTraffic.list(source).map { Candidate(it.id, it.source, it.request, it.response) }
        }
        rows(source, candidates, filter, inScopeOnly, offset, count)
    }
    mcpTool<PrivacyListSiteMap>("List Burp Site map entries (every URL Burp knows for a target, including ones found by crawling or passive discovery). Use this instead of asking the user to export or copy URLs: the export would bypass masking. " +
        "Restrict to one target with reference (any evidence reference of that origin) or host (the masked host placeholder from a row). References (source sitemap) work with privacy_prepare_http_exchange, privacy_send_http_request and privacy_send_to_tool. $LISTING") {
        val filter = RowFilter(method, status, type, pathContains, pathRegex, contentContains)
        permission("sitemap"); page(offset, count)
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val origin = reference?.let { session.resolve(it).origin }
        val hostText = host?.trim()?.removePrefix("https://")?.removePrefix("http://")?.trimEnd('/')?.ifEmpty { null }
        val all = if (origin != null) api.siteMap().requestResponses(SiteMapFilter.prefixFilter(sitePrefix(origin))) else api.siteMap().requestResponses()
        val candidates = all.mapNotNull { item ->
            val request = item.request() ?: return@mapNotNull null
            val itemOrigin = runCatching { PrivacySession.origin(request.url()) }.getOrNull() ?: return@mapNotNull null
            if (origin != null && itemOrigin != origin || inScopeOnly && !request.isInScope || request.method() !in METHODS) return@mapNotNull null
            if (hostText != null) {
                val authority = PrivateTargets.authority(request)
                // A placeholder is compared through its real value (either placeholder form); clear text only against the masked authority,
                // so a guessed real host can never be tested.
                val same = if (PLACEHOLDER.containsMatchIn(hostText))
                    runCatching { session.restore(hostText, itemOrigin, session.generation()).equals(authority, true) }.getOrDefault(false)
                else session.maskedAuthority(authority, itemOrigin, terms, allow) == hostText
                if (!same) return@mapNotNull null
            }
            Candidate(0, "sitemap", request, item.response())
        }
        rows("site map", candidates, filter, false, offset, count)
    }
    mcpTool<PrivacyPrepareHttpExchange>("Prepare any HTTP evidence reference (Proxy, Organizer or captured tool traffic). Discover secrets across the whole request and response, return document IDs for complete masked paging. Unsupported response bodies are explicitly omitted, with filtered headers retained and omission metadata returned. Request file uploads, binary or compressed bodies are replaced by numbered [MCP: PART/REQUEST BODY OMITTED #n; …] markers (multipart text fields stay readable); keep a marker unchanged in a modified request and Burp restores the original bytes on send.") {
        val (ref, item) = resolve(reference)
        Json.encodeToString(session.prepare(item.request.toString(), item.response?.toString().orEmpty(), ref.origin, config.sensitiveTerms(), ref.generation, config.allowlist()))
    }
    mcpTool<PrivacyDecode>("Open an encoded value: a placeholder labelled ENCODED (base64/base64url/hex/url, deflate/zlib/gzip, nested: SAML messages, serialized state, cookies…) or a JWT (TOKEN). Returns the decoding steps and the masked decoded content as a document page: element, attribute and claim names stay readable, values are placeholders (protocol literals such as timestamps, algorithms and public schema URIs stay clear). To send a modified version, put the edited content in the request as [MCP: ENCODE <steps>]content[/MCP]; placeholders inside are restored first, then the steps are applied in order (the header line gives the steps for the original encoding). jwt content is the header JSON and payload JSON on two lines, optionally a third line with the signature (empty = unsigned).") {
        val (ref, _) = resolve(reference)
        val (decoded, document) = session.decode(placeholder.trim(), ref.origin, ref.generation, config.sensitiveTerms(), config.allowlist())
        val encode = decoded.steps.reversed().joinToString(",")
        "[decoded: steps ${decoded.steps.joinToString(",")}; kind ${decoded.kind}; re-encode with [MCP: ENCODE $encode]…[/MCP]]\n" + pageText(session.read(document, 0, 12000))
    }
    mcpTool<PrivacyReadDocument>("Read masked documents. The result is one bracketed header line (document, character range, total, next offset or end, digest) followed by the raw masked text, unescaped. Large responses: first call with search (2–200 characters, case-insensitive) to get the offsets of the parts you need (up to 20, one per line with context), then read only those with offset/length, instead of paging the whole document. Otherwise continue at the next offset until the header says end; all pages of a document share the digest. Documents expire on reset or cache eviction.") {
        enabled()
        if (search != null) searchText(session.find(document, search)) else pageText(session.read(document, offset, length))
    }
    mcpTool<PrivacySendHttpRequest>("Repeater equivalent in privacy mode: send any request to the target and read its masked response. Use any evidence reference of the same origin; message is the full masked request and may change method, path, query, headers and body (placeholders are restored locally, the host cannot change). Line endings: LF is accepted; multipart bodies are converted to CRLF. Content-Length is always recalculated on the final bytes (you may omit it). Uploads: keep an [MCP: PART/REQUEST BODY OMITTED #n; …] marker to resend the original bytes, replace it with your own text to send that text, or write [MCP: FILE BASE64 <base64>] to send your own binary bytes (max ~10 MB). Values you write in clear stay in clear in the returned documents; writing in clear a value you only know as a placeholder holds the request for the user. Exact origin and HTTP approvals apply; Burp scope is not mandatory. Saves the result to Organizer and returns masked document IDs. Always set note to a short label of the test (for example \"F07 upload SVG validateExtension=false\"): it becomes the Organizer note the user reads. Never add marker headers or parameters (X-PT-Test, test IDs) to label requests: they change what the target receives. To read a large response, use privacy_read_document with search. Encoded values: [MCP: ENCODE steps]content[/MCP] (see privacy_decode). " +
        "authFrom: another evidence reference of the same origin (for example the same request made by a lower-privileged user) or \"latest\" (the most recent Proxy request to this origin with Cookie/Authorization, i.e. the browser's current session, also after the old token expired): its Cookie, Authorization, CSRF/XSRF, token and session headers replace the message's, without credentials ever passing through the client. stripAuth=true removes them, including ones written in message (unauthenticated test; to send your own Cookie, write it in message and set neither). Compare the results with privacy_compare_documents. The result includes organizer (the saved Organizer item): after judging the response, mark it with privacy_set_verdict. May change target state.") {
        val (ref, item) = resolve(reference)
        val built = buildRequest(ref, item.request, message)
        val request = if (authFrom != null || stripAuth) withContentLength(withAuth(built, donor(ref, authFrom, stripAuth))) else built
        if (!DataAccessSecurity.checkDataAccessPermission(DataAccessType.ORGANIZER, config)) throw PrivacyException("Organizer access denied locally")
        confirmClearValues(ref, message)
        approve(ref, request, "MCP HTTP replay")
        val annotation = label(note, ref, 500)?.let { "MCP: $it" } ?: "MCP selective privacy exchange"
        val result = api.http().sendRequest(request) ?: throw PrivacyException("No response; inspect Burp before retrying")
        try {
            val mark = organizerMark()
            api.organizer().sendToOrganizer(result.withAnnotations(Annotations.annotations(annotation)))
            enabled()
            val exchange = session.prepare(request.toString(), result.response()?.toString().orEmpty(), ref.origin, config.sensitiveTerms(), ref.generation, config.allowlist(), clientText = message)
            val organizer = runCatching { organizerReference(request, ref.origin, mark) }.getOrNull()
            // The client may read this note back: remember the text it wrote (placeholders), not the restored one.
            organizer?.let { o -> runCatching {
                session.rememberNote("organizer:" + session.resolve(o).historyId, note?.let { "MCP: " + cleanNote(it).take(500) } ?: annotation, annotation)
            } }
            Json.encodeToString(exchange.copy(organizer = organizer))
        } catch (e: Exception) {
            throw PrivacyException("Request was sent; evidence saving or safe response sharing failed. Inspect Burp before retrying.")
        }
    }
    mcpTool<PrivacySendToTool>("Stage an evidence request in repeater, intruder or organizer. Optional message is a full masked request restored locally. Always set name: the Repeater/Intruder tab title the user sees (short, for example \"F07 SVG upload\"); for organizer, note becomes the item's note (kept when the response is preserved). Never add marker headers or parameters to label requests. This does not launch an Intruder attack. Organizer preserves the response only when message is omitted. Exact-origin checks and evidence permissions apply; local staging does not require HTTP-send approval.") {
        if (destination !in setOf("repeater", "intruder", "organizer")) throw PrivacyException("Invalid tool destination")
        val (ref, item) = resolve(reference)
        val request = buildRequest(ref, item.request, message)
        if (destination == "organizer" && !DataAccessSecurity.checkDataAccessPermission(DataAccessType.ORGANIZER, config)) throw PrivacyException("Organizer access denied locally")
        approve(ref, request, "Stage request in $destination", authorizeHttp = false)
        val title = label(name, ref, 60) ?: "MCP private request"
        when (destination) {
            "repeater" -> api.repeater().sendToRepeater(request, title)
            "intruder" -> api.intruder().sendToIntruder(request, title)
            else -> if (message == null && item.response != null) {
                val exchange = HttpRequestResponse.httpRequestResponse(request, item.response)
                api.organizer().sendToOrganizer(label(note ?: name, ref, 500)?.let { exchange.withAnnotations(Annotations.annotations("MCP: $it")) } ?: exchange)
            } else api.organizer().sendToOrganizer(request)
        }
        "Request staged locally"
    }
    mcpTool<PrivacySetVerdict>("Mark the outcome of a test in Burp Organizer so the user sees it at a glance. Call it after every test you sent, once you have judged the response. reference: the organizer reference returned by privacy_send_http_request (the item is updated: colour and note), or any other evidence reference, for example a privacy_send_variants result (a new marked Organizer item is created). verdict: vuln (red), not_vuln (green) or inconclusive (yellow). For vuln set severity (high, medium, low, info) and a detail of a few sentences: what is vulnerable, the payload, the evidence in the response and the impact. For not_vuln or inconclusive give a short reason. title replaces the test label (by default the note given when sending). Write with placeholders: the note in Burp shows real values; nothing is returned.") {
        val (ref, item) = resolve(reference)
        val color = VERDICT_COLORS[verdict] ?: throw PrivacyException("verdict must be vuln, not_vuln or inconclusive")
        if (detail != null && detail.length > 4000) throw PrivacyException("detail must contain at most 4000 characters")
        fun local(text: String) = cleanNote(runCatching { session.restore(text, ref.origin, ref.generation) }.getOrDefault(text))
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val organizerItem = if (ref.source == "organizer") api.organizer().items().firstOrNull { it.id() == ref.historyId } else null
        // The label is kept in the client's masked form (to remember the note it can read back) and restored for Burp.
        val previous = organizerItem?.annotations()?.notes()?.takeIf { it.isNotBlank() }
            ?.let { runCatching { session.readNote("organizer:${ref.historyId}", it, ref.origin, terms, allow).first }.getOrNull() }
        val maskedLabel = title?.let { cleanNote(it).take(120) }?.ifEmpty { null } ?: noteLabel(previous) ?: "MCP test"
        val masked = verdictNote(verdict, severity?.lowercase(), maskedLabel, detail?.let(::cleanNote))
        val note = verdictNote(verdict, severity?.lowercase(), local(maskedLabel), detail?.let(::local))
        var updated = false
        if (organizerItem != null) {
            runCatching { organizerItem.annotations().setNotes(note); organizerItem.annotations().setHighlightColor(color) }
            val check = api.organizer().items().firstOrNull { it.id() == ref.historyId }?.annotations()
            updated = check?.notes() == note && check.highlightColor() == color
        }
        if (updated) {
            session.rememberNote("organizer:${ref.historyId}", masked, note)
            "Organizer item marked"
        } else {
            if (!DataAccessSecurity.checkDataAccessPermission(DataAccessType.ORGANIZER, config)) throw PrivacyException("Organizer access denied locally")
            val mark = organizerMark()
            api.organizer().sendToOrganizer(HttpRequestResponse.httpRequestResponse(item.request, item.response).withAnnotations(Annotations.annotations(note, color)))
            val created = runCatching { organizerReference(item.request, ref.origin, mark) }.getOrNull()
            created?.let { runCatching { session.rememberNote("organizer:" + session.resolve(it).historyId, masked, note) } }
            "Saved to Organizer as a new marked item" + (created?.let { ": $it" } ?: "")
        }
    }
    mcpTool<PrivacyReadNote>("Read the note of an Organizer or Proxy item (reference from privacy_list_http_history source=organizer or proxy; rows with a note end with note=<state>). A note written through MCP and unchanged in Burp is returned exactly as written, with its placeholders; a note edited or written in Burp is masked locally. Update a verdict with privacy_set_verdict on the same reference.") {
        val (ref, _) = resolve(reference)
        val current = when (ref.source) {
            "organizer" -> api.organizer().items().firstOrNull { it.id() == ref.historyId }?.annotations()?.notes()
            "proxy" -> api.proxy().history().firstOrNull { it.id() == ref.historyId }?.annotations()?.notes()
            else -> throw PrivacyException("Notes exist only on Organizer and Proxy items")
        }
        if (current.isNullOrBlank()) "[no note]" else {
            val (text, own) = session.readNote("${ref.source}:${ref.historyId}", current, ref.origin, config.sensitiveTerms(), config.allowlist())
            (if (own) "[note as written through MCP]\n" else "[note edited or written in Burp, masked]\n") + text
        }
    }
    mcpTool<PrivacyCompareDocuments>("Compare two masked documents line by line (for example the same request sent with two users' sessions via authFrom, or two variants): returns sizes, status lines and the differing lines (-first/+second, with line numbers; at most maxLines, 1–200). Equal placeholders mean equal values, so differences in data are visible without revealing it.") {
        enabled()
        if (maxLines !in 1..200) throw PrivacyException("maxLines must be 1–200")
        compareText(first, session.documentText(first), second, session.documentText(second), maxLines)
    }
    mcpTool<PrivacySendVariants>("Mini-Intruder: send up to 50 variants of one request. message is a full masked request containing [MCP: PAYLOAD] once or more; each payload (written like message text: placeholders and [MCP: ENCODE …] work) replaces it. Requests are sent one after another (one local approval for the batch). The header gives the baseline (most common status, median bytes and ms); by default (onlyAnomalies=true) only variants that differ are listed, the rest as number ranges. A line: number, status, response body bytes, ms, a reference (source batch) for privacy_prepare_http_exchange/privacy_compare_documents, contains yes/no (when contains is set: 2–200 characters, case-insensitive, in the masked response) and flags: status, size, slow, noresp, error (stack trace/SQL/engine error text), reflect (payload echoed in the response), contains. authFrom/stripAuth work as in privacy_send_http_request. Results are not saved to Organizer. May change target state.") {
        if (payloads.size !in 1..50) throw PrivacyException("payloads must contain 1–50 items")
        if (!message.contains(PAYLOAD_MARKER)) throw PrivacyException("message must contain $PAYLOAD_MARKER")
        if (contains != null && contains.length !in 2..200) throw PrivacyException("contains must contain 2–200 characters")
        val (ref, item) = resolve(reference)
        val credentials = if (authFrom != null || stripAuth) donor(ref, authFrom, stripAuth) else null
        val requests = payloads.map { payload ->
            val built = buildRequest(ref, item.request, message.replace(PAYLOAD_MARKER, payload))
            if (authFrom != null || stripAuth) withContentLength(withAuth(built, credentials)) else built
        }
        confirmClearValues(ref, message.replace(PAYLOAD_MARKER, " ") + "\n" + payloads.joinToString("\n"))
        approve(ref, requests.first(), "MCP batch of ${requests.size} requests (first shown)")
        requests.drop(1).forEach { approve(ref, it, "MCP batch", authorizeHttp = false) }
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val results = ArrayList<Copilot.Variant>()
        val sent = sendBatch(requests)
        requests.forEachIndexed { index, request ->
            val response = sent[index].response
            val elapsed = sent[index].millis
            val id = config.privateTraffic.add("batch", request, response)
            val rowRef = id?.let { session.reference(it, PrivacySession.digest(request.toString()), ref.origin, "batch") } ?: "-"
            val body = response?.takeIf { it.body().length() < 2_000_000 }?.let { runCatching { it.bodyToString() }.getOrNull() }
            // The payload is the client's own text: an echo of it in the response is a reflection lead (values under 4 characters are too common).
            val payload = runCatching { session.restore(payloads[index], ref.origin, ref.generation) }.getOrNull()?.takeIf { it.length >= 4 }
            val found = if (contains == null) null else response?.let { session.maskedExchanges(listOf(Triple(ref.origin, request.toString(), it.toString())), terms, allow).first()?.second }
                ?.contains(contains, ignoreCase = true)
            results += Copilot.Variant(index + 1, response?.statusCode()?.toInt(), response?.body()?.length() ?: 0, elapsed, rowRef, found,
                Copilot.error(body), payload != null && body?.contains(payload) == true)
        }
        Copilot.variants(results, onlyAnomalies, contains != null)
    }
    mcpTool<PrivacyAccessMatrix>("Access-control matrix: replay up to 20 captured requests of one origin as other identities and compare each response with the stored one. references: the requests as made by the user who is allowed to make them (the owner). identities: up to 3 authFrom values (an evidence reference carrying another user's session, or \"latest\"); anonymous=true adds a column without credentials. Only the credential headers change. Only GET/HEAD/OPTIONS are replayed: includeUnsafe=true also replays state-changing methods, which may alter data, so ask the user first. Requests without credential headers are skipped. One local approval for the batch. " +
        "Returns a header line and a Markdown table that can be saved as a .md file: reference, method, masked path, owner (stored status and body bytes), then one column per identity. A cell is status outcome: same (identical body), similar (same status, size within 10%), differs, denied (401/403), redirect, other (another status), error (5xx), noresp, nobase (no stored response); skip:unsafe or skip:noauth when not replayed. same/similar where the owner got 2xx is marked lead and carries a reference (source batch), as do differs/other: a lead is not a verdict, so read that exchange, confirm with privacy_send_http_request and mark it with privacy_set_verdict. Results are not saved to Organizer. May change target state.") {
        if (references.size !in 1..20 || references.toSet().size != references.size) throw PrivacyException("references must contain 1–20 distinct items")
        if (identities.size > 3 || identities.toSet().size != identities.size) throw PrivacyException("identities must contain at most 3 distinct items")
        if (identities.isEmpty() && !anonymous) throw PrivacyException("Set at least one identity or anonymous=true")
        val items = references.map { resolve(it) }
        val origin = items.first().first.origin
        if (items.any { it.first.origin != origin }) throw PrivacyException("All references must be of the same origin")
        val donors = identities.map { donor(items.first().first, it, false) }
        val columns = identities.indices.map { "user${it + 1}" } + (if (anonymous) listOf("anon") else emptyList())
        val credentials: List<HttpRequest?> = donors + (if (anonymous) listOf(null) else emptyList())
        val skipped = items.map { (_, item) ->
            when {
                runCatching { item.request.method() }.getOrNull() !in METHODS -> "method"
                !includeUnsafe && item.request.method().uppercase() !in setOf("GET", "HEAD", "OPTIONS") -> "unsafe"
                runCatching { item.request.headers().none { authHeader(it.name()) } }.getOrDefault(false) -> "noauth"
                else -> null
            }
        }
        val plan = items.mapIndexed { i, (_, item) -> if (skipped[i] != null) emptyList() else credentials.map { withContentLength(withAuth(item.request, it)) } }
        val total = plan.sumOf { it.size }
        var first = true
        plan.forEachIndexed { i, requests -> requests.forEach { request ->
            approve(items[i].first, request, if (first) "MCP access matrix of $total requests${if (includeUnsafe) ", state-changing methods included" else ""} (first shown)" else "MCP access matrix", authorizeHttp = first)
            first = false
        } }
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val paths = session.maskedPaths(items.map { (_, item) -> Triple(origin, item.request.toString(), item.response?.toString().orEmpty()) }, terms, allow)
        fun text(response: HttpResponse?) = response?.takeIf { it.body().length() < 2_000_000 }?.let { runCatching { it.bodyToString() }.getOrNull() }
        val sent = sendBatch(plan.flatten()).iterator()
        val rows = items.mapIndexed { i, (ref, item) ->
            val ownerStatus = runCatching { item.response?.statusCode()?.toInt() }.getOrNull()
            val ownerBytes = runCatching { item.response?.body()?.length() }.getOrNull() ?: 0
            val ownerBody by lazy { text(item.response) }
            val cells = plan[i].map { request ->
                val response = sent.next().response
                val status = response?.statusCode()?.toInt(); val bytes = response?.body()?.length() ?: 0
                val identical = response != null && bytes == ownerBytes && ownerBody != null && text(response) == ownerBody
                val outcome = Copilot.access(ownerStatus, ownerBytes, status, bytes, identical)
                val id = config.privateTraffic.add("batch", request, response)
                val cellRef = if (Copilot.lead(ownerStatus, outcome) || outcome in setOf("differs", "other", "nobase"))
                    id?.let { session.reference(it, PrivacySession.digest(request.toString()), ref.origin, "batch") } else null
                Copilot.AccessCell(status, bytes, outcome, cellRef)
            }
            Copilot.AccessRow(references[i], runCatching { item.request.method() }.getOrDefault("?"), (paths[i] ?: "?").take(200), ownerStatus, ownerBytes, cells, skipped[i])
        }
        val host = session.maskedAuthority(java.net.URI(origin).let { if (it.port in setOf(80, 443)) it.host else "${it.host}:${it.port}" }, origin, terms, allow)
        Copilot.matrix(host, columns, identities.mapIndexed { i, identity -> "user${i + 1}=$identity" }, rows)
    }
    mcpTool<PrivacyListParameters>("Parameter inventory of one origin (reference = any evidence of it), from the most recent 2000 Proxy requests: one line per parameter as type name requests endpoints reflected, most used first. type is url, body, cookie, json, xml, xml_attribute or multipart_attribute; reflected counts requests whose response body contains the parameter's value verbatim (values of 4+ characters; a lead for XSS/injection). Names that are masked values are shown as placeholders; values are never shown.") {
        permission("proxy")
        if (offset < 0 || count !in 1..200) throw PrivacyException("Invalid offset or count (1–200)")
        val ref = session.resolve(reference)
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        class Stat { var requests = 0; val paths = HashSet<String>(); var reflected = 0 }
        val stats = LinkedHashMap<Pair<String, String>, Stat>()
        var scanned = 0
        for (entry in api.proxy().history().asReversed()) {
            if (scanned >= 2000) break
            val request = entry.finalRequest() ?: entry.request()
            if (runCatching { PrivacySession.origin(request.url()) }.getOrNull() != ref.origin) continue
            scanned++
            val body = entry.response()?.takeIf { it.body().length() < 2_000_000 }?.bodyToString()
            val path = runCatching { request.pathWithoutQuery() }.getOrDefault("?")
            runCatching { request.parameters() }.getOrDefault(emptyList()).forEach { p ->
                val stat = stats.getOrPut(p.type().name.lowercase() to p.name()) { Stat() }
                stat.requests++; stat.paths += path
                if (p.value().length >= 4 && body?.contains(p.value()) == true) stat.reflected++
            }
        }
        val host = session.maskedAuthority(java.net.URI(ref.origin).let { if (it.port in setOf(80, 443)) it.host else "${it.host}:${it.port}" }, ref.origin, terms, allow)
        val rows = stats.entries.sortedByDescending { it.value.requests }
        val out = StringBuilder("[parameters of ").append(host).append(": ").append(rows.size).append(" from ").append(scanned).append(" requests; items ")
            .append(offset).append('-').append(minOf(rows.size, offset + count)).append(if (offset + count < rows.size) "; next offset=${offset + count}" else "; end")
            .append("]\ntype name requests endpoints reflected\n")
        val shownRows = rows.drop(offset).take(count)
        // A name may contain a masked value (a namespaced parameter carrying a portlet or tenant ID): that part is shown as its placeholder.
        val names = session.maskedNames(shownRows.map { it.key.second }, ref.origin, terms, allow)
        shownRows.forEachIndexed { i, (key, stat) ->
            val name = key.second
            val shown = if (SAFE_NAME.matches(name) && !Regex("[0-9]{5,}").containsMatchIn(name) && !session.isMaskedValue(name, ref.origin)) names[i]
                else session.maskedAuthority(name, ref.origin, terms, allow)
            out.append(key.first).append(' ').append(shown).append(' ').append(stat.requests).append(' ').append(stat.paths.size).append(' ').append(stat.reflected).append('\n')
        }
        out.toString()
    }
    mcpTool<PrivacyListWebsocketHistory>("List Proxy WebSocket messages, newest last: reference direction (out = client-to-server, in = server-to-client) bytes host. Restrict to one origin with reference (any evidence of it); direction in/out; contentContains (2–200 characters) searches the masked payloads (at most $SCAN_CONTENT messages per call). Read a message with privacy_prepare_http_exchange: its request document is the masked upgrade request, its response document the masked payload (JSON payloads keep their structure).") {
        enabled()
        if (!DataAccessSecurity.checkDataAccessPermission(DataAccessType.WEBSOCKET_HISTORY, config)) throw PrivacyException("WebSocket history access was denied locally")
        page(offset, count)
        if (direction != null && direction !in setOf("in", "out")) throw PrivacyException("direction must be in or out")
        if (contentContains != null && contentContains.length !in 2..200) throw PrivacyException("contentContains must contain 2–200 characters")
        val origin = reference?.let { session.resolve(it).origin }
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        val all = api.proxy().webSocketHistory()
        if (offset > all.size) throw PrivacyException("offset is past the end (${all.size} items)")
        val out = StringBuilder(); var rows = 0; var position = offset; var scanned = 0
        while (position < all.size && rows < count && (contentContains == null || scanned < SCAN_CONTENT)) {
            val message = all[position++]
            val itemOrigin = runCatching { PrivacySession.origin(message.upgradeRequest().url()) }.getOrNull() ?: continue
            if (origin != null && itemOrigin != origin) continue
            val out2 = message.direction() == burp.api.montoya.websocket.Direction.CLIENT_TO_SERVER
            if (direction != null && (direction == "out") != out2) continue
            var match = ""
            if (contentContains != null) {
                scanned++
                val masked = session.maskedExchanges(listOf(Triple(itemOrigin, message.upgradeRequest().toString(), wsResponse(message))), terms, allow).first()?.second ?: continue
                val body = masked.substringAfter("\r\n\r\n")
                val at = body.indexOf(contentContains, ignoreCase = true); if (at < 0) continue
                match = body.substring(maxOf(0, at - 60), minOf(body.length, at + contentContains.length + 60)).replace("\r\n", "⏎").replace('\n', '⏎')
            }
            val host = session.maskedAuthority(PrivateTargets.authority(message.upgradeRequest()), itemOrigin, terms, allow)
            if (rows == 0) out.append("reference direction bytes host\n")
            out.append(session.reference(message.id(), wsFingerprint(message), itemOrigin, "websocket")).append(' ').append(if (out2) "out" else "in")
                .append(' ').append(message.payload().length()).append(' ').append(host).append('\n')
            if (match.isNotEmpty()) out.append("  match ").append(match).append('\n')
            rows++
        }
        val header = StringBuilder("[websocket: ").append(rows).append(if (rows == 1) " row" else " rows").append("; items ").append(offset).append('-').append(position).append(" of ").append(all.size)
        if (position < all.size) header.append(if (contentContains != null && scanned >= SCAN_CONTENT && rows < count) "; scan limit reached" else "").append("; next offset=").append(position) else header.append("; end")
        header.append("]\n").append(out).toString()
    }
    /** Flags of one exchange for the activity digest: closed vocabulary only, computed on raw traffic locally. */
    fun exchangeFlags(request: HttpRequest, response: HttpResponse?): Set<String> {
        val flags = HashSet<String>()
        val status = runCatching { response?.statusCode()?.toInt() }.getOrNull()
        if (status != null && status >= 500) flags += "5xx"
        if (status == 401 || status == 403) flags += "denied"
        val body = response?.takeIf { it.body().length() < 2_000_000 }?.let { runCatching { it.bodyToString() }.getOrNull() }
        if (Copilot.error(body)) flags += "error"
        if (runCatching { request.headerValue("Content-Type") }.getOrNull()?.contains("multipart/", true) == true) flags += "upload"
        if (body != null && runCatching { request.parameters() }.getOrDefault(emptyList()).any { p ->
                p.type() != burp.api.montoya.http.message.params.HttpParameterType.COOKIE && p.value().length >= 4 && p.value().any(Char::isLetter) && body.contains(p.value()) })
            flags += "reflect"
        return flags
    }
    fun paramNames(request: HttpRequest) = runCatching { request.parameters().filter { it.type() != burp.api.montoya.http.message.params.HttpParameterType.COOKIE }.map { it.name() } }
        .getOrDefault(emptyList()).toSet()
    fun rawPath(request: HttpRequest) = runCatching { request.path() }.getOrDefault("/")
    var activityCursor: Copilot.Cursor? = null
    mcpTool<PrivacyRecentActivity>("What the user did in Burp since the previous call (MCP cannot push: call it periodically, for example from a scheduled task, then suggest tests). Without since, continues from the previous call without since (the first time: the last 200 Proxy requests); with since (a cursor from an earlier result) reads from there without moving the automatic cursor. Returns a header with counts and next since, then the most interesting endpoints first, grouped: reference method status type host path ×requests flags. flags: new (endpoint not seen before), new-params:N (parameter names not seen before on it), repeater (sent by the user from Repeater or shared), 5xx, denied (401/403), error (stack trace/SQL/engine error text), reflect (a parameter value echoed in the response), upload. Routine traffic (known endpoints, no flags, static files) is only counted. New Organizer items follow with their note state.") {
        permission("proxy")
        if (count !in 1..100) throw PrivacyException("count must be 1–100")
        val proxy = api.proxy().history()
        val captured = config.privateTraffic.list("captured").filter { it.source in setOf("repeater", "selected") }
        val organizer = if (DataAccessSecurity.checkDataAccessPermission(DataAccessType.ORGANIZER, config)) api.organizer().items() else emptyList()
        val now = Copilot.Cursor(proxy.maxOfOrNull { it.id() } ?: -1, maxOf(activityCursor?.captured ?: -1, captured.maxOfOrNull { it.id } ?: -1), organizer.maxOfOrNull { it.id() } ?: -1)
        val from = since?.let(Copilot.Cursor::parse) ?: activityCursor ?: Copilot.Cursor(now.proxy - 200, now.captured - 20, now.organizer)
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        fun originOf(r: HttpRequest) = runCatching { PrivacySession.origin(r.url()) }.getOrNull()
        val fresh = proxy.filter { it.id() > from.proxy }.map { Candidate(it.id(), "proxy", it.finalRequest() ?: it.request(), it.response()) } +
            captured.filter { it.id > from.captured }.map { Candidate(it.id, it.source, it.request, it.response) }
        val usable = fresh.filter { c -> runCatching { c.request.method() in METHODS }.getOrDefault(false) && originOf(c.request) != null && (!inScopeOnly || c.request.isInScope) }
        val origins = usable.mapNotNull { originOf(it.request) }.toSet()
        // Endpoints and parameter names already seen before the cursor (last 20000 Proxy items of the same origins).
        val known = HashMap<String, MutableSet<String>>()
        proxy.asReversed().asSequence().filter { it.id() <= from.proxy }.take(20_000).forEach { e ->
            val r = e.finalRequest() ?: e.request()
            val o = originOf(r) ?: return@forEach
            if (o !in origins) return@forEach
            known.getOrPut(o + " " + runCatching { r.method() }.getOrDefault("?") + " " + Copilot.endpoint(rawPath(r))) { HashSet() } += paramNames(r)
        }
        class Group(val key: String) { val items = ArrayList<Candidate>(); val flags = HashSet<String>(); var newParams = 0 }
        val groups = LinkedHashMap<String, Group>()
        var routine = 0
        for (c in usable) {
            val key = originOf(c.request) + " " + c.request.method() + " " + Copilot.endpoint(rawPath(c.request))
            val g = groups.getOrPut(key + if (c.source == "proxy") "" else " user") { Group(key) }
            g.items += c; g.flags += exchangeFlags(c.request, c.response)
            if (c.source != "proxy") g.flags += "repeater"
        }
        val ranked = groups.values.mapNotNull { g ->
            val seen = known[g.key]
            if (seen == null) g.flags += "new" else g.newParams = g.items.flatMap { paramNames(it.request) }.toSet().count { it !in seen }
            val last = g.items.last()
            val score = g.flags.sumOf { when (it) { "new", "error", "reflect" -> 3; "5xx", "upload", "repeater" -> 2; else -> 1 } } + (if (g.newParams > 0) 2 else 0)
            val static = Copilot.static(rawPath(last.request), responseType(last.response))
            if (score == 0 || static && g.flags.none { it in setOf("5xx", "error") }) { routine += g.items.size; null } else Triple(g, last, score)
        }.sortedWith(compareByDescending<Triple<Group, Candidate, Int>> { it.third }.thenByDescending { it.second.id })
        val shown = ranked.take(count)
        val paths = session.maskedPaths(shown.map { (_, c, _) -> Triple(originOf(c.request)!!, c.request.toString(), c.response?.toString().orEmpty()) }, terms, allow)
        val newOrganizer = organizer.filter { it.id() > from.organizer }
        val out = StringBuilder("[activity since ").append(from).append(": ").append(fresh.count { it.source == "proxy" }).append(" new Proxy requests, ")
            .append(fresh.count { it.source != "proxy" }).append(" from Repeater/shared, ").append(newOrganizer.size).append(" new Organizer items; ")
            .append(ranked.size).append(" endpoints of interest (").append(shown.size).append(" shown), ").append(routine).append(" routine requests; next since=").append(now).append("]\n")
        if (shown.isNotEmpty()) out.append("reference method status type host path requests flags\n")
        shown.forEachIndexed { i, (g, c, _) ->
            val r = row(c.id, c.source, c.request, c.response, paths[i])
            val flags = (g.flags.sorted() + (if (g.newParams > 0) listOf("new-params:${g.newParams}") else emptyList())).joinToString(",")
            out.append(r.reference).append(' ').append(r.method).append(' ').append(r.status ?: "-").append(' ').append(responseType(c.response)).append(' ')
                .append(r.host ?: "-").append(' ').append(r.path ?: "?").append(" ×").append(g.items.size).append(' ').append(flags).append('\n')
        }
        newOrganizer.takeLast(10).forEach { item ->
            val o = originOf(item.request()) ?: return@forEach
            out.append(session.reference(item.id(), PrivacySession.digest(item.request().toString()), o, "organizer")).append(" organizer note=")
                .append(runCatching { noteTag(item.annotations().notes()) }.getOrNull() ?: "none").append('\n')
        }
        if (since == null) activityCursor = now
        out.toString()
    }
    mcpTool<PrivacyCoverage>("Test coverage of one origin (reference = any evidence of it), from Proxy history (last 20000 requests) and Organizer: one line per endpoint (identifier-like path segments grouped as {id}, static files skipped) as reference method path requests tests verdicts, most requested first. tests counts Organizer items of the endpoint; verdicts counts their note states (vuln-high…, not-vuln, inconclusive, mcp, user). untestedOnly=true lists only endpoints without any verdict. Use it to see what is left to test and to avoid repeating tests.") {
        permission("proxy")
        if (offset < 0 || count !in 1..100) throw PrivacyException("Invalid offset or count (1–100)")
        val origin = session.resolve(reference).origin
        val terms = config.sensitiveTerms(); val allow = config.allowlist()
        class Endpoint { var requests = 0; var tests = 0; var latest: Candidate? = null; val verdicts = java.util.TreeMap<String, Int>() }
        val endpoints = LinkedHashMap<String, Endpoint>()
        fun key(r: HttpRequest) = runCatching { r.method() }.getOrDefault("?") + " " + Copilot.endpoint(rawPath(r))
        api.proxy().history().asReversed().asSequence().take(20_000).forEach { e ->
            val r = e.finalRequest() ?: e.request()
            if (runCatching { PrivacySession.origin(r.url()) }.getOrNull() != origin || runCatching { r.method() !in METHODS }.getOrDefault(true)) return@forEach
            if (Copilot.static(rawPath(r), responseType(e.response()))) return@forEach
            val ep = endpoints.getOrPut(key(r)) { Endpoint() }
            ep.requests++; if (ep.latest == null) ep.latest = Candidate(e.id(), "proxy", r, e.response())
        }
        if (DataAccessSecurity.checkDataAccessPermission(DataAccessType.ORGANIZER, config)) api.organizer().items().forEach { item ->
            val r = item.request()
            if (runCatching { PrivacySession.origin(r.url()) }.getOrNull() != origin || runCatching { r.method() !in METHODS }.getOrDefault(true)) return@forEach
            val ep = endpoints.getOrPut(key(r)) { Endpoint() }
            ep.tests++
            runCatching { noteTag(item.annotations().notes()) }.getOrNull()?.let { ep.verdicts.merge(it, 1, Int::plus) }
            if (ep.latest == null) ep.latest = Candidate(item.id(), "organizer", r, item.response())
        }
        fun judged(ep: Endpoint) = ep.verdicts.keys.any { it.startsWith("vuln") || it == "non-vuln" || it == "dubbio" }
        val all = endpoints.values.filter { it.latest != null }.sortedByDescending { it.requests }
        val rows = if (untestedOnly) all.filter { !judged(it) } else all
        if (offset > rows.size) throw PrivacyException("offset is past the end (${rows.size} endpoints)")
        val pageRows = rows.drop(offset).take(count)
        val paths = session.maskedPaths(pageRows.map { Triple(origin, it.latest!!.request.toString(), it.latest!!.response?.toString().orEmpty()) }, terms, allow)
        val host = session.maskedAuthority(java.net.URI(origin).let { if (it.port in setOf(80, 443)) it.host else "${it.host}:${it.port}" }, origin, terms, allow)
        val out = StringBuilder("[coverage of ").append(host).append(": ").append(all.size).append(" endpoints, ").append(all.count(::judged)).append(" with a verdict (")
            .append(all.count { ep -> ep.verdicts.keys.any { it.startsWith("vuln") } }).append(" vuln), ").append(all.count { !judged(it) }).append(" untested; items ")
            .append(offset).append('-').append(offset + pageRows.size).append(" of ").append(rows.size)
            .append(if (offset + pageRows.size < rows.size) "; next offset=${offset + pageRows.size}" else "; end").append("]\n")
        if (pageRows.isNotEmpty()) out.append("reference method path requests tests verdicts\n")
        pageRows.forEachIndexed { i, ep ->
            val c = ep.latest!!
            val r = row(c.id, c.source, c.request, c.response, paths[i])
            out.append(r.reference).append(' ').append(r.method).append(' ').append(Copilot.endpoint(r.path ?: "?", placeholders = false)).append(' ').append(ep.requests)
                .append(' ').append(ep.tests).append(' ').append(ep.verdicts.entries.joinToString(",") { "${it.key}:${it.value}" }.ifEmpty { "-" }).append('\n')
        }
        out.toString()
    }
    mcpTool<PrivacySequencer>("Token randomness with Burp Sequencer. Needs Burp's built-in MCP server (Burp 2026.12+ connected in the Spotter tab; see privacy_status). Sends the referenced request count times (100–1000, one local approval), takes the token called name from each response (a Set-Cookie cookie, a response header, a JSON field or name=value in the body) and lets Burp's Sequencer analyse them. Only the analysis comes back (effective entropy and verdict); the tokens never leave Burp. May change target state (each request may create a session).") {
        if (count !in 100..1000) throw PrivacyException("count must be 100–1000")
        if (name.isBlank() || name.length > 200) throw PrivacyException("name must contain 1–200 characters")
        if (!gateway.available()) throw PrivacyException("Burp Sequencer is reachable only through Burp's built-in MCP server (Burp 2026.12+), which is not connected here. Without it, compare a few tokens with privacy_send_variants and privacy_compare_documents, or ask the user to run Sequencer in Burp.")
        val (ref, item) = resolve(reference)
        approve(ref, item.request, "MCP Sequencer: $count requests to collect the token '$name'")
        val tokens = sendBatch(List(count) { item.request }).mapNotNull { r -> r.response?.let { runCatching { it.toString() }.getOrNull() }?.let { BurpGateway.tokenFrom(it, name) } }
        if (tokens.size < 100) throw PrivacyException("Only ${tokens.size} of $count responses carried a token called $name; Sequencer needs at least 100")
        "[sequencer: ${tokens.size} tokens collected locally from $count requests; analysis by Burp]\n" + gateway.sequencer(ref.origin, tokens, base64)
    }
    mcpTool<PrivacyBurpHelp>("Burp's own tools through Burp's built-in MCP server (Burp 2026.12+, connected by the user in the Spotter tab), with Spotter's masking: every item of Burp's data including Repeater tabs (Read, Write, Edit, copy, move, remove), Locator, Comparer, Sequencer, reflect, CSRF PoC, send (Repeater), Intruder attacks, Scanner, content discovery and tasks. Without name: the available tools, one line each; with name: that tool's description and arguments. Read it before the first call of a tool.") {
        enabled(); gateway.help(name)
    }
    mcpTool<PrivacyBurpTool>("Call one of Burp's own tools (list them with privacy_burp_help) with arguments as a JSON object, for example name=Read arguments={\"path\":\"burp.repeater.index\"}. Placeholders work in every string and are restored locally; outputs are masked like every other result. Requests to the target, attacks, scans, and searches of the traffic for clear text are approved by the user in Burp; Burp's scope applies. Writing in clear a value you only know as a placeholder holds the call for the user.") {
        enabled(); gateway.call(name, arguments)
    }
    PrivacyPlugins.all.forEach { plugin ->
        runCatching { plugin.registerTools(this, pluginContext) }
            .onFailure { api.logging().logToError("Privacy plugin ${plugin.id} could not register its tools: ${it.message}") }
    }
    if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
        var collaborator: burp.api.montoya.collaborator.CollaboratorClient? = null
        fun collaboratorClient() = collaborator ?: api.collaborator().createClient().also { collaborator = it }
        mcpTool("privacy_collaborator_payload", "Generate a Burp Collaborator payload: a hostname under Burp's Collaborator domain (not target data). Use it for out-of-band tests (SSRF, blind XXE/SQLi/command injection, DNS exfiltration as <data>.<payload>) and read hits with privacy_collaborator_interactions. Payloads of this MCP connection share one client.") {
            enabled(); collaboratorClient().generatePayload().toString()
        }
        mcpTool<PrivacyCollaboratorInteractions>("List Collaborator interactions for payloads from privacy_collaborator_payload, oldest first: time type payload-id from detail. from is the masked address that contacted Collaborator (equal placeholders = same address). DNS: query type and any data prepended to the payload, masked. HTTP: method and a masked request document (read it with privacy_read_document). SMTP: a masked conversation document.") {
            enabled(); page(offset, count)
            val origin = PrivacySession.origin("https://collaborator.invalid")
            val terms = config.sensitiveTerms(); val allow = config.allowlist()
            val all = collaboratorClient().getAllInteractions().sortedBy { it.timeStamp() }
            val out = StringBuilder("[collaborator: ").append(all.size).append(" interactions; items ").append(offset).append('-').append(minOf(all.size, offset + count))
                .append(if (offset + count < all.size) "; next offset=${offset + count}" else "; end").append("]\n")
            all.drop(offset).take(count).forEach { interaction ->
                val id = interaction.id().toString()
                val from = session.maskedAuthority(interaction.clientIp().hostAddress, origin, terms, allow)
                val detail = when {
                    interaction.dnsDetails().isPresent -> {
                        val dns = interaction.dnsDetails().get()
                        val name = dnsQueryName(dns.query().bytes).orEmpty()
                        val prefix = name.substringBefore(id, "").trimEnd('.')
                        "${dns.queryType().name}" + if (prefix.isEmpty()) "" else " data=" + session.maskedAuthority(prefix, origin, terms, allow)
                    }
                    interaction.httpDetails().isPresent -> {
                        val request = interaction.httpDetails().get().requestResponse().request()
                        val exchange = session.prepare(request.toString(), "", origin, terms, session.generation(), allow)
                        "${request.method()} document=${exchange.requestDocument}"
                    }
                    interaction.smtpDetails().isPresent -> {
                        val conversation = interaction.smtpDetails().get().conversation()
                        val exchange = session.prepare("GET / HTTP/1.1\r\nHost: collaborator.invalid\r\n\r\n",
                            "HTTP/1.1 200 SMTP\r\nContent-Type: text/plain\r\n\r\n$conversation", origin, terms, session.generation(), allow)
                        "conversation document=${exchange.responseDocument}"
                    }
                    else -> ""
                }
                out.append(interaction.timeStamp().toInstant()).append(' ').append(interaction.type().name.lowercase()).append(' ').append(id)
                    .append(' ').append(from).append(' ').append(detail).append('\n')
            }
            out.toString()
        }
        mcpTool<PrivacyReportFinding>("Record a confirmed vulnerability as a Burp issue in the Site map (Target > Issues, included in Burp reports), with the referenced exchange as evidence. severity: high, medium, low or information; confidence: certain, firm or tentative. Write name, detail and remediation with placeholders: they are restored locally, so the issue in Burp shows real values; nothing is returned to the client.") {
            val (ref, item) = resolve(reference)
            val sev = when (severity.lowercase()) {
                "high" -> AuditIssueSeverity.HIGH; "medium" -> AuditIssueSeverity.MEDIUM; "low" -> AuditIssueSeverity.LOW
                "info", "information" -> AuditIssueSeverity.INFORMATION
                else -> throw PrivacyException("severity must be high, medium, low or information")
            }
            val conf = when (confidence.lowercase()) {
                "certain" -> AuditIssueConfidence.CERTAIN; "firm" -> AuditIssueConfidence.FIRM; "tentative" -> AuditIssueConfidence.TENTATIVE
                else -> throw PrivacyException("confidence must be certain, firm or tentative")
            }
            if (name.length !in 3..200 || detail.length !in 1..20000 || (remediation?.length ?: 0) > 20000) throw PrivacyException("name 3–200, detail and remediation up to 20000 characters")
            fun local(text: String) = runCatching { session.restore(text, ref.origin, ref.generation) }.getOrDefault(text)
            fun html(text: String) = local(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br>")
            val evidence = HttpRequestResponse.httpRequestResponse(item.request, item.response)
            api.siteMap().add(AuditIssue.auditIssue("[MCP] " + local(name).replace(Regex("[\\u0000-\\u001f]+"), " "), html(detail), remediation?.let(::html),
                item.request.url(), sev, conf, null, null, sev, listOf(evidence)))
            "Finding recorded in Burp"
        }
        mcpTool<PrivacyStartAudit>("Start passive or active Burp Scanner audit from an HTTP evidence reference. Active mode generates attack traffic. Requires local HTTP approval, fixed origin; no mandatory Burp scope. Return audit ID and counts. Scanner uses Burp's configured resource limits.") {
            if (mode !in setOf("passive", "active")) throw PrivacyException("Audit mode must be passive or active")
            if (audits.size >= 100) throw PrivacyException("Audit limit reached; stop an existing audit")
            val (ref, item) = resolve(reference)
            approve(ref, item.request, "Start Burp Scanner $mode audit")
            val type = if (mode == "active") BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS else BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS
            val audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(type))
            val id = UUID.randomUUID().toString()
            try {
                audit.addRequest(item.request)
                currentCoroutineContext().ensureActive(); enabled()
                val result = PrivateAudit(id, mode, audit.requestCount(), audit.errorCount(), audit.issues().size)
                audits[id] = mode to audit
                Json.encodeToString(result)
            } catch (e: Exception) { audit.delete(); throw e }
        }
        mcpTool<PrivacyAuditStatus>("Read request, error and issue counts for an audit started by this MCP connection. No raw Scanner status text is returned. Read findings with privacy_list_issues.") {
            enabled(); val (mode, audit) = audits[id] ?: throw PrivacyException("Unknown managed audit")
            Json.encodeToString(PrivateAudit(id, mode, audit.requestCount(), audit.errorCount(), audit.issues().size))
        }
        mcpTool<PrivacyStopAudit>("Stop/delete a managed Burp Scanner audit. Burp tasks survive MCP disconnect; use the Burp dashboard for tasks started by an older connection.") {
            enabled(); val entry = audits[id] ?: throw PrivacyException("Unknown managed audit")
            entry.second.delete(); audits.remove(id, entry); "Managed audit deleted"
        }
        fun issueFingerprint(issue: AuditIssue) = PrivacySession.digest(listOf(issue.name(), issue.baseUrl(), issue.detail(), issue.remediation()).joinToString("\u0000"))
        mcpTool<PrivacyListIssues>("List Scanner findings from Burp Site map, with private references, severity, confidence and evidence counts. No mandatory scope. Read masked finding details or HTTP evidence with privacy_prepare_issue.") {
            permission("scanner"); page(offset, count)
            val rows = api.siteMap().issues().withIndex().asSequence().filter { !inScopeOnly || api.scope().isInScope(it.value.baseUrl()) }
                .drop(offset).take(count).map { (index, issue) ->
                    val origin = PrivacySession.origin(issue.baseUrl())
                    val host = session.maskedAuthority(java.net.URI(issue.baseUrl()).rawAuthority, origin, config.sensitiveTerms(), config.allowlist())
                    PrivateIssueRow(session.reference(index, issueFingerprint(issue), origin, "issue"), issue.severity().name, issue.confidence().name, issue.requestResponses().size, host)
                }.toList()
            Json.encodeToString(rows)
        }
        mcpTool<PrivacyPrepareIssue>("Prepare masked finding details as a paged document, or set evidenceIndex to prepare one request/response pair and obtain its replayable HTTP reference. Finding metadata is filtered, never returned raw.") {
            permission("scanner")
            val ref = session.resolve(reference)
            if (ref.source != "issue") throw PrivacyException("Use a Scanner issue reference")
            val issue = api.siteMap().issues().getOrNull(ref.historyId) ?: throw PrivacyException("Issue no longer exists")
            if (issueFingerprint(issue) != ref.fingerprint) throw PrivacyException("Issue changed; list findings again")
            if (evidenceIndex != null) {
                if (evidenceIndex < 0) throw PrivacyException("Invalid evidence index")
                val evidence = issue.requestResponses().getOrNull(evidenceIndex) ?: throw PrivacyException("Issue evidence not found")
                val request = evidence.request()
                val origin = PrivacySession.origin(request.url())
                val id = config.privateTraffic.add("scanner", request, evidence.response()) ?: throw PrivacyException("Issue evidence exceeds memory limit")
                val evidenceRef = session.reference(id, PrivacySession.digest(request.toString()), origin, "scanner")
                Json.encodeToString(PrivateIssueEvidence(evidenceRef, session.prepare(request.toString(), evidence.response()?.toString().orEmpty(), origin, config.sensitiveTerms(), ref.generation, config.allowlist())))
            } else {
                val details = buildJsonObject {
                    put("title", issue.name()); put("url", issue.baseUrl()); put("detail", issue.detail()); put("remediation", issue.remediation())
                }.toString()
                val result = session.prepare("GET / HTTP/1.1\r\nHost: ${java.net.URI(ref.origin).rawAuthority}\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n$details", ref.origin, config.sensitiveTerms(), ref.generation, config.allowlist())
                Json.encodeToString(PrivateIssueDocument(result.responseDocument!!))
            }
        }
    }
}
