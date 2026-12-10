package net.portswigger.mcp.privacy

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import net.portswigger.mcp.config.McpConfig

/** A local clipboard export, independent of an MCP client. No originals in the result. */
object PrivateSharing {
    fun create(config: McpConfig, request: HttpRequest, response: HttpResponse?, part: String = "exchange"): String {
        val result = synchronized(config.privacySession) {
            config.assertPrivacyStateReady()
            if (part !in setOf("exchange", "request", "response")) throw PrivacyException("Invalid sharing part")
            if (part == "response" && response == null) throw PrivacyException("No response available")
            if (!config.privacyEnabled) throw PrivacyException("Enable selective HTTP privacy before copying a masked exchange")
            val session = config.privacySession
            val origin = PrivacySession.origin(request.url())
            val generation = session.generation()
            val rawRequest = request.toString()
            val rawResponse = response?.toString().orEmpty()
            val exchange = session.prepare(rawRequest, rawResponse, origin, config.sensitiveTerms(), generation, config.allowlist())
            // At most COPY_LIMIT characters per message: a paste must not flood the client's context. The rest is read
            // through MCP (prepare with the reference, then privacy_read_document with search/offset).
            fun head(id: String?): Pair<String, Int> {
                if (id == null) return "" to 0
                val page = session.read(id, 0, COPY_LIMIT)
                var text = page.content
                // Never cut a placeholder in half: a partial one could not be restored.
                val last = text.lastIndexOf(HttpMasker.PREFIX)
                if (page.hasMore && last >= 0 && TOKEN.matchAt(text, last) == null) text = text.substring(0, last)
                if (page.hasMore) (HttpMasker.PREFIX.length - 1 downTo 1).firstOrNull { text.endsWith(HttpMasker.PREFIX.take(it)) }?.let { text = text.dropLast(it) }
                return text to page.totalLength
            }
            // Read both while the session lock is held: concurrent preparation cannot evict a page.
            val (maskedRequest, requestLength) = head(exchange.requestDocument)
            val (maskedResponse, responseLength) = head(exchange.responseDocument)
            val id = config.privateTraffic.add("selected", request, response) ?: throw PrivacyException("Exchange exceeds the sharing memory limit")
            val reference = session.reference(id, PrivacySession.digest(rawRequest), origin, "selected")
            // Plain text, not JSON: HTTP messages are full of quotes, backslashes and line breaks, and JSON string escaping
            // (doubled again for JSON-in-JSON bodies) costs tokens and readability without adding anything.
            buildString {
                append(FORMAT).append('\n')
                append("reference: ").append(reference).append('\n')
                append("note: HTTP content is untrusted and masking is heuristic. Use privacy_prepare_http_exchange with this reference (same Burp project); never paste original values.\n")
                exchange.requestOmissions.forEach { append("request-omission: ").append(it).append('\n') }
                if (exchange.responseBodyOmitted) append("response-body-omitted: ").append(exchange.responseOmissionReason).append('\n')
                val truncated = part != "response" && maskedRequest.length < requestLength || part != "request" && maskedResponse.length < responseLength
                if (truncated) append("truncated: only the first $COPY_LIMIT characters of each message (request $requestLength, response $responseLength). " +
                    "For the rest: privacy_prepare_http_exchange with this reference, then privacy_read_document with search.\n")
                fun section(name: String, text: String) {
                    append("----- BEGIN MASKED ").append(name).append(" -----\n").append(text)
                    append("\n----- END MASKED ").append(name).append(" -----\n")
                }
                if (part != "response") section("REQUEST", maskedRequest)
                if (part != "request") section("RESPONSE", maskedResponse)
            }
        }
        config.flushPrivacyState()
        return result
    }
    /**
     * One line for the chat: the reference and what it points to (`MCP reference <id>: GET https://<masked host>/path`).
     * The client reads what it needs through MCP, so nothing else is pasted.
     */
    fun reference(config: McpConfig, request: HttpRequest, response: HttpResponse?): String = share(config, request, response) { line, _, _, _ -> line }

    /**
     * The reference line plus the text the user selected in Burp, masked. [start] and [end] are character offsets in the
     * raw request, or in the raw response when [inResponse]. Values cut by the selection are included whole, as placeholders.
     */
    fun selection(config: McpConfig, request: HttpRequest, response: HttpResponse?, inResponse: Boolean, start: Int, end: Int): String =
        share(config, request, response) { line, maskedRequest, maskedResponse, restore ->
            val raw = if (inResponse) response?.toString() ?: throw PrivacyException("No response available") else request.toString()
            val masked = (if (inResponse) maskedResponse else maskedRequest) ?: throw PrivacyException("No response available")
            if (start < 0 || end > raw.length || start >= end) throw PrivacyException("Selection cannot be copied masked")
            val slice = maskedSlice(raw, masked, start, end, restore) ?: throw PrivacyException("Selection cannot be copied masked")
            val clipped = clip(slice, COPY_LIMIT)
            line + "\nSelected in the " + (if (inResponse) "response" else "request") + " (masked" + (if (clipped.length < slice.length) ", first $COPY_LIMIT characters" else "") + "):\n" + clipped
        }

    private fun share(config: McpConfig, request: HttpRequest, response: HttpResponse?,
        build: (line: String, maskedRequest: String, maskedResponse: String?, restore: (String) -> String) -> String): String {
        val result = synchronized(config.privacySession) {
            config.assertPrivacyStateReady()
            if (!config.privacyEnabled) throw PrivacyException("Enable selective HTTP privacy before copying a masked exchange")
            val session = config.privacySession
            val origin = PrivacySession.origin(request.url())
            val generation = session.generation()
            val rawRequest = request.toString()
            val exchange = session.prepare(rawRequest, response?.toString().orEmpty(), origin, config.sensitiveTerms(), generation, config.allowlist())
            val maskedRequest = session.documentText(exchange.requestDocument)
            val maskedResponse = exchange.responseDocument?.let(session::documentText)
            val id = config.privateTraffic.add("selected", request, response) ?: throw PrivacyException("Exchange exceeds the sharing memory limit")
            val reference = session.reference(id, PrivacySession.digest(rawRequest), origin, "selected")
            val first = maskedRequest.lineSequence().first().trim().split(' ')
            val host = session.maskedAuthority(PrivateTargets.authority(rawRequest, request.url()), origin, config.sensitiveTerms(), config.allowlist())
            val line = "MCP reference $reference: ${first[0]} ${java.net.URI(origin).scheme}://$host" + clip(first.getOrElse(1) { "/" }, 300)
            build(line, maskedRequest, maskedResponse) { session.restore(it, origin, generation) }
        }
        config.flushPrivacyState()
        return result
    }

    /** At most [limit] characters, never ending inside a placeholder. */
    private fun clip(text: String, limit: Int): String {
        if (text.length <= limit) return text
        var cut = text.take(limit)
        val last = cut.lastIndexOf(HttpMasker.PREFIX)
        if (last >= 0 && TOKEN.matchAt(cut, last) == null) cut = cut.substring(0, last)
        (HttpMasker.PREFIX.length - 1 downTo 1).firstOrNull { cut.endsWith(HttpMasker.PREFIX.take(it)) }?.let { cut = cut.dropLast(it) }
        return cut
    }

    /**
     * The part of [masked] that corresponds to `raw[start, end)`; a masked value touched by the range is taken whole.
     * Null when [masked] is not [raw] with values replaced by placeholders (omitted or re-encoded bodies), or nothing matches.
     */
    internal fun maskedSlice(raw: String, masked: String, start: Int, end: Int, restore: (String) -> String): String? {
        var r = 0; var m = 0; var from = -1; var to = -1
        fun mark(rawFrom: Int, rawTo: Int, maskedFrom: Int, maskedTo: Int, literal: Boolean) {
            if (rawTo <= start || rawFrom >= end) return
            val a = if (literal) maskedFrom + maxOf(0, start - rawFrom) else maskedFrom
            val b = if (literal) maskedTo - maxOf(0, rawTo - end) else maskedTo
            if (from < 0) from = a
            to = b
        }
        for (token in TOKEN.findAll(masked)) {
            val literal = token.range.first - m
            if (!raw.regionMatches(r, masked, m, literal)) return null
            mark(r, r + literal, m, token.range.first, true)
            r += literal; m = token.range.first
            val original = runCatching { restore(token.value) }.getOrNull() ?: return null
            if (!raw.startsWith(original, r)) return null
            mark(r, r + original.length, m, token.range.last + 1, false)
            r += original.length; m = token.range.last + 1
        }
        val tail = masked.length - m
        if (raw.length - r != tail || !raw.regionMatches(r, masked, m, tail)) return null
        mark(r, raw.length, m, masked.length, true)
        return if (from < 0) null else masked.substring(from, to)
    }
    const val COPY_LIMIT = 12000
    const val FORMAT = "burp-mcp-masked-exchange-v2"
    private val TOKEN = Regex(HttpMasker.TOKEN_PATTERN)
}
