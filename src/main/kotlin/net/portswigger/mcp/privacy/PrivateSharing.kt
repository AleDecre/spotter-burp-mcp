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
    const val COPY_LIMIT = 12000
    const val FORMAT = "burp-mcp-masked-exchange-v2"
    private val TOKEN = Regex(HttpMasker.TOKEN_PATTERN)
}
