package net.portswigger.mcp.privacy

import burp.api.montoya.http.message.requests.HttpRequest
import net.portswigger.mcp.config.McpConfig
import java.net.URI

/** Masked target names, so the user can tell the MCP client "the target is X" without revealing X. */
object PrivateTargets {
    private val HOST_HEADER = Regex("(?im)^(?:Host|:authority):[ \\t]*([^\\r\\n]*?)[ \\t]*\\r?$")

    /** The authority exactly as the masked document shows it (Host header), else the URL authority. */
    fun authority(request: HttpRequest): String = authority(request.toString(), request.url())

    fun authority(raw: String, url: String): String {
        val separator = Regex("\\r?\\n\\r?\\n").find(raw)?.range?.first ?: raw.length
        HOST_HEADER.find(raw.substring(0, separator))?.groupValues?.get(1)?.takeIf { it.isNotEmpty() }?.let { return it }
        return URI(url).rawAuthority ?: throw PrivacyException("Unsupported HTTP origin")
    }

    /** `https://__MCP_<key>_HOST_<hmac>__/`: the same placeholder the client sees in that origin's documents. */
    fun maskedTarget(config: McpConfig, request: HttpRequest): String {
        val result = synchronized(config.privacySession) {
            config.assertPrivacyStateReady()
            if (!config.privacyEnabled) throw PrivacyException("Enable selective HTTP privacy before copying a masked target")
            val url = request.url()
            val origin = PrivacySession.origin(url)
            val host = config.privacySession.maskedAuthority(authority(request.toString(), url), origin, config.sensitiveTerms(), config.allowlist())
            "${URI(origin).scheme}://$host/"
        }
        config.flushPrivacyState()
        return result
    }
}
