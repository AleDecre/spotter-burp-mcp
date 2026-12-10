// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.security

import burp.api.montoya.MontoyaApi
import net.portswigger.mcp.config.Dialogs
import net.portswigger.mcp.config.McpConfig

interface UserApprovalHandler {
    suspend fun requestApproval(
        hostname: String, port: Int, config: McpConfig, requestContent: String? = null, api: MontoyaApi? = null
    ): Boolean
}

private val REQUEST_LINE = Regex("^[A-Z][A-Z0-9_-]{1,15} \\S+ HTTP/[0-9.]+\\s*$")

class SwingUserApprovalHandler : UserApprovalHandler {
    override suspend fun requestApproval(
        hostname: String, port: Int, config: McpConfig, requestContent: String?, api: MontoyaApi?
    ): Boolean {
        // Privacy tools put a one-line description of the operation before the request: show it as text, not as part of the request.
        val lines = requestContent?.lines().orEmpty()
        val split = lines.size > 1 && !REQUEST_LINE.matches(lines[0]) && REQUEST_LINE.matches(lines[1])
        val operation = if (split) lines[0].trim() else null
        val request = if (split) lines.drop(1).joinToString("\n") else requestContent
        val message = buildString {
            appendLine("The agent wants to send a request to:")
            appendLine()
            appendLine("$hostname:$port")
            operation?.takeIf { it.isNotEmpty() }?.let { appendLine(); appendLine(it) }
            appendLine()
            append("Deny or Esc blocks it. \"Always allow\" stops asking for this target.")
        }

        val options = arrayOf(
            "Allow once", "Always allow host", "Always allow host:port", "Deny"
        )

        val burpFrame = findBurpFrame()

        val result = Dialogs.requestOption(
            burpFrame, message, options, request, api
        )

        return when (result) {
            0 -> true

            1 -> {
                config.addAutoApproveTarget(hostname)
                true
            }

            2 -> {
                config.addAutoApproveTarget("$hostname:$port")
                true
            }

            else -> false
        }
    }
}

object HttpRequestSecurity {

    var approvalHandler: UserApprovalHandler = SwingUserApprovalHandler()

    private fun isAutoApproved(hostname: String, port: Int, config: McpConfig): Boolean {
        val target = "$hostname:$port"
        val hostOnly = hostname
        val targets = config.getAutoApproveTargetsList()

        return targets.any { approved ->
            when {
                approved.equals(target, ignoreCase = true) -> true

                approved.equals(hostOnly, ignoreCase = true) -> true

                approved.startsWith("*.") -> {
                    val domain = approved.substring(2)
                    isValidWildcardMatch(hostname, domain)
                }

                else -> false
            }
        }
    }

    private fun isValidWildcardMatch(hostname: String, domain: String): Boolean {
        if (domain.isEmpty() || domain.contains("*")) return false

        if (hostname.length <= domain.length) return false

        val expectedSuffix = ".$domain"
        if (!hostname.endsWith(expectedSuffix, ignoreCase = true)) return false

        val subdomain = hostname.substring(0, hostname.length - expectedSuffix.length)

        if (subdomain.isEmpty()) return false

        return subdomain.split(".").all { label ->
            label.isNotEmpty() && label.length <= 63 && !label.startsWith("-") && !label.endsWith("-") && label.matches(
                Regex("^[a-zA-Z0-9-]+$")
            )
        }
    }

    suspend fun checkHttpRequestPermission(
        hostname: String, port: Int, config: McpConfig, requestContent: String? = null, api: MontoyaApi? = null
    ): Boolean {
        val event = config.activity.begin("local_http_authorization")
        if (!config.requireHttpRequestApproval) {
            config.activity.finish(event, "POLICY_DISABLED")
            return true
        }

        if (isAutoApproved(hostname, port, config)) {
            config.activity.finish(event, "AUTO_APPROVED")
            return true
        }

        return try {
            val allowed = approvalHandler.requestApproval(hostname, port, config, requestContent, api)
            config.activity.finish(event, if (allowed) "APPROVED" else "DENIED")
            allowed
        } catch (e: Exception) { config.activity.finish(event, "INTERRUPTED"); throw e }
    }
}