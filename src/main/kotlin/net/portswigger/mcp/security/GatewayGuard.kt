package net.portswigger.mcp.security

import net.portswigger.mcp.config.Dialogs

/**
 * Local confirmation before work that Burp's built-in tools would do on the agent's behalf and that Spotter cannot
 * judge alone: attacks, scans and searches of the whole traffic for clear text.
 */
interface GatewayConfirmHandler {
    suspend fun confirm(title: String, lines: List<String>): Boolean
}

class SwingGatewayConfirmHandler : GatewayConfirmHandler {
    override suspend fun confirm(title: String, lines: List<String>): Boolean {
        val message = buildString {
            appendLine(title)
            appendLine()
            lines.take(12).forEach { appendLine(if (it.length > 160) it.take(160) + "…" else it) }
            if (lines.size > 12) appendLine("… and ${lines.size - 12} more")
            appendLine()
            append("Deny or Esc refuses it; the agent is told it was denied locally.")
        }
        return Dialogs.requestOption(findBurpFrame(), message, arrayOf("Allow", "Deny")) == 0
    }
}

object GatewayGuard {
    var handler: GatewayConfirmHandler = SwingGatewayConfirmHandler()
}
