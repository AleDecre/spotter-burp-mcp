package net.portswigger.mcp.security

import net.portswigger.mcp.config.Dialogs

/**
 * Local confirmation before a request in which the agent spelled out, in clear, a value that is masked for the target
 * (or a sensitive term). Placeholders are deterministic, so the result of such a request would confirm a guess.
 */
interface ClearValueHandler {
    suspend fun confirm(values: List<String>): Boolean
}

class SwingClearValueHandler : ClearValueHandler {
    override suspend fun confirm(values: List<String>): Boolean {
        val message = buildString {
            appendLine("The agent wrote in clear a value that is masked for this target:")
            appendLine()
            values.take(8).forEach { appendLine(if (it.length > 120) it.take(120) + "…" else it) }
            if (values.size > 8) appendLine("… and ${values.size - 8} more")
            appendLine()
            append("If you did not give it this value, it is guessing: the response would confirm the guess. Deny or Esc blocks the request.")
        }
        return Dialogs.requestOption(findBurpFrame(), message, arrayOf("Send anyway", "Deny")) == 0
    }
}

object ClearValueGuard {
    var handler: ClearValueHandler = SwingClearValueHandler()
}
