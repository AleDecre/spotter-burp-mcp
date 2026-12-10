package net.portswigger.mcp

/** What the Spotter tab shows about connected clients: who initialized a session and the last tool call. */
object ClientActivity {
    @Volatile var clients: () -> List<String> = { emptyList() }
    @Volatile var lastTool: String? = null; private set
    @Volatile var lastCallAt: Long = 0; private set
    /** Set when the extension updated a client configuration by itself (for example a new bridge). */
    @Volatile var notice: String? = null

    fun recordCall(tool: String) { lastTool = tool; lastCallAt = System.currentTimeMillis() }

    fun describe(running: Boolean, now: Long = System.currentTimeMillis()): String {
        if (!running) return "Client: server is not running"
        val names = runCatching { clients() }.getOrDefault(emptyList()).map(::label).distinct()
        val last = lastTool?.let { "last call $it ${ago(now - lastCallAt)}" }
        val text = when {
            names.isNotEmpty() -> "Client: ${names.joinToString(", ")}" + (last?.let { " · $it" }.orEmpty())
            last != null -> "Client: $last"
            else -> "No client connected yet"
        }
        return text + (notice?.let { " · $it" }.orEmpty())
    }

    internal fun label(name: String) = when (name.lowercase()) {
        "claude-ai" -> "Claude Desktop"
        "claude-code" -> "Claude Code"
        "codex-mcp-client" -> "Codex"
        "visual studio code" -> "VS Code"
        else -> name.take(40)
    }

    internal fun ago(ms: Long): String {
        val s = (ms / 1000).coerceAtLeast(0)
        return when {
            s < 5 -> "just now"
            s < 60 -> "$s s ago"
            s < 3600 -> "${s / 60} min ago"
            else -> "${s / 3600} h ago"
        }
    }
}
