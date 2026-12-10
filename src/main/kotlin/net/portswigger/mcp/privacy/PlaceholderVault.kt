package net.portswigger.mcp.privacy

import java.util.UUID

/** In-memory primitive only. Not connected to MCP and not a disclosure-prevention boundary. */
class PlaceholderVault {
    private val realToPlaceholder = LinkedHashMap<String, String>()
    private val placeholderToReal = LinkedHashMap<String, String>()

    @Synchronized fun register(value: String): String {
        require(value.length >= 4) { "Values must contain at least four characters" }
        require(!value.contains(PREFIX)) { "Value contains reserved placeholder prefix" }
        return realToPlaceholder.getOrPut(value) {
            val placeholder = "$PREFIX${UUID.randomUUID().toString().replace("-", "")}__"
            placeholderToReal[placeholder] = value
            placeholder
        }
    }

    @Synchronized fun mask(input: String): String {
        require(!input.contains(PREFIX)) { "Input contains reserved placeholder prefix" }
        return replaceMatches(input, realToPlaceholder)
    }

    @Synchronized fun restore(input: String): String {
        val result = replaceMatches(input, placeholderToReal)
        require(!result.contains(PREFIX)) { "Unknown placeholder" }
        return result
    }

    private fun replaceMatches(input: String, replacements: Map<String, String>): String {
        if (replacements.isEmpty()) return input
        val pattern = Regex(replacements.keys.sortedByDescending { it.length }.joinToString("|") { Regex.escape(it) })
        return pattern.replace(input) { match -> replacements.getValue(match.value) }
    }

    companion object { const val PREFIX = "__PENTEST_PLACEHOLDER_" }
}
