package net.portswigger.mcp.privacy

/**
 * Local exceptions to selective masking. One rule per line:
 *  - `key:orderId`   field name kept readable (JSON, query, form, colon text, header, cookie name);
 *                     compared like the masker does: case-insensitive, letters and digits only.
 *  - `re:^[A-Z0-9]{6}$` values fully matching the regular expression stay readable.
 *  - `value:ABC123` or plain `ABC123` exactly that value stays readable.
 *  - lines starting with `#` are comments.
 * Extra sensitive terms always win: a value containing one is masked anyway.
 * Pattern detections (e-mail, JWT, card, IBAN, host...) inside an allowed field still apply.
 */
class PrivacyAllowlist private constructor(
    val keys: Set<String>,
    val values: Set<String>,
    val patterns: List<Regex>,
) {
    val isEmpty: Boolean get() = keys.isEmpty() && values.isEmpty() && patterns.isEmpty()

    fun allowsKey(key: String): Boolean = keys.isNotEmpty() && normalizeKey(key) in keys

    fun allowsValue(value: String): Boolean =
        value.isNotEmpty() && (value in values || patterns.any { it.matches(value) })

    companion object {
        val EMPTY = PrivacyAllowlist(emptySet(), emptySet(), emptyList())
        const val MAX_RULES = 200
        const val MAX_RULE_LENGTH = 500

        fun normalizeKey(key: String): String = key.lowercase().filter(Char::isLetterOrDigit)

        private fun rules(text: String) = text.lines().map(String::trim).filter { it.isNotEmpty() && !it.startsWith("#") }.distinct()

        /** Throws [PrivacyException] with a user-readable message when a rule is invalid. */
        fun parse(text: String): PrivacyAllowlist {
            val lines = rules(text)
            if (lines.size > MAX_RULES) throw PrivacyException("Use up to $MAX_RULES allowlist rules")
            val keys = LinkedHashSet<String>(); val values = LinkedHashSet<String>(); val patterns = ArrayList<Regex>()
            lines.forEachIndexed { index, line ->
                if (line.length > MAX_RULE_LENGTH) throw PrivacyException("Allowlist rule ${index + 1} is longer than $MAX_RULE_LENGTH characters")
                when {
                    line.startsWith("key:", ignoreCase = true) -> {
                        val key = normalizeKey(line.substring(4))
                        if (key.isEmpty()) throw PrivacyException("Allowlist rule ${index + 1}: key: needs a field name")
                        keys += key
                    }
                    line.startsWith("re:", ignoreCase = true) -> {
                        val source = line.substring(3).trim()
                        if (source.isEmpty()) throw PrivacyException("Allowlist rule ${index + 1}: re: needs a regular expression")
                        patterns += try { Regex(source) } catch (e: Exception) {
                            throw PrivacyException("Allowlist rule ${index + 1}: invalid regular expression")
                        }
                    }
                    line.startsWith("value:", ignoreCase = true) -> {
                        val value = line.substring(6).trim()
                        if (value.isEmpty()) throw PrivacyException("Allowlist rule ${index + 1}: value: needs a value")
                        values += value
                    }
                    else -> values += line
                }
            }
            return PrivacyAllowlist(keys, values, patterns)
        }

        /** Non-blocking warnings shown before applying rules that weaken masking broadly. */
        fun warnings(text: String): List<String> {
            val allow = parse(text)
            val out = ArrayList<String>()
            allow.patterns.forEach { pattern ->
                val matched = PROBES.count { pattern.matches(it) }
                if (pattern.matches("") || matched >= 2)
                    out += "re:${pattern.pattern} matches very generic values ($matched of ${PROBES.size} sample secrets): it effectively disables masking."
            }
            allow.keys.filter { key -> SECRET_KEYS.any(key::contains) }.forEach {
                out += "key:$it looks like a credential or session field: its value will be visible to the MCP client."
            }
            allow.values.filter { it.length < 3 }.forEach {
                out += "\"$it\" is very short: it will stay readable wherever it is detected."
            }
            return out
        }

        /** Line to append for a single value taken from the local mapping view, or null if not representable. */
        fun ruleForValue(value: String): String? {
            if (value.isEmpty() || value.length > MAX_RULE_LENGTH - 6 || value.any { it == '\n' || it == '\r' }) return null
            if (value != value.trim()) return null
            val lower = value.lowercase()
            return if (value.startsWith("#") || lower.startsWith("key:") || lower.startsWith("re:") || lower.startsWith("value:")) "value:$value" else value
        }

        private val SECRET_KEYS = listOf("password", "passwd", "secret", "token", "apikey", "session", "authorization", "cookie", "privatekey", "accesskey", "csrf")
        private val PROBES = listOf(
            "a", "secret-token-abc", "alice@example.com", "4111111111111111",
            "eyJhbGciOiJIUzI1NiJ9.e30.sig", "client.example.com", "550e8400-e29b-41d4-a716-446655440000",
            "Mario Rossi", "IT60X0542811101000000123456",
        )
    }
}
