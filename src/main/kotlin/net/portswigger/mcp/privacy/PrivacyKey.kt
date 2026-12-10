package net.portswigger.mcp.privacy

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Secret that makes placeholders deterministic: the same value on the same origin always gets the same
 * placeholder while the key is unchanged, so a lost mapping can be rebuilt by restoring the key.
 * Without the key a client cannot test guesses, not even for short values.
 */
class PrivacyKey private constructor(private val bytes: ByteArray) {
    /** Public identifier, embedded in every placeholder (32 hex characters). */
    val id: String = hex(sha256("burp-mcp-privacy/key-id/v1".toByteArray() + bytes).copyOf(16))

    fun hex(): String = hex(bytes)

    /** Human-copyable backup: `bmpk1-` + 8 groups of 8 hex characters + an 8-character checksum. */
    fun recoveryCode(): String = "bmpk1-" + hex().chunked(8).joinToString("-") + "-" + checksum(bytes)

    /**
     * Placeholder for [raw] on [origin]: `__MCP_<key ID, 8 hex>_<category>_<HMAC, 12 hex>__`. [category] is derived from
     * the value, so it is stable too. p16/p17 used the long form `__MCP_PRIVATE_<key ID>_<category>_<HMAC, 16 hex>__`;
     * both forms name the same value (the short HMAC is a prefix of the long one).
     */
    fun token(origin: String, raw: String, category: String): String =
        "${HttpMasker.PREFIX}${id.take(8)}_${category}_${mac(origin, raw).take(12)}__"

    /** First 16 hex characters of the HMAC (the identifier of a long-form placeholder). */
    fun mac(origin: String, raw: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(bytes, "HmacSHA256"))
        mac.update("v1".toByteArray()); mac.update(0)
        mac.update(origin.toByteArray(Charsets.UTF_8)); mac.update(0)
        return hex(mac.doFinal(raw.toByteArray(Charsets.UTF_8)).copyOf(8))
    }

    override fun equals(other: Any?) = other is PrivacyKey && MessageDigest.isEqual(bytes, other.bytes)
    override fun hashCode() = id.hashCode()
    override fun toString() = "PrivacyKey($id)"

    companion object {
        private val random = SecureRandom()
        fun random(): PrivacyKey = PrivacyKey(ByteArray(32).also(random::nextBytes))

        fun fromHex(text: String): PrivacyKey {
            require(text.matches(Regex("[0-9a-f]{64}"))) { "Invalid privacy key" }
            return PrivacyKey(text.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
        }

        /** Accepts the recovery code with or without dashes, spaces or the `bmpk1-` prefix. */
        fun parseRecoveryCode(code: String): PrivacyKey {
            val compact = code.trim().lowercase().removePrefix("bmpk1").filter { it in "0123456789abcdef" }
            if (compact.length != 72) throw PrivacyException("Recovery key must contain 72 hexadecimal characters (bmpk1-…)")
            val key = fromHex(compact.substring(0, 64))
            if (checksum(key.bytes) != compact.substring(64)) throw PrivacyException("Recovery key checksum does not match; check for typos")
            return key
        }

        private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)
        private fun checksum(bytes: ByteArray) = hex(sha256("burp-mcp-privacy/recovery/v1".toByteArray() + bytes).copyOf(4))
        private fun hex(data: ByteArray) = data.joinToString("") { "%02x".format(it) }
    }
}

/** Keys remembered on this machine (Burp user preferences), so a lost project can be recovered without the code. */
interface PrivacyKeyStore {
    data class Entry(val id: String, val label: String, val projectId: String, val lastUsed: Long)
    /** Records [key] as used by the current project (most recent first). */
    fun remember(key: PrivacyKey)
    /** Key last used by the current Burp project, if any. */
    fun currentProjectKey(): PrivacyKey?
    fun entries(): List<Entry>
    fun find(id: String): PrivacyKey?
}
