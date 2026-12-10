package net.portswigger.mcp.privacy

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import burp.api.montoya.persistence.Preferences
import io.mockk.every
import io.mockk.mockk
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PrivacyKeyTest {
    private val origin = "https://client.example:443"
    private val req = "POST /api HTTP/1.1\r\nHost: client.example\r\nContent-Type: application/json\r\n\r\n{\"orderId\":\"11\",\"email\":\"alice@company.test\",\"memo\":\"hello\"}"
    private val other = "POST /api HTTP/1.1\r\nHost: client.example\r\nContent-Type: application/json\r\n\r\n{\"userId\":\"U-77\",\"orderId\":\"11\"}"
    private val tokens = Regex(HttpMasker.TOKEN_PATTERN)
    private fun placeholders(text: String) = tokens.findAll(text).map { it.value }.toSet()

    @Test fun `same key gives the same placeholders whatever the reading order`() {
        val key = PrivacyKey.random()
        val a = HttpMasker(key); val (a1, _) = a.maskPair(req, "", origin); val (a2, _) = a.maskPair(other, "", origin)
        val b = HttpMasker(key); val (b2, _) = b.maskPair(other, "", origin); val (b1, _) = b.maskPair(req, "", origin)
        assertEquals(a1, b1); assertEquals(a2, b2)
        val short = key.id.take(8)
        assertTrue(Regex("\"orderId\":\"__MCP_${short}_VALUE_[0-9a-f]{12}__\"").containsMatchIn(a1), a1)
        assertTrue(a1.contains("_EMAIL_")); assertTrue(a1.contains("Host: __MCP_${short}_HOST_"))
        assertFalse(a1.contains("PRIVATE"))
        assertEquals(req, b.restore(a1, origin))
    }

    @Test fun `legacy long placeholders still restore and are replaced by short ones`() {
        val key = PrivacyKey.random()
        val masker = HttpMasker(key)
        val (masked, _) = masker.maskPair(req, "", origin)
        // The long form of each placeholder in the output: same key ID (32 hex) and first 16 hex of the same HMAC.
        val long = masked.replace(tokens) { m ->
            val original = masker.restore(m.value, origin)
            "__MCP_PRIVATE_${key.id}_${HttpMasker.category(original)}_${key.mac(origin, original)}__"
        }
        assertTrue(long.contains("__MCP_PRIVATE_${key.id}_HOST_"), long)
        assertEquals(req, masker.restore(long, origin))
        // A legacy project state (long tokens) migrates: output becomes short, old text still restores.
        val state = masker.snapshot()
        val legacyState = state.copy(values = state.values.map { v -> v.copy(token = "__MCP_PRIVATE_${key.id}_${HttpMasker.category(v.original)}_${key.mac(v.origin, v.original)}__") })
        val migrated = HttpMasker.fromState(legacyState, key)
        assertEquals(req, migrated.restore(long, origin))
        assertEquals(masked, migrated.maskPair(req, "", origin).first)
        assertEquals(req, HttpMasker.fromState(migrated.snapshot(), key).restore(long, origin))
        // A wrong HMAC in a long token is tampering.
        assertThrows(IllegalArgumentException::class.java) {
            HttpMasker.fromState(legacyState.copy(values = legacyState.values.mapIndexed { i, v -> if (i == 0) v.copy(token = v.token.dropLast(3) + (if (v.token[v.token.length - 3] == '0') "1" else "0") + "__") else v }), key)
        }
    }

    @Test fun `different keys or origins give different placeholders`() {
        val key = PrivacyKey.random()
        val (x, _) = HttpMasker(key).maskPair(req, "", origin)
        val (y, _) = HttpMasker(PrivacyKey.random()).maskPair(req, "", origin)
        val (z, _) = HttpMasker(key).maskPair(req, "", "http://client.example:80")
        assertTrue(placeholders(x).intersect(placeholders(y)).isEmpty())
        assertTrue(placeholders(x).intersect(placeholders(z)).isEmpty())
    }

    @Test fun `placeholders from another key are rejected with an explicit message`() {
        val (masked, _) = HttpMasker(PrivacyKey.random()).maskPair(req, "", origin)
        val error = assertThrows(PrivacyException::class.java) { HttpMasker(PrivacyKey.random()).restore(masked, origin) }
        assertTrue(error.message!!.contains("another placeholder key"), error.message)
        val known = HttpMasker(PrivacyKey.random())
        val unknown = known.key.token(origin, "never-seen", "VALUE")
        assertEquals("Unknown or expired privacy placeholder", assertThrows(PrivacyException::class.java) { known.restore(unknown, origin) }.message)
    }

    @Test fun `recovery code round trips and detects typos`() {
        val key = PrivacyKey.random()
        val code = key.recoveryCode()
        assertTrue(code.matches(Regex("bmpk1-(?:[0-9a-f]{8}-){8}[0-9a-f]{8}")), code)
        assertEquals(key, PrivacyKey.parseRecoveryCode(code))
        assertEquals(key, PrivacyKey.parseRecoveryCode("  " + code.uppercase().replace("-", " ") + "\n"))
        val typo = code.substring(0, 10) + (if (code[10] == '0') '1' else '0') + code.substring(11)
        assertThrows(PrivacyException::class.java) { PrivacyKey.parseRecoveryCode(typo) }
        assertThrows(PrivacyException::class.java) { PrivacyKey.parseRecoveryCode("bmpk1-1234") }
    }

    @Test fun `category depends only on the value`() {
        assertEquals("EMAIL", HttpMasker.category("alice@company.test"))
        assertEquals("IP", HttpMasker.category("10.0.0.1")); assertEquals("IP", HttpMasker.category("fd00::1234"))
        assertEquals("HOST", HttpMasker.category("tenant.customer.xyz")); assertEquals("HOST", HttpMasker.category("intranet:8443"))
        assertEquals("TOKEN", HttpMasker.category("eyJhbGciOiJIUzI1NiJ9.e30.sig"))
        assertEquals("CARD", HttpMasker.category("4111111111111111")); assertEquals("IBAN", HttpMasker.category("IT60X0542811101000000123456"))
        assertEquals("VALUE", HttpMasker.category("11")); assertEquals("VALUE", HttpMasker.category("1.5.0")); assertEquals("VALUE", HttpMasker.category("intranet"))
    }

    @Test fun `saved state round trips and tampering is rejected`() {
        val masker = HttpMasker(); val (masked, _) = masker.maskPair(req, "", origin)
        val state = masker.snapshot()
        val reopened = HttpMasker.fromState(state)
        assertEquals(masker.key, reopened.key); assertEquals(req, reopened.restore(masked, origin))
        val swapped = state.copy(values = state.values.mapIndexed { i, v -> if (i == 0) v.copy(original = v.original + "x") else v })
        assertThrows(IllegalArgumentException::class.java) { HttpMasker.fromState(swapped) }
        assertThrows(IllegalArgumentException::class.java) { HttpMasker.fromState(state.copy(namespace = "0".repeat(32))) }
    }

    @Test fun `legacy counter project state keeps its counter placeholders and adds deterministic ones`() {
        val legacy = "ab".repeat(16)
        val old = HttpMasker.State(legacy, listOf(
            HttpMasker.Value(origin, "client.example", "__MCP_PRIVATE_${legacy}_HOST_1__", false),
            HttpMasker.Value(origin, "11", "__MCP_PRIVATE_${legacy}_VALUE_2__", false)))
        val key = PrivacyKey.random()
        val migrated = HttpMasker.fromState(old, key)
        assertEquals(key, migrated.key)
        val (masked, _) = migrated.maskPair(req, "", origin)
        // Output uses the current short placeholders; text written with the legacy counters still restores.
        assertTrue(masked.contains("Host: __MCP_${key.id.take(8)}_HOST_"), masked)
        assertTrue(masked.contains("_${key.id.take(8)}_EMAIL_"), masked)
        assertFalse(masked.contains("PRIVATE"), masked)
        assertEquals("Host: client.example {\"orderId\":\"11\"}", migrated.restore("Host: __MCP_PRIVATE_${legacy}_HOST_1__ {\"orderId\":\"__MCP_PRIVATE_${legacy}_VALUE_2__\"}", origin))
        assertEquals(req, migrated.restore(masked, origin))
        val resaved = HttpMasker.fromState(migrated.snapshot())
        assertEquals(req, resaved.restore(masked, origin))
        assertEquals("client.example", resaved.restore("__MCP_PRIVATE_${legacy}_HOST_1__", origin))
        // Counters may have gaps after eviction, but must stay legacy counters.
        HttpMasker.fromState(old.copy(values = old.values.reversed()), key)
        assertThrows(IllegalArgumentException::class.java) {
            HttpMasker.fromState(old.copy(values = listOf(old.values[0].copy(token = "__MCP_PRIVATE_${legacy}_VALUE_abc__"))), key)
        }
    }

    private class MemoryPreferences {
        val data = HashMap<String, String>()
        val mock: Preferences = mockk<Preferences>().also { p ->
            every { p.getString(any()) } answers { data[firstArg()] }
            every { p.setString(any(), any()) } answers { data[firstArg()] = secondArg() }
        }
    }

    private fun config(project: MutableMap<String, Any>, prefs: Preferences, projectId: String): McpConfig {
        val storage = mockk<PersistedObject>()
        every { storage.getString(any()) } answers { project[firstArg()] as? String }
        every { storage.getBoolean(any()) } answers { project[firstArg()] as? Boolean }
        every { storage.getInteger(any()) } answers { project[firstArg()] as? Int }
        every { storage.setString(any(), any()) } answers { project[firstArg()] = secondArg<String>() }
        every { storage.setBoolean(any(), any()) } answers { project[firstArg()] = secondArg<Boolean>() }
        return McpConfig(storage, mockk<Logging>(relaxed = true)).also {
            it.keyStore = PreferencesPrivacyKeyStore(prefs, { projectId }, { "Engagement $projectId" })
            it.enableProjectPersistence(automatic = false)
        }
    }
    private fun copy(config: McpConfig): String {
        // Relaxed: the project checkpoint also serializes captured evidence (service, bytes).
        val request = mockk<HttpRequest>(relaxed = true)
        every { request.url() } returns "https://client.example/api"; every { request.toString() } returns req
        return SharedCopy(PrivateSharing.create(config, request, null, "request")).request!!
    }

    @Test fun `lost project state gets the same placeholders back from the machine key store`() {
        val prefs = MemoryPreferences()
        val first = config(mutableMapOf(), prefs.mock, "project-1")
        val masked = copy(first); first.cleanup()
        // Same Burp project, saved map gone (cleared extension data): key recovered automatically.
        val emptied = config(mutableMapOf(), prefs.mock, "project-1")
        try { assertEquals(masked, copy(emptied)); assertEquals(first.privacySession.keyId(), emptied.privacySession.keyId()) } finally { emptied.cleanup() }
        // Brand new project: different key until the user restores the old one.
        val fresh = config(mutableMapOf(), prefs.mock, "project-2")
        try {
            assertNotEquals(masked, copy(fresh))
            val stored = fresh.keyStore!!.entries().first { it.projectId == "project-1" }
            assertEquals("Engagement project-1", stored.label)
            fresh.changePrivacyKey(fresh.keyStore!!.find(stored.id)!!)
            assertEquals(masked, copy(fresh))
            assertEquals(stored.id, fresh.keyStore!!.currentProjectKey()!!.id)
        } finally { fresh.cleanup() }
    }

    @Test fun `new session keeps placeholders, rotation changes them, recovery code restores them`() {
        val prefs = MemoryPreferences()
        val config = config(mutableMapOf(), prefs.mock, "p")
        try {
            val masked = copy(config)
            val code = config.privacySession.key().recoveryCode()
            config.resetPrivacyState()
            assertEquals(masked, copy(config))
            config.changePrivacyKey(PrivacyKey.random())
            assertNotEquals(masked, copy(config))
            config.changePrivacyKey(PrivacyKey.parseRecoveryCode(code))
            assertEquals(masked, copy(config))
        } finally { config.cleanup() }
    }

    private fun secret(i: Int) = "POST /x HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"password\":\"secret-value-$i\"}"

    @Test fun `a full map evicts least recently used entries instead of failing and placeholders come back identical`() {
        val masker = HttpMasker(PrivacyKey.random(), maxValues = 50)
        val (first, _) = masker.maskPair(secret(0), "", origin)
        repeat(120) { masker.maskPair(secret(it + 1), "", origin) }
        assertTrue(masker.size <= 50); assertTrue(masker.evicted > 0)
        assertEquals("Unknown or expired privacy placeholder", assertThrows(PrivacyException::class.java) { masker.restore(first, origin) }.message)
        val (again, _) = masker.maskPair(secret(0), "", origin)
        assertEquals(first, again)
        assertEquals(secret(0), masker.restore(first, origin))
    }

    @Test fun `recently used values survive eviction and one oversized exchange still fails explicitly`() {
        val masker = HttpMasker(PrivacyKey.random(), maxValues = 50)
        val (hot, _) = masker.maskPair(secret(0), "", origin)
        repeat(120) { masker.maskPair(secret(it + 1), "", origin); masker.restore(hot, origin); masker.maskPair(secret(0), "", origin) }
        assertEquals(secret(0), masker.restore(hot, origin))
        val big = "POST /x HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{" + (1..60).joinToString(",") { "\"password$it\":\"value-number-$it\"" } + "}"
        assertThrows(PrivacyException::class.java) { HttpMasker(PrivacyKey.random(), maxValues = 50).maskPair(big, "", origin) }
    }

    @Test fun `encoded variants are masked on demand without being stored up front`() {
        val masker = HttpMasker()
        masker.maskPair(secret(1), "", origin)
        val stored = masker.size
        repeat(5) { masker.maskPair(secret(1), "", origin) }
        assertEquals(stored, masker.size)
        val encoded = java.util.Base64.getEncoder().encodeToString("secret-value-1".toByteArray())
        val raw = "GET /p?x=1 HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nmemo $encoded and secret-value-1%20"
        val (masked, _) = masker.maskPair(raw, "", origin)
        assertFalse(masked.contains(encoded)); assertFalse(masked.contains("secret-value-1"))
        assertEquals(raw, masker.restore(masked, origin))
        assertEquals(masked, HttpMasker.fromState(masker.snapshot()).maskPair(raw, "", origin).first)
    }

    @Test fun `machine store ignores corrupted entries and keeps at most 50 keys`() {
        val prefs = MemoryPreferences()
        var project = "p0"
        val store = PreferencesPrivacyKeyStore(prefs.mock, { project }, { "" })
        prefs.data[PreferencesPrivacyKeyStore.KEY] = "not json"
        assertTrue(store.entries().isEmpty())
        val keys = (1..55).map { PrivacyKey.random().also { key -> project = "p$it"; store.remember(key) } }
        assertEquals(50, store.entries().size)
        assertEquals(keys.last(), store.currentProjectKey())
        assertNull(store.find(keys.first().id))
    }
}
