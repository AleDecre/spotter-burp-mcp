package net.portswigger.mcp.privacy

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PrivacyAllowlistTest {
    private val origin = "https://client.example:443"
    private fun allow(text: String) = PrivacyAllowlist.parse(text)
    private fun request(body: String, query: String = "") =
        "POST /api/orders$query HTTP/1.1\r\nHost: client.example\r\nX-Order-Id: H-778\r\nCookie: orderId=C-991; sid=private-cookie\r\nContent-Type: application/json\r\n\r\n$body"

    @Test fun `key rules keep the field readable in JSON query header cookie and form while other IDs stay masked`() {
        val masker = HttpMasker()
        val raw = request("{\"orderId\":\"A1B2\",\"order_id\":42,\"customerId\":\"CUST-7781\"}", "?orderId=Q-55&userId=U-1")
        val (masked, _) = masker.maskPair(raw, "", origin, allow = allow("key:orderId\nkey:x-order-id"))
        for (clear in listOf("\"orderId\":\"A1B2\"", "\"order_id\":42", "orderId=Q-55", "X-Order-Id: H-778", "orderId=C-991")) assertTrue(masked.contains(clear), clear)
        for (secret in listOf("CUST-7781", "U-1", "private-cookie", "client.example")) assertFalse(masked.contains(secret), secret)
        assertEquals(raw, masker.restore(masked, origin))
        val form = "POST /f HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\norderId=F-12&sessionId=S-9"
        val (maskedForm, _) = HttpMasker().maskPair(form, "", origin, allow = allow("key:orderId"))
        assertTrue(maskedForm.contains("orderId=F-12")); assertFalse(maskedForm.contains("S-9"))
    }

    @Test fun `regex and exact value rules match whole values only`() {
        val masker = HttpMasker()
        val raw = request("{\"id\":\"AB12CD\",\"ticketId\":\"AB12CDE\",\"refId\":\"exact-1\",\"otherId\":\"exact-12\"}")
        val (masked, _) = masker.maskPair(raw, "", origin, allow = allow("re:^[A-Z0-9]{6}$\nexact-1"))
        assertTrue(masked.contains("\"id\":\"AB12CD\"")); assertTrue(masked.contains("\"refId\":\"exact-1\""))
        assertFalse(masked.contains("AB12CDE")); assertFalse(masked.contains("exact-12"))
        assertEquals(raw, masker.restore(masked, origin))
    }

    @Test fun `extra sensitive terms win and other detectors still apply inside allowed fields`() {
        val masker = HttpMasker()
        val raw = request("{\"orderId\":\"Nightingale-77\",\"refId\":\"alice@company.test\",\"memo\":\"Nightingale\"}")
        val (masked, _) = masker.maskPair(raw, "", origin, listOf("Nightingale"), allow("key:orderId\nkey:refId"))
        assertFalse(masked.contains("Nightingale")); assertFalse(masked.contains("alice@company.test"))
        assertEquals(raw, masker.restore(masked, origin))
    }

    @Test fun `applying an allowlist keeps old placeholders valid and stops propagating the value`() {
        val masker = HttpMasker()
        val raw = request("{\"orderId\":\"ORD-12345\",\"memo\":\"see ORD-12345\"}")
        val (before, _) = masker.maskPair(raw, "", origin)
        assertFalse(before.contains("ORD-12345"))
        val (after, _) = masker.maskPair(raw, "", origin, allow = allow("key:orderId\nORD-12345"))
        assertTrue(after.contains("\"orderId\":\"ORD-12345\"")); assertTrue(after.contains("see ORD-12345"))
        // A placeholder distributed before the rule still restores, also mixed with clear text.
        assertEquals(raw, masker.restore(before, origin))
        assertEquals(raw, masker.restore(after, origin))
    }

    @Test fun `key rule protects the field even when its value was registered earlier`() {
        val masker = HttpMasker()
        val raw = request("{\"orderId\":\"ORD-99999\"}")
        masker.maskPair(raw, "", origin)
        val (after, _) = masker.maskPair(raw, "", origin, allow = allow("key:orderId"))
        assertTrue(after.contains("\"orderId\":\"ORD-99999\""), after)
    }

    @Test fun `masked authority is the placeholder used in that origin's documents`() {
        val masker = HttpMasker()
        val (masked, _) = masker.maskPair(request("{}"), "", origin)
        val host = masker.maskAuthority("client.example", origin)
        assertTrue(host.startsWith(HttpMasker.PREFIX)); assertTrue(masked.contains("Host: $host"), masked)
        assertEquals("client.example", masker.restore(host, origin))
        assertNotEquals(host, masker.maskAuthority("client.example", "http://client.example:80"))
        assertEquals("client.example", masker.maskAuthority("client.example", origin, allow = allow("client.example")))
    }

    @Test fun `parse rejects malformed rules and warns about broad ones`() {
        for (bad in listOf("key:", "key:--", "re:", "re:[unclosed", "value:", "x".repeat(501))) assertThrows(PrivacyException::class.java) { allow(bad) }
        assertThrows(PrivacyException::class.java) { allow((1..201).joinToString("\n") { "v$it" }) }
        assertTrue(allow("# only a comment\n\n").isEmpty)
        assertTrue(PrivacyAllowlist.warnings("re:.*").isNotEmpty())
        assertTrue(PrivacyAllowlist.warnings("key:password").isNotEmpty())
        assertTrue(PrivacyAllowlist.warnings("ab").isNotEmpty())
        assertTrue(PrivacyAllowlist.warnings("key:orderId\nre:^[A-Z0-9]{6}$\nABC123").isEmpty())
        assertTrue(allow("key:Order-ID").allowsKey("order_id"))
    }

    @Test fun `rules from the mapping view escape reserved prefixes and refuse multi-line values`() {
        assertEquals("ABC123", PrivacyAllowlist.ruleForValue("ABC123"))
        assertEquals("value:key:x", PrivacyAllowlist.ruleForValue("key:x"))
        assertEquals("value:#tag", PrivacyAllowlist.ruleForValue("#tag"))
        assertNull(PrivacyAllowlist.ruleForValue("a\nb")); assertNull(PrivacyAllowlist.ruleForValue(" padded"))
        assertTrue(allow(PrivacyAllowlist.ruleForValue("re:abc")!!).allowsValue("re:abc"))
    }

    private fun config(allowlist: String): McpConfig {
        val storage = mockk<PersistedObject>(relaxed = true)
        every { storage.getBoolean("_privacyEnabled") } returns true
        every { storage.getString("privacyTerms") } returns ""
        every { storage.getString("privacyAllowlist") } returns allowlist
        return McpConfig(storage, mockk<Logging>(relaxed = true))
    }

    @Test fun `masked copies honour the allowlist and an invalid stored allowlist blocks instead of unmasking`() {
        val req = mockk<HttpRequest>()
        every { req.url() } returns "https://tenant.example/api"
        every { req.toString() } returns "POST /api HTTP/1.1\r\nHost: tenant.example\r\nContent-Type: application/json\r\n\r\n{\"orderId\":\"ORD-1\",\"userId\":\"USR-1\"}"
        val exported = PrivateSharing.create(config("key:orderId"), req, null, "request")
        assertTrue(exported.contains("ORD-1")); assertFalse(exported.contains("USR-1")); assertFalse(exported.contains("tenant.example"))
        assertThrows(PrivacyException::class.java) { PrivateSharing.create(config("re:[broken"), req, null, "request") }
    }

    @Test fun `copied masked target matches the Host placeholder of shared exchanges`() {
        val config = config("")
        val req = mockk<HttpRequest>()
        every { req.url() } returns "https://tenant.example/api"
        every { req.toString() } returns "GET /api HTTP/1.1\r\nHost: tenant.example\r\n\r\n"
        val target = PrivateTargets.maskedTarget(config, req)
        assertFalse(target.contains("tenant.example"))
        assertTrue(Regex("^https://__MCP_[a-f0-9]{8}_HOST_[0-9a-f]{12}__/$").matches(target), target)
        val shared = SharedCopy(PrivateSharing.create(config, req, null, "request")).request!!
        assertTrue(shared.contains("Host: " + target.removePrefix("https://").removeSuffix("/")), shared)
        assertEquals(target, PrivateTargets.maskedTarget(config, req))
        assertEquals("tenant.example:8443", PrivateTargets.authority("GET / HTTP/1.1\r\nX-A: b\r\n\r\nHost: body.example", "https://tenant.example:8443/"))
        assertEquals("tenant.example", PrivateTargets.authority("GET / HTTP/2\r\n:authority: tenant.example\r\n\r\n", "https://other.example/"))
    }
}
