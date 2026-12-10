package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.Base64

class HttpMaskerTest {
    @Test fun `URL authorities with arbitrary suffixes are hidden while paths stay useful`() {
        for (url in listOf("https://tenant.customer.example:8443/api/orders", "https://intranet/api/orders", "//tenant.customer.xyz/api/orders", "https:\\/\\/tenant.customer.example\\/api\\/orders", "wss://socket.customer.xyz/events")) {
            val masker = HttpMasker()
            val raw = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n$url"
            val (_, masked) = masker.maskPair("", raw, "https://client.example:443")
            assertFalse(masked.contains("tenant.customer"), masked)
            assertFalse(masked.contains("intranet"), masked)
            assertFalse(masked.contains("socket.customer"), masked)
            assertTrue(masked.contains(if (url.startsWith("wss")) "/events" else if (url.contains("\\/api")) "\\/api\\/orders" else "/api/orders"), masked)
            assertEquals(raw, masker.restore(masked, "https://client.example:443"))
        }
    }
    private val origin = "https://client.example:443"
    private fun request(body: String) = "POST /api/check HTTP/1.1\r\nHost: client.example\r\nAuthorization: Bearer secret-token-abc\r\nCookie: sid=private-cookie\r\nContent-Type: application/json\r\n\r\n$body"
    private fun response(body: String) = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n$body"

    @Test fun `full pair discovers response-only secrets before releasing request and round trips`() {
        val masker = HttpMasker()
        val req = request("{\"memo\":\"violet canopy lantern\",\"q\":\"{{7*7}}\"}")
        val resp = response("{\"password\":\"violet canopy lantern\",\"result\":\"denied\"}")
        val (a, b) = masker.maskPair(req, resp, origin)
        listOf(a, b).forEach { assertFalse(it.contains("violet canopy lantern")) }
        assertTrue(a.contains("{{7*7}}")); assertTrue(b.contains("denied"))
        assertFalse(a.contains("secret-token-abc")); assertFalse(a.contains("private-cookie"))
        assertEquals(req, masker.restore(a, origin)); assertEquals(resp, masker.restore(b, origin))
    }
    @Test fun `attack syntax does not bypass secret fields or tracing fields`() {
        val masker = HttpMasker()
        val raw = request("{\"password\":\"private-word{{7*7}}\",\"trace_id\":\"alice@company.test\",\"id\":42}")
        val (masked, _) = masker.maskPair(raw, "", origin)
        assertFalse(masked.contains("private-word")); assertFalse(masked.contains("alice@company.test"))
        assertFalse(masked.contains("\"id\":42")); assertTrue(masked.contains("HTTP/1.1"))
        assertEquals(raw, masker.restore(masked, origin))
    }
    @Test fun `known secrets propagate beyond 300 values without a silent threshold`() {
        val masker = HttpMasker()
        val fields = (1..350).joinToString(",") { "\"password$it\":\"secret phrase $it\"" }
        val (_, masked) = masker.maskPair(request("{$fields}"), response("{\"memo\":\"secret phrase 350\"}"), origin)
        assertFalse(masked.contains("secret phrase 350"))
    }
    @Test fun `encodings remain reversible and maps do not grow from recursively encoding variants`() {
        val masker = HttpMasker()
        val value = "person@company.test"
        val raw = request("{\"email\":\"$value\",\"memo\":\"person%40company.test ${Base64.getEncoder().encodeToString(value.toByteArray())}\"}")
        val (masked, _) = masker.maskPair(raw, "", origin)
        assertFalse(masked.contains("person%40company.test"))
        assertEquals(raw, masker.restore(masked, origin))
        val count = masker.size
        repeat(10) { masker.maskPair(raw, "", origin) }
        assertEquals(count, masker.size)
    }
    @Test fun `unknown altered cross-origin placeholders and collisions are rejected`() {
        val masker = HttpMasker(); val (masked, _) = masker.maskPair(request("{}"), "", origin)
        assertThrows(PrivacyException::class.java) { masker.restore(masked, "https://other.example:443") }
        assertThrows(PrivacyException::class.java) { masker.restore(masked.replace("_HOST_", "_HOSTX_"), origin) }
        assertThrows(PrivacyException::class.java) { masker.maskPair(request(HttpMasker.PREFIX + "injected"), "", origin) }
    }
    @Test fun `extra terms are local and unknown prose is explicitly not entity recognition`() {
        val masker = HttpMasker()
        val raw = request("{\"memo\":\"Project Nightingale; Alice Example\"}")
        val (masked, _) = masker.maskPair(raw, "", origin, listOf("Project Nightingale"))
        assertFalse(masked.contains("Project Nightingale")); assertTrue(masked.contains("Alice Example"))
        assertEquals(raw, masker.restore(masked, origin))
    }
    @Test fun `long JSON strings do not use recursive regular expressions`() {
        val masker = HttpMasker(); val raw = request("{\"payload\":\"${"x".repeat(250000)}\",\"password\":\"long-test-secret\"}")
        val (masked, _) = masker.maskPair(raw, "", origin)
        assertTrue(masked.contains("x".repeat(10000))); assertFalse(masked.contains("long-test-secret"))
        assertEquals(raw, masker.restore(masked, origin))
    }
    @Test fun `common payment and network literals are hidden in free text`() {
        val masker = HttpMasker()
        val raw = response("{\"memo\":\"4111111111111111 IT60X0542811101000000123456 fd00::1234\"}")
        val (_, masked) = masker.maskPair("", raw, origin)
        for (literal in listOf("4111111111111111", "IT60X0542811101000000123456", "fd00::1234")) assertFalse(masked.contains(literal))
        assertEquals(raw, masker.restore(masked, origin))
    }
    @Test fun `form values and colon-separated text secrets round trip`() {
        val masker = HttpMasker()
        val req = "POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\npassword=private%20phrase&action=login"
        val resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npassword: another private phrase\nresult: denied"
        val (a,b) = masker.maskPair(req,resp,origin)
        assertFalse(a.contains("private%20phrase")); assertTrue(a.contains("action=login"))
        assertFalse(b.contains("another private phrase")); assertTrue(b.contains("denied"))
        assertEquals(req,masker.restore(a,origin));assertEquals(resp,masker.restore(b,origin))
    }
}
