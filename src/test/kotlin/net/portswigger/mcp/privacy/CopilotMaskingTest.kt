package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

/** Sequential numeric identifiers stay readable; masked values the client spells out in clear are reported. */
class CopilotMaskingTest {
    private val origin = "https://shop.example:443"
    private val request = "GET /api/orders?orderId=4711 HTTP/1.1\r\nHost: shop.example\r\n\r\n"
    private fun listing(key: String, vararg ids: Long) =
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[" + ids.joinToString(",") { "{\"$key\":$it,\"username\":\"person-$it\"}" } + "]"

    @Test fun `numeric ids stay readable once the target returned three that look sequential`() {
        val masker = HttpMasker()
        // One value is not a sequence.
        val (req1, resp1) = masker.maskPair(request, listing("orderId", 4711), origin)
        assertFalse(req1.contains("4711"), req1); assertFalse(resp1.contains("4711"), resp1)
        val (req2, resp2) = masker.maskPair(request, listing("orderId", 4711, 4712, 4790), origin)
        assertTrue(req2.contains("orderId=4711"), req2); assertTrue(resp2.contains("\"orderId\":4712"), resp2)
        // The rest of the same objects stays masked, and the request still restores.
        assertFalse(resp2.contains("person-"), resp2)
        assertEquals(listOf("orderid"), masker.sequentialIdFields())
        assertEquals(request, masker.restore(req2, origin))
        // Large identifiers close to each other are a sequence too.
        val (_, large) = masker.maskPair(request, listing("invoice_id", 80004711, 80004712, 80009000), origin)
        assertTrue(large.contains("\"invoice_id\":80004712"), large)
    }

    @Test fun `scattered numbers, long numbers, other fields and client-written numbers stay masked`() {
        val masker = HttpMasker()
        val (_, scattered) = masker.maskPair(request, listing("customerId", 10482211, 77120934, 43999120), origin)
        assertFalse(scattered.contains("77120934"), scattered)
        val (_, long) = masker.maskPair(request, listing("accountId", 1234567890, 1234567891, 1234567892), origin)
        assertFalse(long.contains("1234567891"), long)
        // A code is not an identifier, however sequential it looks.
        val (_, code) = masker.maskPair(request, listing("code", 101, 102, 103), origin)
        assertFalse(code.contains("\"code\":102"), code)
        // Numbers the client writes in a request teach nothing: only the target's responses do.
        val written = "GET /api?ticketId=1&ticketId=2&ticketId=3 HTTP/1.1\r\nHost: shop.example\r\n\r\n"
        val (req, resp) = masker.maskPair(written, listing("ticketId", 9001), origin)
        assertFalse(req.contains("ticketId=1&"), req); assertFalse(resp.contains("9001"), resp)
        assertEquals(emptyList<String>(), masker.sequentialIdFields())
    }

    @Test fun `switched off every id stays masked, and a sensitive term always wins`() {
        val off = HttpMasker().apply { revealSequentialIds = false }
        val (_, resp) = off.maskPair(request, listing("orderId", 4711, 4712, 4713), origin)
        assertFalse(resp.contains("4712"), resp)
        val on = HttpMasker()
        val (_, term) = on.maskPair(request, listing("orderId", 4711, 4712, 4713), origin, listOf("4712"))
        assertTrue(term.contains("\"orderId\":4713"), term); assertFalse(term.contains("4712"), term)
    }

    private val profile = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"email\":\"mario.rossi@cliente.example\",\"userId\":4711,\"fullname\":\"Mario Rossi\"}"
    private val get = "GET /api/profile HTTP/1.1\r\nHost: shop.example\r\n\r\n"

    @Test fun `a masked value spelled out by the client is reported without registering anything`() {
        val masker = HttpMasker()
        val (masked, _) = masker.maskPair(get, profile, origin)
        val size = masker.size
        // The masked request sent back as it is spells out nothing.
        assertEquals(emptyList<String>(), masker.writtenInClear(origin, masked))
        // A guess in a detected field, in free text, and the real host instead of its placeholder.
        assertEquals(listOf("mario.rossi@cliente.example"), masker.writtenInClear(origin, masked.replace("/api/profile", "/api/profile?q=mario.rossi@cliente.example")))
        assertEquals(listOf("Mario Rossi"), masker.writtenInClear(origin, masked.replace(" HTTP/1.1", "?comment=x HTTP/1.1") + "ask Mario Rossi about it"))
        assertEquals(listOf("shop.example"), masker.writtenInClear(origin, get))
        // Short numbers and values the target never returned are not guesses worth a question.
        assertEquals(emptyList<String>(), masker.writtenInClear(origin, masked.replace("/api/profile", "/api/profile?userId=4711&q=someone@else.example")))
        // On another origin the same text matches nothing.
        assertEquals(emptyList<String>(), masker.writtenInClear("https://other.example:443", get))
        assertEquals(size, masker.size)
    }

    @Test fun `sensitive terms are always reported, the client's own earlier text is not, hosts are`() {
        val masker = HttpMasker()
        val (masked, _) = masker.maskPair(get, profile, origin, listOf("Acmecorp"))
        assertEquals(listOf("Acmecorp"), masker.writtenInClear(origin, masked.replace("/api/profile", "/api/acmecorp-portal"), listOf("Acmecorp")))
        // The client's own test data, stored by the target and read back later, is not a guess.
        val own = masked.replace("/api/profile", "/api/profile?email=tester@agent.example")
        masker.rememberClientText(origin, own)
        masker.maskPair(get, profile.replace("mario.rossi@cliente.example", "tester@agent.example"), origin)
        assertEquals(emptyList<String>(), masker.writtenInClear(origin, own))
        // A host is never the client's own data.
        masker.rememberClientText(origin, get)
        assertEquals(listOf("shop.example"), masker.writtenInClear(origin, get))
    }
}
