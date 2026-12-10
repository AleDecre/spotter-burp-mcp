package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PrivacySessionTest {
    private fun req(body: String) = "POST /api HTTP/1.1\r\nHost: company.test\r\nContent-Type: application/json\r\n\r\n$body"
    @Test fun `complete sanitized pages reconstruct Unicode without raw secrets`() {
        val session = PrivacySession()
        val raw = req("{\"memo\":\"${"abc😀é".repeat(10000)}\",\"password\":\"canary-private\"}")
        val receipt = session.prepare(raw, "", "https://company.test:443", emptyList(), session.generation())
        var offset = 0; val all = StringBuilder(); var digest: String? = null
        do {
            val page = session.read(receipt.requestDocument, offset, 101)
            assertFalse(page.content.contains("canary-private"))
            if (digest != null) assertEquals(digest, page.digest); digest = page.digest
            all.append(page.content); offset = page.nextOffset
        } while (page.hasMore)
        assertEquals(PrivacySession.digest(all.toString()), digest)
        assertEquals(raw, session.restore(all.toString(), "https://company.test:443", session.generation()))
    }
    @Test fun `reset revokes references documents and in-flight generations`() {
        val session = PrivacySession(); val generation = session.generation()
        val reference = session.reference(1, "fingerprint", "https://company.test:443")
        val receipt = session.prepare(req("{}"), "", "https://company.test:443", emptyList(), generation)
        session.reset()
        assertThrows(PrivacyException::class.java) { session.resolve(reference) }
        assertThrows(PrivacyException::class.java) { session.read(receipt.requestDocument, 0, 100) }
        assertThrows(PrivacyException::class.java) { session.prepare(req("{}"), "", "https://company.test:443", emptyList(), generation) }
    }
    @Test fun `unsupported encodings and binary content are rejected rather than partially shared`() {
        for (header in listOf("Content-Encoding: gzip", "Transfer-Encoding: chunked", "Content-Type: application/octet-stream"))
            assertThrows(PrivacyException::class.java) { PrivacySession.checkSupported("HTTP/1.1 200 OK\r\n$header\r\n\r\nsecret") }
        PrivacySession.checkSupported("HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\n\r\ntext")
    }
}
