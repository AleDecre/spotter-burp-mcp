package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

/** p17: HTTP syntax is never masked, common words stay readable, client-written values stay clear, multipart sends are well-formed. */
class StructureMaskingTest {
    private val origin = "https://portal.example:443"
    private val boundary = "----WebKitFormBoundaryRgDYMCB8tcYMbHjv"

    @Test fun `header names and common words are never masked`() {
        val masker = HttpMasker()
        val request = "POST /api HTTP/1.1\r\nHost: portal.example\r\nContent-Type: application/json\r\nContent-Length: 40\r\nUser-Agent: Mozilla/5.0\r\nIf-Modified-Since: Sat\r\nSec-Fetch-Site: same-origin\r\n\r\n" +
            "{\"name\":\"Content\",\"fullname\":\"Modified\",\"typeName\":\"Length\"}"
        val response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon\r\n\r\n{\"title\":\"Modified record\",\"name\":\"Agent\"}"
        val (req, resp) = masker.maskPair(request, response, origin)
        for (header in listOf("Content-Type:", "Content-Length:", "User-Agent:", "If-Modified-Since:", "Sec-Fetch-Site:")) assertTrue(req.contains("\r\n$header"), req)
        assertTrue(resp.startsWith("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nDate: Mon"), resp)
        // Stopwords stay readable as values too.
        assertTrue(req.contains("\"name\":\"Content\"")); assertTrue(req.contains("\"typeName\":\"Length\"")); assertTrue(resp.contains("\"name\":\"Agent\""))
        // A real value is still masked and propagated into free text, but not into the header name.
        assertFalse(req.contains("\"fullname\":\"Modified\"")); assertFalse(resp.contains("Modified record"), resp)
        assertEquals(request, masker.restore(req, origin))
    }

    @Test fun `sensitive terms still win inside header names`() {
        val masker = HttpMasker()
        val (req, _) = masker.maskPair("GET / HTTP/1.1\r\nHost: portal.example\r\nX-Acmecorp-Trace: 1\r\n\r\n", "", origin, listOf("Acmecorp"))
        assertFalse(req.contains("Acmecorp"), req)
    }

    @Test fun `multipart structure stays readable and file names are FILE values`() {
        val masker = HttpMasker()
        val request = "POST /upload HTTP/1.1\r\nHost: portal.example\r\nContent-Type: multipart/form-data; boundary=$boundary\r\n\r\n" +
            "--$boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"invoice-mario.svg\"\r\nContent-Type: image/svg+xml\r\n\r\n" +
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:x=\"https://cdn.portal.example/x\"><text>hi</text></svg>\r\n" +
            "--$boundary\r\nContent-Disposition: form-data; name=\"validateExtension\"\r\n\r\nfalse\r\n--$boundary--\r\n"
        val (masked, _) = masker.maskPair(request, "", origin)
        assertTrue(masked.contains("\r\n--$boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"__MCP_"), masked)
        assertTrue(masked.contains("_FILE_"), masked); assertFalse(masked.contains("invoice-mario"))
        assertTrue(masked.contains("Content-Type: image/svg+xml\r\n\r\n<svg xmlns=\"http://www.w3.org/2000/svg\""), masked)
        assertFalse(masked.contains("cdn.portal.example"))
        assertTrue(masked.contains("name=\"validateExtension\"\r\n\r\nfalse\r\n--$boundary--"), masked)
        assertEquals(request, masker.restore(masked, origin))
    }

    @Test fun `html markup names stay readable`() {
        val masker = HttpMasker()
        val response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><head><title>Portal</title><meta name=\"viewport\" content=\"width=device-width\"><meta name=\"description\" content=\"x\"></head>" +
            "<body><input type=\"hidden\" name=\"orderRef\" value=\"1\"><div id=\"main-panel\" style=\"color:red\">viewport</div></body></html>"
        val (_, masked) = masker.maskPair("GET / HTTP/1.1\r\nHost: portal.example\r\n\r\n", response, origin)
        for (kept in listOf("<title>Portal</title>", "name=\"viewport\"", "name=\"description\"", "name=\"orderRef\"", "id=\"main-panel\"", ">viewport</div>")) assertTrue(masked.contains(kept), kept)
    }

    @Test fun `words propagate only as whole words`() {
        val masker = HttpMasker()
        val (req, _) = masker.maskPair("POST / HTTP/1.1\r\nHost: portal.example\r\n\r\n{\"firstname\":\"Mario\"}",
            "HTTP/1.1 200 OK\r\n\r\nMario Rossi signed; Marione is another person", origin).let { it.first to it.second }
        assertFalse(req.contains("\"Mario\""))
        val (_, resp) = masker.maskPair("GET / HTTP/1.1\r\nHost: portal.example\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nMario Rossi signed; Marione is another person", origin)
        assertFalse(resp.contains("Mario Rossi")); assertTrue(resp.contains("Marione is another person"), resp)
    }

    @Test fun `values the client wrote stay clear in the returned exchange`() {
        val masker = HttpMasker()
        val (first, _) = masker.maskPair("POST /a HTTP/1.1\r\nHost: portal.example\r\n\r\n{\"userId\":\"77123\"}", "", origin)
        // The client edits the masked request, adding its own values in clear.
        val client = first.replace("{\"userId\"", "{\"filename\":\"pt-test.svg\",\"userId\"")
        val known = masker.clientValues(client)
        assertEquals(setOf("pt-test.svg"), known)
        val sent = masker.restore(client, origin)
        val (req, resp) = masker.maskPair(sent, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"filename\":\"pt-test.svg\",\"id\":\"77123\"}", origin, known = known)
        assertTrue(req.contains("\"filename\":\"pt-test.svg\"")); assertTrue(resp.contains("\"filename\":\"pt-test.svg\""))
        assertFalse(req.contains("77123")); assertFalse(resp.contains("77123"))
    }

    @Test fun `older category labels keep restoring after reclassification`() {
        val key = PrivacyKey.random()
        val oldToken = key.token(origin, "pt-test.svg", "HOST")
        val state = HttpMasker.State(key.id, listOf(HttpMasker.Value(origin, "pt-test.svg", oldToken, false)), key.hex())
        val masker = HttpMasker.fromState(state)
        assertEquals("a pt-test.svg", masker.restore("a $oldToken", origin))
        assertEquals("pt-test.svg", masker.restore(key.token(origin, "pt-test.svg", "FILE"), origin))
        assertThrows(PrivacyException::class.java) { masker.restore(key.token(origin, "pt-test.svg", "EMAIL"), origin) }
        // Forged HMAC is still rejected on load.
        val forged = HttpMasker.State(key.id, listOf(HttpMasker.Value(origin, "other.svg", oldToken, false)), key.hex())
        assertThrows(IllegalArgumentException::class.java) { HttpMasker.fromState(forged) }
    }

    @Test fun `multipart line endings become CRLF without touching original bytes`() {
        val binary = String(byteArrayOf(-1, -40, 10, 65, 13, 10, 0, -1).map { (it.toInt() and 0xff).toChar() }.toCharArray())
        val source = "POST /u HTTP/1.1\r\nHost: portal.example\r\nContent-Type: multipart/form-data; boundary=$boundary\r\n\r\n" +
            "--$boundary\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n$binary\r\n--$boundary--\r\n"
        val masked = OmittedBodies.request(source).text
        // Headers are normalized by normalizeHttpContent; the client wrote the body with LF only.
        val bodyStart = masked.indexOf("\r\n\r\n") + 4
        val lf = masked.substring(0, bodyStart) + masked.substring(bodyStart).replace("\r\n", "\n")
        assertNotEquals(masked, lf)
        val fixed = OmittedBodies.normalizeMultipart(lf)
        assertEquals(masked, fixed)
        assertEquals(source, OmittedBodies.reinsert(fixed, source))
        val json = "POST /j HTTP/1.1\nContent-Type: application/json\n\n{\n}"
        assertEquals(json, OmittedBodies.normalizeMultipart(json))
    }

    @Test fun `client supplied files are inserted byte exact`() {
        val bytes = byteArrayOf(-119, 80, 78, 71, 13, 10, 26, 10, 0, 36)
        val b64 = java.util.Base64.getEncoder().encodeToString(bytes)
        val message = "POST /u HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=$boundary\r\n\r\n--$boundary\r\nContent-Disposition: form-data; name=\"f\"; filename=\"p.png\"\r\nContent-Type: image/png\r\n\r\n[MCP: FILE BASE64 $b64]\r\n--$boundary--\r\n"
        OmittedBodies.checkSendable(message)
        val out = OmittedBodies.insertFiles(message)
        assertTrue(out.contains("\r\n\r\n" + String(bytes, Charsets.ISO_8859_1) + "\r\n--$boundary--"))
        assertThrows(PrivacyException::class.java) { OmittedBodies.insertFiles("x [MCP: FILE BASE64 @@@]") }
        // A whole binary body supplied as a file is accepted too.
        OmittedBodies.checkSendable("PUT /b HTTP/1.1\r\nContent-Type: image/png\r\n\r\n[MCP: FILE BASE64 $b64]")
    }
}
