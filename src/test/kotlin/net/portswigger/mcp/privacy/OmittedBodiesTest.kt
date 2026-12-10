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

class OmittedBodiesTest {
    private val origin = "https://portal.example:443"
    // Burp strings carry one char per byte, as in the screenshot (ÿØÿÛ = FF D8 FF DB).
    private val jpeg = String(byteArrayOf(-1, -40, -1, -37, 0, 16, 74, 70, 73, 70, 0, 1, 13, 10, 45, 45, 0, -1, -39).map { (it.toInt() and 0xff).toChar() }.toCharArray())
    private val boundary = "----WebKitFormBoundaryRgDYMCB8tcYMbHjv"
    private fun upload(file: String = jpeg) = "POST /suite/rest/upload HTTP/1.1\r\nHost: portal.example\r\nContent-Type: multipart/form-data; boundary=$boundary\r\nContent-Length: 999\r\n\r\n" +
        "--$boundary\r\nContent-Disposition: form-data; name=\"description\"\r\n\r\nquarterly report for ACME-77\r\n" +
        "--$boundary\r\nContent-Disposition: form-data; name=\"fileupload\"; filename=\"Black_colour.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n$file\r\n" +
        "--$boundary--\r\n"

    @Test fun `multipart upload keeps text parts and replaces only the binary part`() {
        val source = upload()
        val rep = OmittedBodies.request(source)
        assertEquals(listOf("multipart part #1: image/jpeg, ${jpeg.length} bytes"), rep.omissions)
        assertFalse(rep.text.contains(jpeg)); assertFalse(rep.text.any { it < ' ' && it !in "\r\n\t" })
        assertTrue(rep.text.contains("quarterly report for ACME-77"))
        assertTrue(rep.text.contains("Content-Type: image/jpeg\r\n\r\n[MCP: PART BODY OMITTED #1; image/jpeg; ${jpeg.length} bytes;"))
        assertTrue(rep.text.endsWith("]\r\n--$boundary--\r\n"), rep.text)
        PrivacySession.checkSupported(rep.text)
        assertEquals(source, OmittedBodies.reinsert(rep.text, source))
    }

    @Test fun `masked upload round trips through the masker and the agent can edit text fields`() {
        val masker = HttpMasker(); val source = upload()
        val (masked, _) = masker.maskPair(OmittedBodies.request(source).text, "", origin)
        assertFalse(masked.contains("Black_colour.jpg")); assertFalse(masked.contains("portal.example"))
        val edited = masker.restore(masked, origin).replace("quarterly report", "<svg onload=alert(1)>")
        OmittedBodies.checkSendable(edited)
        assertEquals(source.replace("quarterly report", "<svg onload=alert(1)>"), OmittedBodies.reinsert(edited, source))
    }

    @Test fun `whole binary or compressed request bodies are replaced and restored`() {
        for (headers in listOf("Content-Type: application/octet-stream", "Content-Type: application/json\r\nContent-Encoding: gzip")) {
            val source = "PUT /blob HTTP/1.1\r\nHost: portal.example\r\n$headers\r\n\r\n$jpeg"
            val rep = OmittedBodies.request(source)
            assertTrue(rep.text.endsWith("bytes; original kept in Burp and restored on send]"), rep.text)
            assertTrue(rep.text.contains("[MCP: REQUEST BODY OMITTED #1; "))
            OmittedBodies.checkSendable(rep.text)
            assertEquals(source, OmittedBodies.reinsert(rep.text, source))
        }
    }

    @Test fun `text requests are untouched and forged or binary messages are refused`() {
        val text = "POST /a HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a\":1}"
        assertEquals(text, OmittedBodies.request(text).text)
        assertThrows(PrivacyException::class.java) { OmittedBodies.checkSendable("POST /a HTTP/1.1\r\nContent-Type: application/octet-stream\r\n\r\n$jpeg") }
        val forged = OmittedBodies.request(upload()).text.replace("OMITTED #1;", "OMITTED #2;")
        assertThrows(PrivacyException::class.java) { OmittedBodies.reinsert(forged, upload()) }
        val noBoundary = "POST /a HTTP/1.1\r\nContent-Type: multipart/form-data\r\n\r\n$jpeg"
        assertTrue(OmittedBodies.request(noBoundary).text.contains("REQUEST BODY OMITTED #1"))
    }

    @Test fun `masked copy of an upload succeeds and reports the omission`() {
        val storage = mockk<PersistedObject>(relaxed = true)
        every { storage.getBoolean("_privacyEnabled") } returns true
        every { storage.getString("privacyTerms") } returns ""
        every { storage.getString("privacyAllowlist") } returns ""
        val config = McpConfig(storage, mockk<Logging>(relaxed = true))
        val request = mockk<HttpRequest>()
        every { request.url() } returns "https://portal.example/suite/rest/upload"; every { request.toString() } returns upload()
        val exported = SharedCopy(PrivateSharing.create(config, request, null, "request"))
        assertEquals("multipart part #1: image/jpeg, ${jpeg.length} bytes", exported.fields("request-omission").single())
        val masked = exported.request!!
        assertFalse(masked.contains(jpeg)); assertFalse(masked.contains("portal.example"))
        val ref = config.privacySession.resolve(exported.reference)
        assertEquals(upload(), OmittedBodies.reinsert(config.privacySession.restore(masked, ref.origin, ref.generation), upload()))
    }
}
