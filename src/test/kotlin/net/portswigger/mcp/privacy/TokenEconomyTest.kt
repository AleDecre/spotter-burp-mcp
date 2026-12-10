package net.portswigger.mcp.privacy

import net.portswigger.mcp.tools.pageText
import net.portswigger.mcp.tools.searchText
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

/** p18: fewer and shorter placeholders without unmasking anything that was sensitive. */
class TokenEconomyTest {
    private val origin = "https://tenant.example:443"
    private fun json(body: String, method: String = "POST /api HTTP/1.1") = "$method\r\nHost: tenant.example\r\nContent-Type: application/json\r\n\r\n$body"
    private fun response(type: String, body: String) = "HTTP/1.1 200 OK\r\nContent-Type: $type\r\n\r\n$body"

    @Test fun `a value equal to a code identifier is masked as a value but not inside JSON keys`() {
        val masker = HttpMasker()
        val request = json("{\"username\":\"auditLog\",\"memo\":\"see auditLog\"}")
        val reply = response("application/json", "{\"auditLog\":[1,2],\"alice@company.test\":true}")
        val (maskedRequest, maskedResponse) = masker.maskPair(request, reply, origin)
        assertFalse(maskedRequest.contains("auditLog"), maskedRequest)
        assertTrue(maskedResponse.contains("{\"auditLog\":[1,2]"), maskedResponse)
        // Only identifiers are kept in keys: an e-mail used as a key is still masked.
        assertFalse(maskedResponse.contains("alice@company.test"), maskedResponse)
        assertEquals(request, masker.restore(maskedRequest, origin))
        assertEquals(reply, masker.restore(maskedResponse, origin))
    }

    @Test fun `sensitive terms are masked inside JSON keys too`() {
        val masker = HttpMasker()
        val reply = response("application/json", "{\"acmeBank\":{\"x\":1}}")
        val (_, masked) = masker.maskPair(json("{}"), reply, origin, terms = listOf("acmeBank"))
        assertFalse(masked.contains("acmeBank"), masked)
        assertEquals(reply, masker.restore(masked, origin))
    }

    @Test fun `script bodies register credentials but not code identifiers`() {
        val masker = HttpMasker()
        val script = "var a={name:\"contents\"};name=contents;var token=\"tk-9f8e7d6c5b4a3921\";"
        val (_, masked) = masker.maskPair(json("{}", "GET /app.js HTTP/1.1"), response("application/javascript", script), origin)
        assertFalse(masked.contains("tk-9f8e7d6c5b4a3921"), masked)
        assertTrue(masked.contains("name=contents"), masked)
        assertTrue(masker.snapshot().values.none { it.original == "contents" })
        // The same name=value in a form body is still treated as data.
        val form = "POST /f HTTP/1.1\r\nHost: tenant.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=Mario+Rossi"
        assertFalse(masker.maskPair(form, "", origin).first.contains("Mario"))
    }

    @Test fun `browser versions are not IP addresses but real addresses are masked`() {
        val masker = HttpMasker()
        val request = "GET / HTTP/1.1\r\nHost: tenant.example\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36\r\nX-Forwarded-For: 10.20.30.40\r\n\r\n"
        val (masked, _) = masker.maskPair(request, "", origin)
        assertTrue(masked.contains("Chrome/158.0.0.0"), masked)
        assertFalse(masked.contains("10.20.30.40"), masked)
        assertTrue(masked.contains("_IP_"), masked)
        assertEquals(request, masker.restore(masked, origin))
    }

    @Test fun `history paths are masked exactly like the documents, including response-only secrets`() {
        val key = PrivacyKey.random()
        val request = "GET /api/users/s3cr3t-handle?mode=full HTTP/1.1\r\nHost: tenant.example\r\n\r\n"
        val reply = response("application/json", "{\"password\":\"s3cr3t-handle\"}")
        val other = "GET /static/app.css HTTP/1.1\r\nHost: tenant.example\r\n\r\n"
        val lines = HttpMasker(key).maskRequestLines(origin, listOf(request to reply, other to ""))
        val documentLine = HttpMasker(key).maskPair(request, reply, origin).first.substringBefore("\r\n")
        assertEquals(documentLine, lines[0])
        assertFalse(lines[0]!!.contains("s3cr3t-handle"))
        assertEquals("GET /static/app.css HTTP/1.1", lines[1])
    }

    @Test fun `search returns offsets usable for reading and compact text output`() {
        val session = PrivacySession()
        val body = "x".repeat(5000) + "{\"errorCode\":\"E42\"}" + "y".repeat(5000) + "ERRORCODE again"
        val exchange = session.prepare(json("{}"), response("application/json", body), origin, emptyList(), session.generation())
        val document = exchange.responseDocument!!
        val found = session.find(document, "errorcode")
        assertEquals(2, found.matches)
        for (match in found.results) assertTrue(session.read(document, match.offset, 9).content.equals("errorcode", ignoreCase = true))
        val text = searchText(found)
        assertTrue(text.startsWith("[2 matches in $document"), text)
        assertEquals(3, text.trimEnd().lines().size, text)
        assertFalse(text.contains("\\\""), text)
        assertThrows(PrivacyException::class.java) { session.find(document, "x") }
    }

    @Test fun `document pages are a header line plus unescaped text`() {
        val session = PrivacySession()
        val reply = response("application/json", "{\"a\":\"quote \\\" and line\\nbreak\"}")
        val exchange = session.prepare(json("{}"), reply, origin, emptyList(), session.generation())
        val first = pageText(session.read(exchange.responseDocument!!, 0, 20))
        assertTrue(first.startsWith("[masked document ${exchange.responseDocument}, chars 0-20 of "), first)
        assertTrue(first.lines().first().contains("next offset=20"), first)
        val all = pageText(session.read(exchange.responseDocument, 0, 16000))
        assertTrue(all.lines().first().contains(", end,"), all)
        assertEquals(session.read(exchange.responseDocument, 0, 16000).content, pageContent(all))
        assertTrue(all.contains("{\"a\":\"quote \\\" and line\\nbreak\"}"), all)
    }
}
