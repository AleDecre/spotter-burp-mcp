package net.portswigger.mcp.tools

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PowerToolsTest {
    @Test fun `compare shows only differing lines with numbers`() {
        val a = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"role\":\"user\"}\n{\"id\":__MCP_aaaaaaaa_VALUE_111111111111__}"
        val b = "HTTP/1.1 403 Forbidden\nContent-Type: application/json\n\n{\"error\":\"denied\"}"
        val text = compareText("A", a, "B", b, 40)
        assertTrue(text.startsWith("[compare A ("), text)
        assertTrue(text.contains("status 200 OK") && text.contains("status 403 Forbidden"), text)
        assertTrue(text.contains("-1: HTTP/1.1 200 OK") && text.contains("+1: HTTP/1.1 403 Forbidden"), text)
        assertFalse(text.contains("Content-Type"), text)
        assertTrue(compareText("A", a, "B", a, 40).contains("identical"))
        assertTrue(compareText("A", a, "B", b, 1).contains("first 1 shown"))
    }

    @Test fun `dns query names are read from the raw question`() {
        val header = ByteArray(12)
        val labels = listOf("exfil", "abc123", "oastify", "com")
        val packet = header + labels.flatMap { listOf(it.length.toByte()) + it.toByteArray().toList() }.toByteArray() + byteArrayOf(0, 0, 1, 0, 1)
        assertEquals("exfil.abc123.oastify.com", dnsQueryName(packet))
        assertNull(dnsQueryName(ByteArray(12)))
    }

    @Test fun `verdict notes are readable at a glance`() {
        assertEquals("[VULN HIGH] F07 upload SVG — stored XSS via onload", verdictNote("vuln", "high", "F07 upload SVG", "stored XSS via onload"))
        assertEquals("[NOT VULN] F08 IDOR", verdictNote("not_vuln", null, "F08 IDOR", null))
        assertEquals("[INCONCLUSIVE] F09 — timing differs by 40 ms", verdictNote("inconclusive", null, "F09", "timing differs by 40 ms"))
        assertThrows(net.portswigger.mcp.privacy.PrivacyException::class.java) { verdictNote("maybe", null, "x", null) }
        assertThrows(net.portswigger.mcp.privacy.PrivacyException::class.java) { verdictNote("not_vuln", "high", "x", null) }
        assertEquals("F07 upload SVG", noteLabel("MCP: F07 upload SVG"))
        assertEquals("F07 upload SVG", noteLabel("[VULN ALTA] F07 upload SVG — stored XSS"))
        assertNull(noteLabel(null))
        assertEquals(setOf("vuln", "not_vuln", "inconclusive"), VERDICT_COLORS.keys)
    }

    @Test fun `note states use a closed vocabulary`() {
        assertEquals("vuln-high", noteTag("[VULN HIGH] F07 — x")); assertEquals("vuln-info", noteTag("[VULN INFO] F07"))
        assertEquals("vuln-medium", noteTag("[VULN MEDIUM] F07")); assertEquals("vuln-low", noteTag("[VULN LOW] F07"))
        assertEquals("not-vuln", noteTag("[NOT VULN] F08")); assertEquals("inconclusive", noteTag("[INCONCLUSIVE] F09"))
        // Notes written by earlier builds keep their state
        assertEquals("vuln-high", noteTag("[VULN ALTA] F07 — x")); assertEquals("vuln-medium", noteTag("[VULN MEDIA] F07"))
        assertEquals("vuln-low", noteTag("[VULN BASSA] F07")); assertEquals("not-vuln", noteTag("[NON VULN] F08"))
        assertEquals("inconclusive", noteTag("[DUBBIO] F09"))
        assertEquals("mcp", noteTag("MCP: F10 upload")); assertEquals("user", noteTag("mario rossi da ricontrollare"))
        assertNull(noteTag("  ")); assertNull(noteTag(null))
    }

    @Test fun `notes are read back as written, or masked when edited in Burp`() {
        val session = net.portswigger.mcp.privacy.PrivacySession()
        val origin = "https://app.example:443"
        val request = "POST /u HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\n\r\n{\"userId\":\"4711\",\"email\":\"mario.rossi@corp.test\"}"
        val exchange = session.prepare(request, "", origin, emptyList(), session.generation())
        val masked = session.documentText(exchange.requestDocument)
        val email = Regex(net.portswigger.mcp.privacy.HttpMasker.TOKEN_PATTERN).findAll(masked).first { it.groupValues[3] == "EMAIL" }.value
        val written = "[VULN HIGH] F07 — IDOR on $email"
        val real = session.restore(written, origin, session.generation())
        session.rememberNote("organizer:5", written, real)
        assertEquals(written to true, session.readNote("organizer:5", real, origin, emptyList()))
        // Edited in Burp: masked locally, including the short numeric ID known from the exchange.
        val (edited, own) = session.readNote("organizer:5", "$real; also user 4711 (checked by hand)", origin, emptyList())
        assertFalse(own)
        assertFalse(edited.contains("mario.rossi@corp.test") || edited.contains("4711"), edited)
        assertTrue(edited.contains("checked by hand"), edited)
    }

    @Test fun `credential headers are recognised`() {
        listOf("Cookie", "Authorization", "X-CSRF-Token", "X-XSRF-TOKEN", "X-Api-Key", "X-Session-Id").forEach { assertTrue(authHeader(it), it) }
        listOf("Host", "Content-Type", "Accept", "User-Agent", "Referer").forEach { assertFalse(authHeader(it), it) }
    }
}
