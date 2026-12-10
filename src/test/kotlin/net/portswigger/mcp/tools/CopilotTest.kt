package net.portswigger.mcp.tools

import net.portswigger.mcp.privacy.PrivacyKey
import net.portswigger.mcp.privacy.PrivacySession
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class CopilotTest {
    private fun v(i: Int, status: Int?, bytes: Int, ms: Long = 100, error: Boolean = false, reflected: Boolean = false, contains: Boolean? = null) =
        Copilot.Variant(i, status, bytes, ms, "ref$i", contains, error, reflected)

    @Test fun `variants list only anomalies against the baseline`() {
        val all = (1..10).map { v(it, 200, 1000) }.toMutableList()
        all[2] = v(3, 500, 4000, error = true)
        all[6] = v(7, 200, 1010, ms = 5000)
        all[8] = v(9, 200, 1000, reflected = true)
        val text = Copilot.variants(all, onlyAnomalies = true, withContains = false)
        assertTrue(text.startsWith("[variants: 10; baseline status 200 (9/10), ~1000 bytes, ~100 ms; 3 anomalies"), text)
        assertTrue(text.contains("\n3 500 4000 100 ref3 status,size,error\n"), text)
        assertTrue(text.contains("\n7 200 1010 5000 ref7 slow\n"), text)
        assertTrue(text.contains("\n9 200 1000 100 ref9 reflect\n"), text)
        assertTrue(text.contains("normal: 1-2,4-6,8,10"), text)
        assertFalse(text.contains("ref1 "), text)
        assertEquals(10, Copilot.variants(all, onlyAnomalies = false, withContains = false).lines().count { Regex("^\\d+ .* ref\\d+ ").containsMatchIn(it) })
    }

    @Test fun `error text on every page is the baseline`() {
        val all = (1..5).map { v(it, 200, 1000, error = true) }
        assertTrue(Copilot.variants(all, true, false).contains("0 anomalies"))
        val few = listOf(v(1, 200, 10, contains = true), v(2, null, 0))
        val text = Copilot.variants(few, true, true)
        assertTrue(text.contains("\n1 200 10 100 ref1 yes contains\n") && text.contains("\n2 - 0 100 ref2 ? noresp\n"), text)
    }

    @Test fun `access outcomes compare a replay with the owner's response`() {
        assertEquals("noresp", Copilot.access(200, 1000, null, 0, false))
        assertEquals("denied", Copilot.access(200, 1000, 403, 20, false))
        assertEquals("denied", Copilot.access(403, 20, 403, 20, true))
        assertEquals("error", Copilot.access(200, 1000, 500, 1000, false))
        assertEquals("nobase", Copilot.access(null, 0, 200, 1000, false))
        assertEquals("same", Copilot.access(200, 1000, 200, 1000, true))
        assertEquals("similar", Copilot.access(200, 1000, 200, 1090, false))
        assertEquals("differs", Copilot.access(200, 1000, 200, 300, false))
        // Short bodies of the same status are not "similar": {"ok":true} against {"error":"forbidden"}.
        assertEquals("differs", Copilot.access(200, 11, 200, 21, false))
        assertEquals("redirect", Copilot.access(200, 1000, 302, 0, false))
        assertEquals("other", Copilot.access(200, 1000, 404, 9, false))
        assertTrue(Copilot.lead(200, "same") && Copilot.lead(204, "similar"))
        assertFalse(Copilot.lead(302, "same") || Copilot.lead(200, "differs") || Copilot.lead(null, "same"))
    }

    @Test fun `the access matrix is a markdown table with leads and skipped rows`() {
        val rows = listOf(
            Copilot.AccessRow("r1", "GET", "/api/users/4711", 200, 1532, listOf(Copilot.AccessCell(200, 1532, "same", "b1"), Copilot.AccessCell(401, 20, "denied"))),
            Copilot.AccessRow("r2", "GET", "/api/a|b", 200, 900, listOf(Copilot.AccessCell(200, 300, "differs", "b2"), Copilot.AccessCell(302, 0, "redirect"))),
            Copilot.AccessRow("r3", "POST", "/api/users", 201, 40, skipped = "unsafe"),
            Copilot.AccessRow("r4", "GET", "/api/x", null, 0, listOf(Copilot.AccessCell(null, 0, "noresp"), Copilot.AccessCell(200, 77, "nobase", "b4"))))
        val text = Copilot.matrix("host.test", listOf("user1", "anon"), listOf("user1=r9"), rows)
        val lines = text.trimEnd().lines()
        assertEquals("[access matrix of host.test: 3 requests × 2 identities, 6 sent, 1 lead, 1 skipped; user1=r9]", lines[0])
        assertEquals("| reference | method | path | owner | user1 | anon |", lines[1])
        assertEquals("|---|---|---|---|---|---|", lines[2])
        assertEquals("| r1 | GET | /api/users/4711 | 200 1532b | 200 same lead b1 | 401 denied |", lines[3])
        assertEquals("| r2 | GET | /api/a\\|b | 200 900b | 200 differs 300b b2 | 302 redirect |", lines[4])
        assertEquals("| r3 | POST | /api/users | 201 40b | skip:unsafe |  |", lines[5])
        assertEquals("| r4 | GET | /api/x | - | - noresp | 200 nobase 77b b4 |", lines[6])
        assertEquals(7, lines.size)
    }

    @Test fun `the method filter accepts any method token except CONNECT`() {
        val filter = RowFilter("trace, FOO", null, null, null, null, null)
        assertTrue(filter.metadata("TRACE", 200, "text") && filter.metadata("foo", null, "none"))
        assertFalse(filter.metadata("GET", 200, "text"))
        for (bad in listOf("CONNECT", "GE/T", "G3T")) assertTrue(runCatching { RowFilter(bad, null, null, null, null, null) }.exceptionOrNull() is net.portswigger.mcp.privacy.PrivacyException, bad)
    }

    @Test fun `twenty exchanges stay readable at the same time`() {
        val session = PrivacySession(PrivacyKey.random())
        val first = (1..20).map { n ->
            session.prepare("GET /item/$n HTTP/1.1\r\nHost: shop.example\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nitem $n", "https://shop.example:443", emptyList(), session.generation())
        }.first()
        assertTrue(session.read(first.requestDocument, 0, 200).content.startsWith("GET /item/1 "))
        assertTrue(session.read(first.responseDocument!!, 0, 200).content.endsWith("item 1"))
    }

    @Test fun `endpoints group identifiers and skip static files`() {
        assertEquals("/api/user/{id}/orders", Copilot.endpoint("/api/user/12345/orders?x=1"))
        assertEquals("/doc/{id}", Copilot.endpoint("/doc/3f2a1b4c-1111-2222-3333-444455556666"))
        assertEquals("/api/getSecurityConfigurationListAll", Copilot.endpoint("/api/getSecurityConfigurationListAll"))
        assertEquals("/a/{id}", Copilot.endpoint("/a/__MCP_0123abcd_VALUE_0123456789ab__"))
        assertEquals("/a/__MCP_0123abcd_VALUE_0123456789ab__", Copilot.endpoint("/a/__MCP_0123abcd_VALUE_0123456789ab__", placeholders = false))
        assertTrue(Copilot.static("/static/app.css?v=2", "other") && Copilot.static("/x", "image") && !Copilot.static("/app.js", "script"))
        assertTrue(Copilot.error("java.lang.NullPointerException\n\tat com.acme.Foo.bar(Foo.java:42)"))
        assertTrue(Copilot.error("You have an error in your SQL syntax near"))
        assertFalse(Copilot.error("{\"ok\":true}"))
        assertEquals("1-3,5", Copilot.ranges(listOf(1, 2, 3, 5)))
    }

    @Test fun `activity cursor round trips`() {
        val c = Copilot.Cursor(120, -1, 9)
        assertEquals("p120c-1o9", c.toString())
        assertEquals(c, Copilot.Cursor.parse("p120c-1o9"))
        assertThrows(net.portswigger.mcp.privacy.PrivacyException::class.java) { Copilot.Cursor.parse("120") }
    }

    @Test fun `plugin data persists with the project and is dropped by a new key`() {
        val session = PrivacySession(PrivacyKey.random())
        session.putPluginData("team-report", "[masked]")
        val restored = PrivacySession.fromState(session.snapshot())
        assertEquals("[masked]", restored.pluginData("team-report"))
        restored.reset()
        assertEquals("[masked]", restored.pluginData("team-report"))
        restored.reset(PrivacyKey.random())
        assertNull(restored.pluginData("team-report"))
        session.putPluginData("team-report", null)
        assertNull(session.pluginData("team-report"))
        assertThrows(IllegalArgumentException::class.java) { session.putPluginData("Bad Id", "x") }
    }
}
