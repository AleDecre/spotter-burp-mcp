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
