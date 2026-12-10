package net.portswigger.mcp.tools

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class HistoryChunkTest {
    @Test fun `scoped requests accept only valid HTTPS URLs`() {
        assertEquals("example.test", checkedHttpsUri("https://example.test/path?q=1").host)
        listOf("http://example.test/", "https://user@example.test/", "https://example.test/#fragment", "https://example.test:0/").forEach {
            assertThrows(IllegalArgumentException::class.java) { checkedHttpsUri(it) }
        }
    }
    @Test fun `chunks reconstruct long Unicode bodies without splitting characters`() {
        val body = ("abc😀é".repeat(2500))
        val digest = messageDigest(body)
        var offset = 0
        val result = StringBuilder()
        while (offset < body.length) {
            val chunk = historyChunk(0, "request", body, offset, 101, digest)
            result.append(chunk.content)
            assertTrue(chunk.nextOffset > offset)
            offset = chunk.nextOffset
        }
        assertEquals(body, result.toString())
    }

    @Test fun `invalid offsets and too small chunks fail`() {
        assertThrows(IllegalArgumentException::class.java) { historyChunk(0, "request", "😀", 1, 2, "x") }
        assertThrows(IllegalArgumentException::class.java) { historyChunk(0, "request", "😀", 0, 1, "x") }
        assertThrows(IllegalArgumentException::class.java) { historyChunk(0, "request", "a", 2, 1, "x") }
    }

    @Test fun `body extraction handles CRLF and LF`() {
        assertEquals("body", messageBody("header\r\n\r\nbody"))
        assertEquals("body", messageBody("header\n\nbody"))
        assertEquals("", messageBody("header"))
        assertNotEquals(messageDigest("a"), messageDigest("b"))
    }
}
