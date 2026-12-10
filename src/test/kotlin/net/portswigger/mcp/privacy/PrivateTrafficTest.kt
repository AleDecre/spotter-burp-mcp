package net.portswigger.mcp.privacy

import burp.api.montoya.http.message.requests.HttpRequest
import io.mockk.every
import io.mockk.mockk
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PrivateTrafficTest {
    @Test fun `capture is bounded source specific and clear does not recycle ids`() {
        val traffic = PrivateTraffic()
        val request = mockk<HttpRequest>()
        every { request.toString() } returns "GET / HTTP/1.1\r\n\r\n"
        val first = traffic.add("repeater", request, null)!!
        repeat(500) { traffic.add("intruder", request, null) }
        assertNull(traffic.get(first))
        assertEquals(500, traffic.list("captured").size)
        assertTrue(traffic.list("repeater").isEmpty())
        traffic.clear()
        assertTrue(traffic.list("captured").isEmpty())
        assertTrue(traffic.add("repeater", request, null)!! > first)
    }
}
