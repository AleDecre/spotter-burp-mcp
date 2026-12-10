package net.portswigger.mcp.privacy

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import kotlinx.coroutines.runBlocking
import net.portswigger.mcp.tools.runGuardedTool
import net.portswigger.mcp.tools.setPrivacyPolicy
import net.portswigger.mcp.tools.setActivityLog
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PrivacyGateTest {
    @Test fun `raw handlers are blocked including mode changes while a request is running`() = runBlocking {
        val server = Server(Implementation("test", "1"), ServerOptions(ServerCapabilities()))
        val activity = LocalActivity()
        server.setActivityLog(activity)
        var enabled = true; var executed = false
        server.setPrivacyPolicy { enabled }
        val denied = server.runGuardedTool("output_user_options") { executed = true; listOf(TextContent("raw-canary")) }
        assertEquals(true, denied.isError); assertFalse(executed)
        enabled = false
        val changed = server.runGuardedTool("send_http1_request") { enabled = true; listOf(TextContent("raw-canary")) }
        assertEquals(true, changed.isError); assertFalse((changed.content[0] as TextContent).text!!.contains("raw-canary"))
        val error = server.runGuardedTool("privacy_prepare_http_exchange") { throw IllegalStateException("private-upstream-error") }
        assertEquals(listOf("BLOCKED", "BLOCKED", "ERROR"), activity.snapshot().map { it.status })
        assertFalse(activity.snapshot().toString().contains("canary"))
        assertFalse(activity.snapshot().toString().contains("private-upstream-error"))
        assertEquals(true, error.isError); assertFalse((error.content[0] as TextContent).text!!.contains("private-upstream-error"))
    }
}
