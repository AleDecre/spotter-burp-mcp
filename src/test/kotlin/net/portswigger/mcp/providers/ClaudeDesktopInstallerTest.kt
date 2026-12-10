package net.portswigger.mcp.providers

import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import kotlinx.serialization.json.*
import net.portswigger.mcp.ClientActivity
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.tools.serverInstructions
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path

class ClaudeDesktopInstallerTest {
    @TempDir lateinit var home: Path

    private fun installer() = ClaudeDesktopInstaller(home.toString(), "linux")
    private fun configFile() = home.resolve(".config/Claude/claude_desktop_config.json")
    private fun entry(bridge: String, port: Int = 9876) = ConnectionCommands.claudeDesktopEntry("127.0.0.1", port, "/opt/burp/jre/bin/java", bridge)

    @Test fun `install keeps other servers, preferences and user keys and backs up`() {
        Files.createDirectories(configFile().parent)
        Files.writeString(configFile(), """{"preferences":{"x":1},"mcpServers":{"other":{"command":"node"},"burp":{"command":"java","args":["-jar","/h/.BurpSuite/mcp-proxy/mcp-proxy.jar","--sse-url","http://127.0.0.1:9876"]},
            |"burp-privacy":{"command":"old","args":[],"env":{"BURP_MCP_IPC_DIR":"/ok"}}}}""".trimMargin())
        val result = installer().install(configFile(), entry("/h/.BurpSuite/mcp-proxy/mcp-privacy-proxy-abc.jar"))
        assertTrue(result.changed)
        assertEquals(listOf("burp"), result.legacyEntries)
        assertNotNull(result.backup); assertTrue(Files.exists(result.backup!!))
        val root = Json.parseToJsonElement(Files.readString(configFile())).jsonObject
        assertEquals(1, root["preferences"]!!.jsonObject["x"]!!.jsonPrimitive.int)
        val servers = root["mcpServers"]!!.jsonObject
        assertEquals("node", servers["other"]!!.jsonObject["command"]!!.jsonPrimitive.content)
        val mine = servers["burp-privacy"]!!.jsonObject
        assertEquals("/opt/burp/jre/bin/java", mine["command"]!!.jsonPrimitive.content)
        assertEquals("/ok", mine["env"]!!.jsonObject["BURP_MCP_IPC_DIR"]!!.jsonPrimitive.content)
        assertEquals("http://127.0.0.1:9876/mcp", mine["args"]!!.jsonArray.last().jsonPrimitive.content)
        assertFalse(installer().install(configFile(), entry("/h/.BurpSuite/mcp-proxy/mcp-privacy-proxy-abc.jar")).changed, "second install is a no-op")
        assertEquals(listOf(configFile()), installer().configFiles())
    }

    @Test fun `invalid json is never overwritten and a missing file is created`() {
        Files.createDirectories(configFile().parent)
        Files.writeString(configFile(), "{ broken")
        assertThrows(IllegalStateException::class.java) { installer().install(configFile(), entry("/b.jar")) }
        assertEquals("{ broken", Files.readString(configFile()))
        Files.delete(configFile())
        assertTrue(installer().configFiles().isEmpty())
        assertEquals(configFile(), installer().defaultConfigFile())
        val result = installer().install(installer().defaultConfigFile()!!, entry("/b.jar"))
        assertTrue(result.changed && result.backup == null)
        assertEquals("/b.jar", installer().installedBridge(configFile()))
    }

    @Test fun `only entries using a bridge of this extension are refreshed`() {
        Files.createDirectories(configFile().parent)
        val proxyDir = home.resolve(".BurpSuite/mcp-proxy")
        val old = proxyDir.resolve("mcp-privacy-proxy-1.5.0-p23.jar").toString()
        installer().install(configFile(), entry(old))
        val current = proxyDir.resolve("mcp-privacy-proxy-0123456789ab.jar").toString()
        assertEquals(listOf(configFile()), installer().refreshOwnEntries(proxyDir) { entry(current, 9999) })
        assertEquals(current, installer().installedBridge(configFile()))
        assertTrue(Files.readString(configFile()).contains("http://127.0.0.1:9999/mcp"))
        assertTrue(installer().refreshOwnEntries(proxyDir) { entry(current, 9999) }.isEmpty(), "already current")
        installer().install(configFile(), entry("/custom/place/my-bridge.jar"))
        assertTrue(installer().refreshOwnEntries(proxyDir) { entry(current) }.isEmpty(), "user's own path is left alone")
        assertTrue(installer().profileDirectories().isNotEmpty())
        assertTrue(ProxyJarManager.EXTRACTED_NAME.matches(ProxyJarManager.extractedName("0123456789abcdef")))
    }

    @Test fun `client status and server instructions`() {
        assertEquals("Client: server is not running", ClientActivity.describe(false))
        assertEquals("Claude Desktop", ClientActivity.label("claude-ai"))
        assertEquals("2 min ago", ClientActivity.ago(125_000))
        ClientActivity.recordCall("privacy_status")
        assertTrue(ClientActivity.describe(true).contains("last call privacy_status just now"))
        val storage = mockk<PersistedObject>(relaxed = true)
        var privacy = true
        every { storage.getBoolean("_privacyEnabled") } answers { privacy }
        val config = McpConfig(storage, mockk<Logging>(relaxed = true))
        val on = serverInstructions(config)
        assertTrue(on.contains("privacy_set_verdict") && on.contains("Never ask the user to disable privacy"), on)
        assertTrue(on.length < 2500, "instructions stay short: ${on.length}")
        privacy = false
        assertTrue(serverInstructions(config).contains("OFF"))
    }
}
