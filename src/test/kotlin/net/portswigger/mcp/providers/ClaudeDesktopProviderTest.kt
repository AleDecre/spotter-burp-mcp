// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.providers

import io.mockk.mockk
import io.mockk.every
import burp.api.montoya.persistence.PersistedObject
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.readText
import kotlin.io.path.writeText

class ClaudeDesktopProviderTest {

    private val provider = ClaudeDesktopProvider(mockk(relaxed = true), mockk(relaxed = true))

    @Test
    fun `export preserves executable arguments and escapes Windows proxy paths`(@TempDir directory: Path) {
        val proxy = mockk<ProxyJarManager>()
        val proxyPath = Path.of("C:\\Users\\Tester Name\\BurpSuite\\mcp-proxy-all.jar")
        every { proxy.getProxyJar() } returns proxyPath
        val exporter = ClaudeDesktopProvider(mockk(relaxed = true), proxy)
        val storage = mockk<PersistedObject>(relaxed = true)
        every { storage.getString("host") } returns "127.0.0.1"
        every { storage.getInteger("port") } returns 9988
        val config = McpConfig(storage, mockk(relaxed = true))
        val destination = directory.resolve("config with spaces.json")
        try {
            val result = exporter.exportConfig(config, destination)
            val exported = Json.parseToJsonElement(destination.readText()).jsonObject
            val server = exported.getValue("mcpServers").jsonObject.getValue("burp").jsonObject

            assertEquals(setOf("mcpServers"), exported.keys)
            assertEquals(listOf("-jar", proxyPath.toString(), "--sse-url", "http://127.0.0.1:9988"),
                server.getValue("args").jsonArray.map { it.jsonPrimitive.content })
            assertTrue(server.getValue("command").jsonPrimitive.content.contains("java"))
            assertEquals(exporter.configuration(config), exported)
            assertTrue(result.contains("preserve existing preferences and other servers"))
            assertTrue(result.contains("this machine and operating system"))
        } finally { config.cleanup() }
    }

    @Test
    fun `export leaves an existing Claude settings file untouched`(@TempDir directory: Path) {
        val settings = directory.resolve("claude_desktop_config.json")
        val original = """{"preferences":{"theme":"dark"},"mcpServers":{"existing":{"command":"example"}}}"""
        settings.writeText(original)
        val proxy = mockk<ProxyJarManager>()
        every { proxy.getProxyJar() } returns directory.resolve("proxy.jar")
        val exporter = ClaudeDesktopProvider(mockk(relaxed = true), proxy)
        val config = McpConfig(mockk<PersistedObject>(relaxed = true), mockk(relaxed = true))
        config.host = "localhost"
        config.port = 9876
        try {
            exporter.exportConfig(config, directory.resolve("claude_desktop_config.burp.json"))
            assertEquals(original, settings.readText())
        } finally { config.cleanup() }
    }

    @Test
    fun `windowsCandidatePaths includes traditional path first`(@TempDir home: Path) {
        val paths = provider.windowsCandidatePaths(home.toString())

        assertEquals(home.resolve("AppData").resolve("Roaming").resolve("Claude"), paths.first())
    }

    @Test
    fun `relocated active Desktop config takes precedence over stale Store and traditional copies`(@TempDir home: Path) {
        val relocated = home.resolve("AppData/Local/Claude-Data/claude_package123")
        relocated.createDirectories()
        relocated.resolve("claude_desktop_config.json").writeText("{}")
        home.resolve("AppData/Local/Claude-Data/claude_empty").createDirectories()
        home.resolve("AppData/Local/Packages/Claude_package123/LocalCache/Roaming/Claude").createDirectories()
        home.resolve("AppData/Roaming/Claude").createDirectories()

        val paths = provider.windowsCandidatePaths(home.toString())

        assertEquals(relocated, paths.first())
        assertEquals(3, paths.size)
    }

    @Test
    fun `windowsCandidatePaths includes Store path when Claude_ package directory exists`(@TempDir home: Path) {
        val storeDir = home.resolve("AppData/Local/Packages/Claude_abc123/LocalCache/Roaming/Claude")
        storeDir.createDirectories()

        val paths = provider.windowsCandidatePaths(home.toString())

        assertTrue(paths.contains(storeDir), "Expected Store path in candidates: $paths")
    }

    @Test
    fun `windowsCandidatePaths does not include Store path when no Claude_ packages exist`(@TempDir home: Path) {
        home.resolve("AppData/Local/Packages/OtherApp_xyz").createDirectories()

        val paths = provider.windowsCandidatePaths(home.toString())

        assertEquals(1, paths.size)
        assertEquals(home.resolve("AppData/Roaming/Claude"), paths.first())
    }

    @Test
    fun `windowsCandidatePaths returns only traditional path when Packages dir does not exist`(@TempDir home: Path) {
        val paths = provider.windowsCandidatePaths(home.toString())

        assertEquals(listOf(home.resolve("AppData/Roaming/Claude")), paths)
    }

    @Test
    fun `windowsCandidatePaths includes multiple Store packages if present`(@TempDir home: Path) {
        home.resolve("AppData/Local/Packages/Claude_aaa/LocalCache/Roaming/Claude").createDirectories()
        home.resolve("AppData/Local/Packages/Claude_bbb/LocalCache/Roaming/Claude").createDirectories()

        val paths = provider.windowsCandidatePaths(home.toString())

        assertEquals(3, paths.size)
        assertTrue(paths.any { it.endsWith(Path.of("Claude_aaa/LocalCache/Roaming/Claude")) })
        assertTrue(paths.any { it.endsWith(Path.of("Claude_bbb/LocalCache/Roaming/Claude")) })
    }
}
