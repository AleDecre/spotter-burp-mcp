package net.portswigger.mcp.providers

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test

class ConnectionCommandsTest {
    @Test fun `native clients use Streamable HTTP and the configured port`() {
        val claude = ConnectionCommands.generate(ConnectionClient.CLAUDE, ConnectionTerminal.POWERSHELL, "localhost", 9988)
        val codex = ConnectionCommands.generate(ConnectionClient.CODEX, ConnectionTerminal.POSIX, "0.0.0.0", 9988)
        assertEquals("claude mcp add --transport http --scope user burp-privacy 'http://localhost:9988/mcp'", claude.text)
        assertEquals("codex mcp add burp-privacy --url 'http://127.0.0.1:9988/mcp'", codex.text)
        assertTrue(claude.instructions.contains("not the normal Claude Desktop chat"))
    }

    private fun capture(command: String, executable: String): List<String> {
        assumeTrue(java.io.File("/bin/bash").exists())
        // A shell function captures arguments; no real client or target is invoked.
        val script = "function $executable() { printf '%s\\0' \"\$@\"; }; $command"
        val process = ProcessBuilder("/bin/bash", "-c", script).start()
        val output = process.inputStream.bufferedReader().readText()
        val error = process.errorStream.bufferedReader().readText()
        assertEquals(0, process.waitFor(), error)
        return output.split('\u0000').dropLast(1)
    }

    @Test fun `WSL quoting preserves spaces apostrophes and literal shell syntax in paths`() {
        val java = "D:\\Tools\\O'Neil \$(echo unsafe)\\bin\\java.exe"
        val proxy = "C:\\Users\\O'Neil & Team\\mcp-proxy.jar"
        for (client in listOf(ConnectionClient.CLAUDE, ConnectionClient.CODEX)) {
            val generated = ConnectionCommands.generate(client, ConnectionTerminal.WSL, "127.0.0.1", 9876, java, proxy)
            val executable = if (client == ConnectionClient.CLAUDE) "claude" else "codex"
            val args = capture(generated.text, executable)
            val separator = args.indexOf("--")
            assertEquals(listOf("/mnt/d/Tools/O'Neil \$(echo unsafe)/bin/java.exe", "-jar", proxy, "--http-url", "http://127.0.0.1:9876/mcp"),
                args.drop(separator + 1))
            assertFalse(generated.text.contains("/sse"))
        }
    }

    @Test fun `VS Code Bash command passes a single valid JSON argument`() {
        val command = ConnectionCommands.generate(ConnectionClient.VSCODE, ConnectionTerminal.POSIX, "127.0.0.1", 9876)
        val args = capture(command.text, "code")
        assertEquals("--add-mcp", args.first())
        assertEquals(2, args.size)
        val json = Json.parseToJsonElement(args[1]).jsonObject
        assertEquals("burp-privacy", json.getValue("name").jsonPrimitive.content)
        assertEquals("http", json.getValue("type").jsonPrimitive.content)
        assertEquals("http://127.0.0.1:9876/mcp", json.getValue("url").jsonPrimitive.content)
    }

    @Test fun `VS Code WSL command runs Windows registration rather than connecting from Linux`() {
        val windows = ConnectionCommands.generate(ConnectionClient.VSCODE, ConnectionTerminal.POWERSHELL, "127.0.0.1", 9876)
        val wsl = ConnectionCommands.generate(ConnectionClient.VSCODE, ConnectionTerminal.WSL, "127.0.0.1", 9876)
        assertTrue(windows.text.startsWith("code --% --add-mcp "))
        assertEquals(listOf("-NoProfile", "-Command", windows.text), capture(wsl.text, "powershell.exe"))
    }

    @Test fun `unsafe endpoint values and unsupported WSL paths fail explicitly`() {
        assertThrows(IllegalArgumentException::class.java) {
            ConnectionCommands.generate(ConnectionClient.CLAUDE, ConnectionTerminal.POSIX, "localhost; echo unsafe", 9876)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConnectionCommands.generate(ConnectionClient.CODEX, ConnectionTerminal.POSIX, "127.0.0.1", 0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            ConnectionCommands.generate(ConnectionClient.CODEX, ConnectionTerminal.WSL, "127.0.0.1", 9876, "\\\\server\\java.exe", "C:\\proxy.jar")
        }
    }

    @Test fun `Claude Desktop config launches the bridge with the local Streamable HTTP endpoint`() {
        val java = "C:\\Users\\o'brien x\\BurpSuite\\jre\\bin\\java.exe"
        val proxy = "C:\\Users\\o'brien x\\AppData\\Roaming\\BurpSuite\\mcp-proxy\\mcp-privacy-proxy-0123456789ab.jar"
        val config = ConnectionCommands.claudeDesktop("0.0.0.0", 9988, java, proxy)
        val entry = Json.parseToJsonElement(config.text).jsonObject.getValue("mcpServers").jsonObject.getValue("burp-privacy").jsonObject
        assertEquals(java, entry.getValue("command").jsonPrimitive.content)
        assertEquals(listOf("-jar", proxy, "--http-url", "http://127.0.0.1:9988/mcp"),
            entry.getValue("args").let { it as kotlinx.serialization.json.JsonArray }.map { it.jsonPrimitive.content })
        assertTrue(config.instructions.contains("Edit Config"))
        assertThrows(IllegalArgumentException::class.java) { ConnectionCommands.claudeDesktop("10.0.0.5", 9988, java, proxy) }
        assertThrows(IllegalArgumentException::class.java) { ConnectionCommands.claudeDesktop("127.0.0.1", 9988, java, "a\nb") }
    }

    @Test fun `VS Code instructions name the registered server`() {
        val vscode = ConnectionCommands.generate(ConnectionClient.VSCODE, ConnectionTerminal.POSIX, "127.0.0.1", 9876)
        assertTrue(vscode.instructions.contains("start burp-privacy"))
    }
}
