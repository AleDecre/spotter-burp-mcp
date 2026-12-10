package net.portswigger.mcp.providers

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

enum class ConnectionClient(val label: String) {
    CLAUDE("Claude Code"), VSCODE("VS Code"), CODEX("Codex")
}

enum class ConnectionTerminal(val label: String) {
    POWERSHELL("Windows - PowerShell"),
    WSL("WSL - Bash (Burp on Windows)"),
    POSIX("Linux / macOS - Bash");

    override fun toString() = label
}

data class ConnectionCommand(val text: String, val instructions: String)

/** Generates registration commands only. Never executes a client or changes its settings. */
object ConnectionCommands {
    fun generate(
        client: ConnectionClient,
        terminal: ConnectionTerminal,
        host: String,
        port: Int,
        windowsJava: String? = null,
        windowsProxy: String? = null,
    ): ConnectionCommand {
        val http = endpoint(host, port)
        val quote = if (terminal == ConnectionTerminal.POWERSHELL) ::powershellQuote else ::bashQuote
        val text: String
        val detail: String
        if (client == ConnectionClient.VSCODE) {
            val definition = buildJsonObject {
                put("name", "burp-privacy")
                put("type", "http")
                put("url", http)
            }.toString()
            // --% preserves JSON quotes when PowerShell launches the Windows code.cmd CLI.
            val windowsCommand = "code --% --add-mcp \"${definition.replace("\"", "\\\"")}\""
            text = when (terminal) {
                ConnectionTerminal.POWERSHELL -> windowsCommand
                ConnectionTerminal.WSL -> "powershell.exe -NoProfile -Command ${bashQuote(windowsCommand)}"
                ConnectionTerminal.POSIX -> "code --add-mcp ${bashQuote(definition)}"
            }
            detail = if (terminal == ConnectionTerminal.WSL)
                "Paste into WSL Bash. Registers the HTTP server in the Windows VS Code user profile via PowerShell; Burp stays on Windows. Check MCP availability in your VS Code session."
            else "Paste into ${terminal.label}. Registers the server in the VS Code user profile. Open MCP: List Servers and start burp-privacy."
        } else if (terminal == ConnectionTerminal.WSL) {
            val java = windowsJava ?: error("Windows Java path is unavailable.")
            val proxy = windowsProxy ?: error("Windows proxy path is unavailable.")
            require(!proxy.contains('\n') && !proxy.contains('\r')) { "Invalid proxy path." }
            val launcher = listOf(windowsExecutableInWsl(java), "-jar", proxy, "--http-url", http)
                .joinToString(" ", transform = ::bashQuote)
            text = when (client) {
                ConnectionClient.CLAUDE -> "claude mcp add --transport stdio --scope user burp-privacy -- $launcher"
                ConnectionClient.CODEX -> "codex mcp add burp-privacy -- $launcher"
                else -> error("Unsupported client")
            }
            detail = "Paste into WSL Bash. Windows Java runs the bundled proxy and connects to Burp's Windows loopback; WSL interoperability and the standard /mnt drive mounts must be available."
        } else {
            text = when (client) {
                ConnectionClient.CLAUDE -> "claude mcp add --transport http --scope user burp-privacy ${quote(http)}"
                ConnectionClient.CODEX -> "codex mcp add burp-privacy --url ${quote(http)}"
                else -> error("Unsupported client")
            }
            detail = "Paste into ${terminal.label} on the same machine as Burp. Keep Burp's MCP server running."
        }
        val clientNote = when (client) {
            ConnectionClient.CLAUDE -> "Configures Claude Code (CLI / Code sessions), not the normal Claude Desktop chat. Check: claude mcp get burp-privacy."
            ConnectionClient.CODEX -> "Configures Codex for the user in this terminal environment. Check: codex mcp list."
            ConnectionClient.VSCODE -> "Requires the code CLI. VS Code registration does not configure the separate Claude Code or Codex clients."
        }
        return ConnectionCommand(text, "$detail\n$clientNote\nThe new connection is named burp-privacy to avoid an old cached burp connection. Reconnect the client, then ask it to run only privacy_status from burp-privacy. If that new name already exists, update its client configuration before registering it again.")
    }

    /**
     * Claude Desktop entry for Desktop running on the same machine and OS as Burp. Desktop only
     * supports stdio servers in its config file, so it launches the bundled bridge with Burp's Java.
     */
    fun claudeDesktopEntry(host: String, port: Int, java: String, proxy: String): JsonObject {
        val http = endpoint(host, port)
        require(listOf(java, proxy).none { it.isBlank() || it.contains('\n') || it.contains('\r') }) { "Invalid Java or bridge path." }
        return buildJsonObject {
            put("command", java)
            putJsonArray("args") { add("-jar"); add(proxy); add("--http-url"); add(http) }
        }
    }

    fun claudeDesktop(host: String, port: Int, java: String, proxy: String): ConnectionCommand {
        val entry = buildJsonObject {
            putJsonObject("mcpServers") { put("burp-privacy", claudeDesktopEntry(host, port, java, proxy)) }
        }
        val text = Json { prettyPrint = true }.encodeToString(JsonObject.serializer(), entry)
        return ConnectionCommand(text, "For Claude Desktop on this same computer. In Claude Desktop open Settings > Developer > Edit Config. " +
            "If the file has no mcpServers, paste this whole block. Otherwise add only the \"burp-privacy\" entry inside the existing mcpServers and keep the other servers and settings. " +
            "Save, keep Burp running, fully quit Claude Desktop (on Windows also from the tray icon) and reopen it. " +
            "Then ask it to run only privacy_status from burp-privacy.")
    }

    private fun endpoint(host: String, port: Int): String {
        require(port in 1..65535) { "Apply a valid MCP server port first." }
        require(host in setOf("localhost", "127.0.0.1", "0.0.0.0", "::", "[::]")) {
            "Generated commands require Burp's MCP server on localhost or 127.0.0.1."
        }
        return "http://${if (host == "localhost") "localhost" else "127.0.0.1"}:$port/mcp"
    }

    internal fun bashQuote(value: String) = "'${value.replace("'", "'\"'\"'")}'"
    private fun powershellQuote(value: String) = "'${value.replace("'", "''")}'"

    internal fun windowsExecutableInWsl(value: String): String {
        require(!value.contains('\n') && !value.contains('\r')) { "Invalid Java path." }
        val match = Regex("^([A-Za-z]):[\\\\/](.+)$").matchEntire(value)
            ?: throw IllegalArgumentException("WSL requires a Windows Java path with a drive letter.")
        return "/mnt/${match.groupValues[1].lowercase()}/${match.groupValues[2].replace('\\', '/')}"
    }
}
