// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.providers

import burp.api.montoya.logging.Logging
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import java.io.File
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import javax.swing.JFileChooser
import kotlin.io.path.exists
import kotlin.io.path.isDirectory
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.io.path.readText
import kotlin.io.path.writeText

interface Provider {
    val name: String
    val installButtonText: String
    val confirmationText: String?
    fun install(config: McpConfig): String?
}

class ClaudeDesktopProvider(private val logging: Logging, private val proxyJarManager: ProxyJarManager) : Provider {

    private val claudeConfigFileName = "claude_desktop_config.json"
    private val serverName = "burp"

    override val name = "Claude Desktop"
    override val installButtonText = "Install to $name"
    override val confirmationText =
        "Install to $name?\nThis will create an entry within $name's MCP configuration file ($claudeConfigFileName)"

    override fun install(config: McpConfig): String {
        val generated = configuration(config)
        val path = configFilePath() ?: error("Could not find Claude config path")
        val content = Json.parseToJsonElement(path.readText()).jsonObject.toMutableMap()
        val mcpServers = content["mcpServers"]?.jsonObject?.toMutableMap() ?: mutableMapOf()
        mcpServers[serverName] = generated.getValue("mcpServers").jsonObject.getValue(serverName)
        content["mcpServers"] = JsonObject(mcpServers)

        val json = Json {
            prettyPrint = true
            encodeDefaults = true
        }
        path.writeText(json.encodeToString(JsonObject.serializer(), JsonObject(content)))

        logging.logToOutput("Installed Burp MCP Server to Claude Desktop config")

        return "Installation successful. Configuration: $path. Please fully quit and restart $name if it is currently running."
    }

    internal fun configuration(config: McpConfig): JsonObject {
        val proxyJarFile = proxyJarManager.getProxyJar()
        return buildJsonObject {
            putJsonObject("mcpServers") {
                putJsonObject(serverName) {
                    put("command", javaPath())
                    putJsonArray("args") {
                        add("-jar")
                        add(proxyJarFile.toString())
                        add("--sse-url")
                        add("http://${config.host}:${config.port}")
                    }
                }
            }
        }
    }

    fun exportConfig(config: McpConfig, destination: Path): String {
        val json = Json { prettyPrint = true }
        destination.writeText(json.encodeToString(JsonObject.serializer(), configuration(config)))
        return "Exported to: $destination. " +
            "In Claude Desktop open Settings > Developer > Edit Config. " +
            "Merge mcpServers.burp from this export into that file; preserve existing preferences and other servers. " +
            "Do not replace the whole existing configuration. " +
            "The Java and proxy paths refer to this machine and operating system. " +
            "Keep Burp running, then fully quit and restart Claude Desktop."
    }

    private fun configFilePath(): Path? {
        val os = System.getProperty("os.name").lowercase()
        val home = System.getProperty("user.home")

        val candidatePaths = when {
            os.contains("win") -> windowsCandidatePaths(home)
            os.contains("mac") || os.contains("darwin") -> listOf(
                Path.of(home, "Library", "Application Support", "Claude")
            )
            os.contains("linux") -> listOf(Path.of(home, ".config", "Claude"))
            else -> return null
        }

        val existingPaths = candidatePaths.filter { it.exists() }
        if (existingPaths.size > 1) {
            logging.logToOutput("Warning: multiple Claude Desktop config directories found; using ${existingPaths.first()}: $existingPaths")
        }
        val basePath = existingPaths.firstOrNull() ?: return null

        val configFile = basePath.resolve(claudeConfigFileName)
        if (!configFile.exists()) {
            createDefaultConfig(configFile)
        }

        return configFile
    }

    internal fun windowsCandidatePaths(home: String): List<Path> {
        val traditional = Path.of(home, "AppData", "Roaming", "Claude")

        // Newer Desktop installs relocate their active profile here, leaving the Store
        // LocalCache directory behind. Prefer an existing relocated configuration.
        val relocatedRoot = Path.of(home, "AppData", "Local", "Claude-Data")
        val relocatedPaths = if (relocatedRoot.exists()) {
            relocatedRoot.listDirectoryEntries().filter {
                it.isDirectory() && it.name.startsWith("claude_") && it.resolve(claudeConfigFileName).exists()
            }.sortedBy { it.toString() }
        } else emptyList()

        // Windows Store installs place config under a package directory with a random suffix:
        // AppData\Local\Packages\Claude_<suffix>\LocalCache\Roaming\Claude
        val packagesDir = Path.of(home, "AppData", "Local", "Packages")
        val storePaths = if (packagesDir.exists()) {
            packagesDir.listDirectoryEntries()
                .filter { it.isDirectory() && it.name.startsWith("Claude_") }
                .map { it.resolve("LocalCache").resolve("Roaming").resolve("Claude") }
        } else {
            emptyList()
        }

        return relocatedPaths + listOf(traditional) + storePaths
    }

    private fun createDefaultConfig(path: Path): Boolean {
        try {
            val defaultConfig = buildJsonObject {
                put("mcpServers", buildJsonObject {})
            }

            val json = Json {
                prettyPrint = true
                encodeDefaults = true
            }

            path.writeText(json.encodeToString(JsonObject.serializer(), defaultConfig))
            logging.logToOutput("Created default Claude Desktop config at $path")
            return true
        } catch (e: Exception) {
            logging.logToError("Failed to create default Claude Desktop config: ${e.message}")
            return false
        }
    }

    private fun javaPath(): String {
        val javaHome = System.getProperty("java.home")
        val os = System.getProperty("os.name").lowercase()

        return if (os.contains("win")) {
            "$javaHome\\bin\\java.exe"
        } else {
            "$javaHome/bin/java"
        }
    }
}

class ManualProxyInstallerProvider(private val logging: Logging, private val proxyJarManager: ProxyJarManager) :
    Provider {
    override val name = "Proxy jar"
    override val installButtonText = "Extract server proxy jar"
    override val confirmationText = null

    override fun install(config: McpConfig): String? {
        val proxyJarFile = proxyJarManager.getProxyJar()

        val fileChooser = JFileChooser().apply {
            dialogTitle = "Save proxy jar"
            selectedFile = File("mcp-proxy.jar")
        }

        if (fileChooser.showSaveDialog(null) != JFileChooser.APPROVE_OPTION) {
            return null
        }

        val destinationFile = fileChooser.selectedFile
        try {
            Files.copy(proxyJarFile, destinationFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
            logging.logToOutput("MCP proxy jar saved successfully to ${destinationFile.absolutePath}")
        } catch (ex: Exception) {
            logging.logToError("Failed to save installer: ${ex.message}")
            throw ex
        }

        return "Extracted proxy jar to $destinationFile"
    }
}
