package net.portswigger.mcp.providers

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.*
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import kotlin.io.path.exists
import kotlin.io.path.isDirectory
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name

/**
 * Adds or updates the `burp-privacy` stdio entry in Claude Desktop's configuration file. Everything else in the file
 * is kept, a timestamped backup is written next to it before any change, and the write is atomic.
 */
class ClaudeDesktopInstaller(
    private val home: String = System.getProperty("user.home"),
    private val os: String = System.getProperty("os.name").lowercase(),
) {
    data class Result(val file: Path, val backup: Path?, val changed: Boolean, val legacyEntries: List<String>)

    companion object {
        const val SERVER_NAME = "burp-privacy"
        const val CONFIG_FILE = "claude_desktop_config.json"
        @OptIn(ExperimentalSerializationApi::class)
        private val PRETTY = Json { prettyPrint = true; prettyPrintIndent = "  " }
    }

    /** Claude Desktop profile folders that exist on this machine, most likely first. */
    fun profileDirectories(): List<Path> {
        val candidates = when {
            os.contains("win") -> {
                val relocatedRoot = Path.of(home, "AppData", "Local", "Claude-Data")
                val relocated = if (relocatedRoot.isDirectory()) relocatedRoot.listDirectoryEntries()
                    .filter { it.isDirectory() && it.name.startsWith("claude_") }.sortedBy { it.toString() } else emptyList()
                val packages = Path.of(home, "AppData", "Local", "Packages")
                val store = if (packages.isDirectory()) packages.listDirectoryEntries()
                    .filter { it.isDirectory() && it.name.startsWith("Claude_") }
                    .map { it.resolve("LocalCache").resolve("Roaming").resolve("Claude") } else emptyList()
                relocated + Path.of(home, "AppData", "Roaming", "Claude") + store
            }
            os.contains("mac") || os.contains("darwin") -> listOf(Path.of(home, "Library", "Application Support", "Claude"))
            else -> listOf(Path.of(home, ".config", "Claude"))
        }
        return candidates.filter { it.isDirectory() }
    }

    /** Existing configuration files. More than one means the user must say which one Desktop really uses. */
    fun configFiles(): List<Path> = profileDirectories().map { it.resolve(CONFIG_FILE) }.filter { it.exists() }

    /** Where to write when no configuration file exists yet: the most likely profile folder. */
    fun defaultConfigFile(): Path? = profileDirectories().firstOrNull()?.resolve(CONFIG_FILE)

    fun install(file: Path, entry: JsonObject): Result {
        val root = read(file)
        val servers = when (val s = root["mcpServers"]) {
            null -> JsonObject(emptyMap())
            is JsonObject -> s
            else -> throw IllegalStateException("\"mcpServers\" in $CONFIG_FILE is not an object; fix the file or use Copy configuration.")
        }
        val legacy = servers.filter { (name, value) -> name != SERVER_NAME && isBurpBridge(value) }.keys.toList()
        // Keep what the user added to the entry (for example "env" with BURP_MCP_IPC_DIR); only command and args are ours.
        val merged = JsonObject(((servers[SERVER_NAME] as? JsonObject).orEmpty()) + entry)
        if (servers[SERVER_NAME] == merged) return Result(file, null, false, legacy)
        val updated = JsonObject(root + ("mcpServers" to JsonObject(servers + (SERVER_NAME to merged))))
        val backup = if (file.exists()) file.resolveSibling("$CONFIG_FILE.bak-" + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")))
            .also { Files.copy(file, it, StandardCopyOption.REPLACE_EXISTING) } else null
        write(file, PRETTY.encodeToString(JsonObject.serializer(), updated) + "\n")
        return Result(file, backup, true, legacy)
    }

    /** The bridge path of an existing `burp-privacy` entry, if the file has one. */
    fun installedBridge(file: Path): String? = runCatching {
        val args = read(file)["mcpServers"]?.jsonObject?.get(SERVER_NAME)?.jsonObject?.get("args")?.jsonArray ?: return null
        args.map { it.jsonPrimitive.content }.let { list -> list.getOrNull(list.indexOf("-jar") + 1) }
    }.getOrNull()

    /**
     * Points existing `burp-privacy` entries that run a bridge extracted by this extension at the current bridge, Java
     * and port, so an update needs no manual change. Entries pointing elsewhere are the user's and are left alone.
     */
    fun refreshOwnEntries(proxyDirectory: Path, currentEntry: () -> JsonObject): List<Path> = configFiles().mapNotNull { file ->
        val bridge = installedBridge(file)?.let { runCatching { Path.of(it) }.getOrNull() } ?: return@mapNotNull null
        if (bridge.parent != proxyDirectory || !ProxyJarManager.EXTRACTED_NAME.matches(bridge.fileName.toString())) return@mapNotNull null
        file.takeIf { install(it, currentEntry()).changed }
    }

    private fun isBurpBridge(value: JsonElement): Boolean = runCatching {
        value.jsonObject["args"]?.jsonArray?.any { arg ->
            arg.jsonPrimitive.content.let { it.contains("mcp-proxy") && it.endsWith(".jar") || it.contains("mcp-privacy-proxy") }
        } == true
    }.getOrDefault(false)

    private fun read(file: Path): JsonObject {
        if (!file.exists()) return JsonObject(emptyMap())
        val text = Files.readString(file).removePrefix("﻿")
        if (text.isBlank()) return JsonObject(emptyMap())
        return runCatching { Json.parseToJsonElement(text).jsonObject }
            .getOrElse { throw IllegalStateException("$CONFIG_FILE is not valid JSON; fix it in Claude Desktop (Settings > Developer > Edit Config) or use Copy configuration.") }
    }

    private fun write(file: Path, text: String) {
        Files.createDirectories(file.parent)
        val temp = Files.createTempFile(file.parent, ".claude-config-", ".tmp")
        try {
            Files.writeString(temp, text)
            try { Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE) }
            catch (_: AtomicMoveNotSupportedException) { Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING) }
        } finally { Files.deleteIfExists(temp) }
    }
}
