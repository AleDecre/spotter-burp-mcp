// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.providers

import burp.api.montoya.logging.Logging
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import kotlin.io.path.exists

class ProxyJarManager(private val logging: Logging) {

    companion object {
        private const val PROXY_JAR_NAME = "mcp-privacy-proxy.jar"
        /** Extracted bridges are named by content, so a client config stays valid across extension updates that keep the same bridge. */
        internal fun extractedName(sha256: String) = "mcp-privacy-proxy-${sha256.take(12)}.jar"
        internal val EXTRACTED_NAME = Regex("mcp-privacy-proxy-[0-9A-Za-z.-]+\\.jar")
    }

    /** Folder of extracted bridges (an existing client entry pointing here belongs to this extension). */
    fun proxyDirectory(): Path = getBurpProxyJarPath("x").parent

    fun getProxyJar(): Path {
        val resourceStream = javaClass.classLoader.getResourceAsStream(PROXY_JAR_NAME)
            ?: throw RuntimeException("Could not find $PROXY_JAR_NAME in extension resources")

        val resourceBytes = resourceStream.use { it.readAllBytes() }
        val resourceHash = sha256(resourceBytes)
        val proxyJarPath = getBurpProxyJarPath(extractedName(resourceHash))
        val versionFilePath = proxyJarPath.resolveSibling("$PROXY_JAR_NAME.version")

        if (!proxyJarPath.parent.exists()) {
            try {
                Files.createDirectories(proxyJarPath.parent)
            } catch (e: IOException) {
                throw RuntimeException("Failed to create directory: ${proxyJarPath.parent}", e)
            }
        }

        // Compare the extracted file itself: a shared .version file can be missing or belong to another
        // build, and on Windows a running bridge keeps its JAR locked, so never rewrite identical bytes.
        val needsExtraction = !proxyJarPath.exists() || sha256(Files.readAllBytes(proxyJarPath)) != resourceHash

        if (needsExtraction) {
            var tempFile: Path? = null
            try {
                tempFile = Files.createTempFile(proxyJarPath.parent, "temp-", ".jar")
                Files.write(tempFile, resourceBytes)
                Files.move(tempFile, proxyJarPath, StandardCopyOption.REPLACE_EXISTING)
                tempFile = null

                if (!System.getProperty("os.name").lowercase().contains("win")) {
                    proxyJarPath.toFile().setExecutable(true)
                }

                logging.logToOutput("Extracted proxy jar to: $proxyJarPath")
            } catch (e: IOException) {
                throw RuntimeException("Failed to extract proxy jar to: $proxyJarPath. " +
                    "If an MCP client (for example Claude Desktop) is running this bridge, quit it and try again.", e)
            } finally {
                tempFile?.let { runCatching { Files.deleteIfExists(it) } }
            }
        }
        runCatching { Files.writeString(versionFilePath, resourceHash) }

        return proxyJarPath
    }

    private fun sha256(bytes: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun getBurpProxyJarPath(fileName: String): Path {
        val os = System.getProperty("os.name").lowercase()
        val home = System.getProperty("user.home")

        val basePath = when {
            os.contains("win") -> Path.of(home, "AppData", "Roaming", "BurpSuite", "mcp-proxy")
            os.contains("mac") || os.contains("darwin") -> Path.of(home, ".BurpSuite", "mcp-proxy")
            os.contains("linux") || os.contains("unix") -> Path.of(home, ".BurpSuite", "mcp-proxy")
            else -> throw RuntimeException("Unsupported OS: $os")
        }

        return basePath.resolve(fileName)
    }
}
