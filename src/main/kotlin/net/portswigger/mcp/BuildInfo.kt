package net.portswigger.mcp

import java.util.Properties

/** Build facts generated from gradle.properties at build time (single source of the version). */
object BuildInfo {
    val version: String by lazy {
        runCatching {
            BuildInfo::class.java.classLoader.getResourceAsStream("burp-mcp-version.properties")
                ?.use { Properties().apply { load(it) }.getProperty("version") }
        }.getOrNull()?.takeIf { it.isNotBlank() && !it.contains("\${") } ?: "dev"
    }
}
