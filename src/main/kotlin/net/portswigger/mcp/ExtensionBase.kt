// Modified by the Spotter fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp

import burp.api.montoya.BurpExtension
import burp.api.montoya.MontoyaApi
import net.portswigger.mcp.config.ConfigUi
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.providers.ProxyJarManager

@Suppress("unused")
class ExtensionBase : BurpExtension {

    override fun initialize(api: MontoyaApi) {
        api.extension().setName("Spotter MCP Server")

        val config = McpConfig(api.persistence().extensionData(), api.logging())
        config.preferences = api.persistence().preferences()
        config.keyStore = net.portswigger.mcp.privacy.PreferencesPrivacyKeyStore(
            api.persistence().preferences(), projectId = { api.project().id() }, projectLabel = { api.project().name() })
        config.enableProjectPersistence()
        val serverManager = KtorServerManager(api)
        config.privateTraffic.install(api, config)

        val proxyJarManager = ProxyJarManager(api.logging())
        refreshClaudeDesktopEntry(api, config, proxyJarManager)

        val configUi = ConfigUi(
            config = config, proxyJarManager = proxyJarManager
        )

        configUi.onEnabledToggled { enabled ->
            configUi.getConfig()

            if (enabled) {
                serverManager.start(config) { state ->
                    configUi.updateServerState(state)
                }
            } else {
                serverManager.stop { state ->
                    configUi.updateServerState(state)
                }
            }
        }

        api.userInterface().registerSuiteTab("Spotter", configUi.component)

        api.extension().registerUnloadingHandler {
            serverManager.shutdown()
            configUi.cleanup()
            config.cleanup()
        }

        if (config.enabled) {
            serverManager.start(config) { state ->
                configUi.updateServerState(state)
            }
        }
    }

    /** After an update, keep an installed Claude Desktop entry working: new bridge, Burp's current Java, current port. */
    private fun refreshClaudeDesktopEntry(api: MontoyaApi, config: McpConfig, proxyJarManager: ProxyJarManager) {
        Thread({
            runCatching {
                val java = java.nio.file.Path.of(System.getProperty("java.home"), "bin",
                    if (System.getProperty("os.name").lowercase().contains("win")) "java.exe" else "java").toString()
                val updated = net.portswigger.mcp.providers.ClaudeDesktopInstaller().refreshOwnEntries(proxyJarManager.proxyDirectory()) {
                    net.portswigger.mcp.providers.ConnectionCommands.claudeDesktopEntry(config.host, config.port, java, proxyJarManager.getProxyJar().toString())
                }
                if (updated.isNotEmpty()) {
                    updated.forEach { api.logging().logToOutput("Updated the burp-privacy entry in $it (backup next to it). Restart Claude Desktop.") }
                    ClientActivity.notice = "Claude Desktop entry updated: restart Claude Desktop"
                }
            }.onFailure { api.logging().logToError("Could not check the Claude Desktop configuration: ${it.message}") }
        }, "burp-mcp-desktop-refresh").apply { isDaemon = true }.start()
    }
}
