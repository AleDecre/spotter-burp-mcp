package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import io.modelcontextprotocol.kotlin.sdk.server.Server
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.privacy.PrivacySession
import net.portswigger.mcp.privacy.PrivateReference
import java.util.ServiceLoader
import javax.swing.JComponent

/**
 * Optional add-on built into the extension jar and found with [ServiceLoader]
 * (`META-INF/services/net.portswigger.mcp.tools.PrivacyPlugin`). Use it for team-specific tools, such as an internal
 * report format, without changing the core. Plugin tools must be named `privacy_*` to run while privacy is on, and must
 * follow the same rules as the core: the client only ever receives masked text.
 */
interface PrivacyPlugin {
    /** Lowercase id, 2–40 characters (letters, digits, '-'); also the key of the plugin's data in the project. */
    val id: String
    fun registerTools(server: Server, context: PrivacyPluginContext)
    /** Optional lines appended to the workflow instructions sent to clients when they connect. Keep them short. */
    val instructions: String? get() = null
    /**
     * Optional one-line state reported by privacy_status (for example what the plugin holds and the next step), so a
     * client knows where the work stands as soon as it checks the server. Masked text only; null when there is nothing to say.
     */
    fun status(context: PrivacyPluginContext): String? = null
    /** Optional settings shown in the privacy section of the Spotter tab. Never expose these values through a tool. */
    fun settingsPanel(config: McpConfig): JComponent? = null
}

/** What the core gives a plugin: the privacy session and the same reference resolution the privacy tools use. */
class PrivacyPluginContext internal constructor(
    val api: MontoyaApi,
    val config: McpConfig,
    private val requireEnabled: () -> Unit,
    private val resolver: suspend (String) -> Pair<PrivateReference, PrivateSource>,
) {
    val session: PrivacySession get() = config.privacySession
    /** Throws a client-readable error unless privacy is on and its saved state is usable. */
    fun requireEnabled() = requireEnabled.invoke()
    /** Resolves a reference returned to the client into its Burp item (checks permission and that it is unchanged). */
    suspend fun resolve(reference: String) = resolver(reference)
}

internal object PrivacyPlugins {
    val all: List<PrivacyPlugin> by lazy {
        ServiceLoader.load(PrivacyPlugin::class.java, PrivacyPlugin::class.java.classLoader).toList()
            .filter { PrivacySession.PLUGIN_ID.matches(it.id) }.distinctBy { it.id }
    }
}
