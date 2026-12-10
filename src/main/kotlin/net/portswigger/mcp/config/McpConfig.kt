// Modified by the Spotter fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.config

import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import java.lang.ref.WeakReference
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty
import net.portswigger.mcp.privacy.PrivacySession

private const val TARGET_SEPARATOR = "\n"

class McpConfig(private val storage: PersistedObject, private val logging: Logging) {

    var enabled by storage.boolean(true)
    var configEditingTooling by storage.boolean(false)
    var host by storage.string("127.0.0.1")
    var port by storage.int(9876)
    var requireHttpRequestApproval by storage.boolean(true)
    var requireDataAccessApproval by storage.boolean(true)

    private var _alwaysAllowHttpHistory by storage.boolean(false)
    var alwaysAllowHttpHistory: Boolean
        get() = _alwaysAllowHttpHistory
        set(value) {
            if (_alwaysAllowHttpHistory != value) {
                _alwaysAllowHttpHistory = value
                notifyDataAccessChanged()
            }
        }

    private var _alwaysAllowWebSocketHistory by storage.boolean(false)
    var alwaysAllowWebSocketHistory: Boolean
        get() = _alwaysAllowWebSocketHistory
        set(value) {
            if (_alwaysAllowWebSocketHistory != value) {
                _alwaysAllowWebSocketHistory = value
                notifyDataAccessChanged()
            }
        }

    private var _alwaysAllowOrganizer by storage.boolean(false)
    var alwaysAllowOrganizer: Boolean
        get() = _alwaysAllowOrganizer
        set(value) {
            if (_alwaysAllowOrganizer != value) {
                _alwaysAllowOrganizer = value
                notifyDataAccessChanged()
            }
        }

    var filterConfigCredentials by storage.boolean(true)
    var privacySession = PrivacySession(); private set
    var activity = net.portswigger.mcp.privacy.LocalActivity(); private set
    var privateTraffic = net.portswigger.mcp.privacy.PrivateTraffic(); private set
    private var projectPrivacy: net.portswigger.mcp.privacy.PrivacyProjectStore? = null
    private var _privacyEnabled by storage.boolean(true)
    var privacyEnabled: Boolean
        get() = _privacyEnabled
        set(value) {
            if (_privacyEnabled != value) { _privacyEnabled = value; resetPrivacyState() }
        }
    private var _privacySequentialIds by storage.boolean(true)
    /** Numbers of fields recognised as auto-increment identifiers (userId=4711) stay readable for the agent. */
    var privacySequentialIds: Boolean
        get() = _privacySequentialIds
        set(value) { _privacySequentialIds = value; privacySession.revealSequentialIds = value }
    /** A storage that cannot answer (first run, restricted project) means the default: readable. */
    private fun applySequentialIds() { privacySession.revealSequentialIds = runCatching { _privacySequentialIds }.getOrDefault(true) }
    init { applySequentialIds() }
    var privacyTerms by storage.string("")
    fun sensitiveTerms(): List<String> = privacyTerms.lines().map(String::trim).filter(String::isNotEmpty).distinct()
    /** Values kept readable. Changing it does not reset the session: existing placeholders stay valid. */
    var privacyAllowlist by storage.string("")
    @Volatile private var parsedAllowlist: Pair<String, net.portswigger.mcp.privacy.PrivacyAllowlist>? = null
    fun allowlist(): net.portswigger.mcp.privacy.PrivacyAllowlist {
        val text = privacyAllowlist
        parsedAllowlist?.let { if (it.first == text) return it.second }
        // A stored rule that no longer parses must not silently unmask anything.
        val parsed = runCatching { net.portswigger.mcp.privacy.PrivacyAllowlist.parse(text) }
            .getOrElse { throw net.portswigger.mcp.privacy.PrivacyException("Privacy allowlist is invalid; fix it in the HTTP privacy tab") }
        parsedAllowlist = text to parsed
        return parsed
    }
    /** Appends one rule (for example from the local mapping view). Returns false when already present. */
    @Synchronized fun addAllowlistRule(rule: String): Boolean {
        val lines = privacyAllowlist.lines().map(String::trim).filter(String::isNotEmpty)
        if (rule in lines) return false
        val next = (lines + rule).joinToString("\n")
        net.portswigger.mcp.privacy.PrivacyAllowlist.parse(next)
        privacyAllowlist = next
        return true
    }

    /** Key ID whose recovery key the user has displayed (and presumably saved); drives the header reminder. */
    var recoveryKeyShownFor by storage.string("")

    /** Burp user preferences (this machine, every project); null in tests. */
    var preferences: burp.api.montoya.persistence.Preferences? = null
    private val localSettings = HashMap<String, String>()
    private fun userSetting(key: String): String? = preferences?.let { runCatching { it.getString(key) }.getOrNull() } ?: localSettings[key]
    private fun setUserSetting(key: String, value: String?) {
        val p = preferences
        if (p != null) { if (value == null) p.deleteString(key) else p.setString(key, value) }
        else if (value == null) localSettings.remove(key) else localSettings[key] = value
    }
    /** Address of Burp's built-in MCP server (Agents tool), reached by Spotter on the user's behalf. */
    var burpMcpUrl: String
        get() = userSetting("spotter.burpMcp.url")?.takeIf { it.isNotBlank() } ?: "http://127.0.0.1:9877/mcp"
        set(value) = setUserSetting("spotter.burpMcp.url", value.trim().ifEmpty { null })
    /** Token of the agent added for Spotter in Burp's Agents tool. Kept in Burp user preferences; never shown to a client. */
    var burpMcpToken: String
        get() = userSetting("spotter.burpMcp.token").orEmpty()
        set(value) = setUserSetting("spotter.burpMcp.token", value.trim().ifEmpty { null })

    /** Settings of privacy plugins, saved with the project. Set only from the Burp UI; never exposed through a tool. */
    fun pluginSetting(plugin: String, key: String): String? = storage.getString("plugin.$plugin.$key")
    fun setPluginSetting(plugin: String, key: String, value: String?) {
        if (value == null) storage.deleteString("plugin.$plugin.$key") else storage.setString("plugin.$plugin.$key", value)
    }

    private var _autoApproveTargets by storage.stringList("")
    private val targetsChangeListeners = CopyOnWriteArrayList<ListenerRegistration>()
    private val dataAccessChangeListeners = CopyOnWriteArrayList<ListenerRegistration>()

    var autoApproveTargets: String
        get() = _autoApproveTargets
        set(value) {
            if (_autoApproveTargets != value) {
                _autoApproveTargets = value
                notifyTargetsChanged()
            }
        }

    init {
        val current = getAutoApproveTargetsList()
        val valid = current.filter { TargetValidation.isValidTarget(it) }
        if (valid.size != current.size) {
            _autoApproveTargets = valid.joinToString(TARGET_SEPARATOR)
        }
    }

    fun addAutoApproveTarget(target: String): Boolean {
        val trimmed = target.trim()
        if (!TargetValidation.isValidTarget(trimmed)) return false
        val currentTargets = getAutoApproveTargetsList()
        if (currentTargets.contains(trimmed)) return false
        val newTargets = currentTargets + trimmed
        autoApproveTargets = newTargets.joinToString(TARGET_SEPARATOR)
        return true
    }

    fun removeAutoApproveTarget(target: String): Boolean {
        val currentTargets = getAutoApproveTargetsList()
        val newTargets = currentTargets.filter { it != target.trim() }
        if (newTargets.size != currentTargets.size) {
            autoApproveTargets = newTargets.joinToString(TARGET_SEPARATOR)
            return true
        }
        return false
    }

    fun getAutoApproveTargetsList(): List<String> {
        return if (_autoApproveTargets.isBlank()) {
            emptyList()
        } else {
            _autoApproveTargets.split(TARGET_SEPARATOR).map { it.trim() }.filter { it.isNotEmpty() }
        }
    }

    fun clearAutoApproveTargets() {
        autoApproveTargets = ""
    }

    fun addTargetsChangeListener(listener: () -> Unit): ListenerHandle {
        val registration = ListenerRegistration(listener)
        targetsChangeListeners.add(registration)
        return ListenerHandle { removeTargetsChangeListener(registration) }
    }

    private fun removeTargetsChangeListener(registration: ListenerRegistration) {
        targetsChangeListeners.remove(registration)
    }

    private fun notifyTargetsChanged() {
        cleanupStaleListeners(targetsChangeListeners)
        val listeners = targetsChangeListeners.mapNotNull { it.listener.get() }
        listeners.forEach { listener ->
            try {
                listener()
            } catch (e: Exception) {
                logging.logToError("Targets change listener failed: ${e.message}")
            }
        }
    }

    fun addDataAccessChangeListener(listener: () -> Unit): ListenerHandle {
        val registration = ListenerRegistration(listener)
        dataAccessChangeListeners.add(registration)
        return ListenerHandle { removeDataAccessChangeListener(registration) }
    }

    private fun removeDataAccessChangeListener(registration: ListenerRegistration) {
        dataAccessChangeListeners.remove(registration)
    }

    private fun notifyDataAccessChanged() {
        cleanupStaleListeners(dataAccessChangeListeners)
        val listeners = dataAccessChangeListeners.mapNotNull { it.listener.get() }
        listeners.forEach { listener ->
            try {
                listener()
            } catch (e: Exception) {
                logging.logToError("Data access change listener failed: ${e.message}")
            }
        }
    }

    private fun cleanupStaleListeners(listenerList: CopyOnWriteArrayList<ListenerRegistration>) {
        val staleListeners = listenerList.filter { it.listener.get() == null }
        listenerList.removeAll(staleListeners)
    }

    /** Placeholder keys remembered on this machine; set before [enableProjectPersistence]. Null in tests. */
    var keyStore: net.portswigger.mcp.privacy.PrivacyKeyStore? = null

    fun enableProjectPersistence(automatic: Boolean = true) {
        check(projectPrivacy == null)
        val store = net.portswigger.mcp.privacy.PrivacyProjectStore(storage, logging) {
            synchronized(privacySession) {
                net.portswigger.mcp.privacy.PrivacyProjectState(session = privacySession.snapshot(), traffic = privateTraffic.snapshot(), activity = activity.persistentState())
            }
        }
        projectPrivacy = store
        // If this project's saved map is missing or unreadable, reuse the key it used on this machine:
        // values then get back the placeholders the client already knows.
        val machineKey = runCatching { keyStore?.currentProjectKey() }.getOrNull()
        var restored = false
        store.load()?.let { state ->
            try {
                val restoredSession = PrivacySession.fromState(state.session, machineKey)
                val restoredTraffic = net.portswigger.mcp.privacy.PrivateTraffic.fromState(state.traffic)
                val restoredActivity = net.portswigger.mcp.privacy.LocalActivity.fromState(state.activity)
                privacySession = restoredSession; privateTraffic = restoredTraffic; activity = restoredActivity
                restored = true
            } catch (e: Exception) { store.markReadFailure() }
        }
        if (!restored && machineKey != null) privacySession = PrivacySession(machineKey)
        privacySession.onChange = store::changed; privateTraffic.onChange = store::changed; activity.onChange = store::changed
        applySequentialIds()
        rememberPrivacyKey()
        if (!store.readFailed) store.changed()
        if (automatic) store.start()
    }
    private fun rememberPrivacyKey() {
        runCatching { keyStore?.remember(privacySession.key()) }.onFailure { logging.logToError("Placeholder key could not be remembered in Burp user preferences") }
    }
    /** Replaces the placeholder key (restore after a lost project, or rotation). Starts a new privacy session. */
    fun changePrivacyKey(key: net.portswigger.mcp.privacy.PrivacyKey) = resetPrivacyState(key)
    fun assertPrivacyStateReady() {
        if (projectPrivacy?.closed == true) throw net.portswigger.mcp.privacy.PrivacyException("Privacy project store is closed")
        if (projectPrivacy?.readFailed == true) throw net.portswigger.mcp.privacy.PrivacyException("Saved privacy state could not be restored; inspect Burp locally before resetting")
    }
    fun flushPrivacyState() { projectPrivacy?.flush() }
    fun privacyPersistenceStatus(): String = when {
        projectPrivacy == null -> "Project persistence: not attached"
        projectPrivacy!!.closed -> "Project persistence: closed"
        projectPrivacy!!.readFailed -> "Project persistence: restore failed; saved state retained. Explicit reset required."
        projectPrivacy!!.writeFailed -> "Project persistence: checkpoint failed; retry before closing."
        else -> "Project persistence: active (automatic checkpoints and save on unload)"
    }
    /** New privacy session. Without [newKey] the placeholder key is kept, so values keep their placeholders. */
    fun resetPrivacyState(newKey: net.portswigger.mcp.privacy.PrivacyKey? = null) {
        projectPrivacy?.discardSavedFailure()
        privacySession.reset(newKey); privateTraffic.clear(); activity.clear()
        rememberPrivacyKey()
        flushPrivacyState()
    }
    fun cleanup() {
        projectPrivacy?.close()
        privacySession.onChange = {}; privateTraffic.onChange = {}; activity.onChange = {}
        privacySession.reset(); privateTraffic.clear(); activity.clear()
        targetsChangeListeners.clear()
        dataAccessChangeListeners.clear()
    }
}

fun PersistedObject.boolean(default: Boolean = false) =
    PersistedDelegate(getter = { key -> getBoolean(key) ?: default }, setter = { key, value -> setBoolean(key, value) })

fun PersistedObject.string(default: String) =
    PersistedDelegate(getter = { key -> getString(key) ?: default }, setter = { key, value -> setString(key, value) })

fun PersistedObject.int(default: Int) =
    PersistedDelegate(getter = { key -> getInteger(key) ?: default }, setter = { key, value -> setInteger(key, value) })

fun PersistedObject.stringList(default: String) =
    PersistedDelegate(getter = { key -> getString(key) ?: default }, setter = { key, value -> setString(key, value) })

class PersistedDelegate<T>(
    private val getter: (name: String) -> T, private val setter: (name: String, value: T) -> Unit
) : ReadWriteProperty<Any, T> {
    override fun getValue(thisRef: Any, property: KProperty<*>) = getter(property.name)
    override fun setValue(thisRef: Any, property: KProperty<*>, value: T) = setter(property.name, value)
}

class ListenerRegistration(listener: () -> Unit) {
    val listener: WeakReference<() -> Unit> = WeakReference(listener)
}

fun interface ListenerHandle {
    fun remove()
}
