package net.portswigger.mcp.privacy

import burp.api.montoya.persistence.Preferences
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Stores keys in Burp user preferences: they survive a lost or replaced project on this machine.
 * Only keys are stored here, never originals or mappings.
 */
class PreferencesPrivacyKeyStore(
    private val preferences: Preferences,
    private val projectId: () -> String,
    private val projectLabel: () -> String,
    private val clock: () -> Long = System::currentTimeMillis,
) : PrivacyKeyStore {
    @Serializable private data class Stored(val id: String, val key: String, val label: String, val projectId: String, val lastUsed: Long)

    private fun load(): List<Stored> = runCatching {
        Json.decodeFromString<List<Stored>>(preferences.getString(KEY) ?: return emptyList())
    }.getOrDefault(emptyList()).filter { stored -> runCatching { PrivacyKey.fromHex(stored.key).id == stored.id }.getOrDefault(false) }

    @Synchronized override fun remember(key: PrivacyKey) {
        val project = runCatching(projectId).getOrDefault("")
        val label = runCatching(projectLabel).getOrDefault("").take(120)
        val previous = load()
        val oldLabel = previous.firstOrNull { it.id == key.id }?.label.orEmpty()
        val entry = Stored(key.id, key.hex(), label.ifBlank { oldLabel }, project, clock())
        // One current key per project; older keys of the same project stay available for recovery.
        val next = listOf(entry) + previous.filter { it.id != key.id }
        preferences.setString(KEY, Json.encodeToString(next.take(MAX_ENTRIES)))
    }

    @Synchronized override fun currentProjectKey(): PrivacyKey? {
        val project = runCatching(projectId).getOrDefault("")
        if (project.isBlank()) return null
        return load().firstOrNull { it.projectId == project }?.let { PrivacyKey.fromHex(it.key) }
    }

    @Synchronized override fun entries() = load().map { PrivacyKeyStore.Entry(it.id, it.label, it.projectId, it.lastUsed) }

    @Synchronized override fun find(id: String) = load().firstOrNull { it.id == id }?.let { PrivacyKey.fromHex(it.key) }

    companion object {
        const val KEY = "privacyPlaceholderKeys.v1"
        const val MAX_ENTRIES = 50
    }
}
