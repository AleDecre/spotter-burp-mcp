package net.portswigger.mcp.privacy

import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream

@Serializable data class PrivacyProjectState(val schema: Int = 1, val session: PrivacySession.State, val traffic: PrivateTraffic.State, val activity: LocalActivity.State)

/**
 * Versioned snapshot values in project extension data; no external file or shared global store.
 * Burp keeps superseded extension-data values in the project file until it is compacted, so every write grows the
 * file: only what cannot be rebuilt is saved (map, references, activity; masked documents and the preview are caches),
 * captured tool traffic goes to its own bounded value, nothing identical is rewritten, and checkpoints are spaced out.
 */
class PrivacyProjectStore(private val storage: PersistedObject, private val logging: Logging, private val snapshot: () -> PrivacyProjectState) {
    companion object {
        /** Fields written by a newer version or by a removed feature are ignored instead of failing the restore. */
        private val lenient = Json { ignoreUnknownKeys = true }
        const val KEY = "nativeHttpPrivacy.snapshot.v1"
        const val TRAFFIC_KEY = "nativeHttpPrivacy.traffic.v1"
        private const val MAX_BYTES = 256_000_000
        const val CHECKPOINT_SECONDS = 600L
        /** Larger map values (encoded blobs) and derived variants are not saved: their placeholders are deterministic and come back when read again. */
        private const val PERSISTED_VALUE = 4096
        /** Captured traffic kept across restarts: Repeater and explicitly shared exchanges only (Intruder, Scanner and MCP sends are bulk). */
        private val PERSISTED_SOURCES = setOf("repeater", "selected")
        private const val PERSISTED_ENTRIES = 100
        private const val PERSISTED_CHARACTERS = 8_000_000L
    }
    private val revision = AtomicLong()
    private var savedRevision = 0L
    private var savedMain: String? = null
    private var savedTraffic: String? = null
    private var worker: java.util.concurrent.ScheduledExecutorService? = null
    @Volatile var closed = false; private set
    @Volatile var readFailed = false; private set
    @Volatile var writeFailed = false; private set
    @Volatile var lastSaved: Long = 0; private set
    fun changed() { if (!closed) revision.incrementAndGet() }
    fun markReadFailure() { readFailed = true; logging.logToError("Saved MCP privacy state could not be restored. It was not overwritten. Use the local privacy reset only to discard it explicitly.") }
    private fun decode(encoded: String): String {
        require(encoded.length <= MAX_BYTES && encoded.startsWith("gzip:"))
        val compressed = Base64.getDecoder().decode(encoded.removePrefix("gzip:"))
        return GZIPInputStream(ByteArrayInputStream(compressed)).use { input ->
            val out = ByteArrayOutputStream(); val buffer = kotlin.ByteArray(8192)
            while (true) { val n = input.read(buffer); if (n < 0) break; require(out.size().toLong() + n <= MAX_BYTES); out.write(buffer, 0, n) }
            out.toByteArray()
        }.toString(Charsets.UTF_8)
    }
    private fun encode(json: String): String {
        val bytes = json.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_BYTES)
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(bytes) }
        return "gzip:" + Base64.getEncoder().encodeToString(out.toByteArray())
    }
    fun load(): PrivacyProjectState? {
        return try {
            val encoded = storage.getString(KEY) ?: return null
            val state = lenient.decodeFromString<PrivacyProjectState>(decode(encoded)).also { require(it.schema in 1..2) }
            // Schema 1 kept traffic inside the main value; schema 2 keeps it apart.
            val traffic = storage.getString(TRAFFIC_KEY)?.let { lenient.decodeFromString<PrivateTraffic.State>(decode(it)) }
            if (traffic != null && state.schema == 2) state.copy(traffic = traffic) else state
        } catch (e: Exception) { markReadFailure(); null }
    }
    fun start() {
        worker = Executors.newSingleThreadScheduledExecutor { task -> Thread(task, "Burp MCP project persistence").apply { isDaemon = true } }.also {
            it.scheduleWithFixedDelay({ runCatching { flush() } }, CHECKPOINT_SECONDS, CHECKPOINT_SECONDS, TimeUnit.SECONDS)
        }
    }
    private fun persistedTraffic(traffic: PrivateTraffic.State): PrivateTraffic.State {
        var characters = 0L
        val kept = traffic.entries.filter { it.source in PERSISTED_SOURCES }.asReversed().takeWhile {
            characters += it.request.length + (it.response?.length ?: 0)
            characters <= PERSISTED_CHARACTERS
        }.take(PERSISTED_ENTRIES).asReversed()
        // nextId follows the kept entries only, so bulk captures do not change the saved value. A reference to an unsaved
        // entry can never resolve to another request: references are checked against the request fingerprint.
        return PrivateTraffic.State(kept.maxOfOrNull { it.id } ?: 0, kept)
    }
    @Synchronized fun flush() {
        if (closed) throw PrivacyException("Privacy project store is closed")
        if (readFailed) throw PrivacyException("Saved privacy state could not be restored; inspect Burp locally before resetting")
        val version = revision.get()
        if (version == savedRevision) return
        try {
            val state = snapshot()
            val masker = state.session.masker.let { m -> m.copy(values = m.values.filter { !it.derived && it.original.length <= PERSISTED_VALUE }) }
            val main = encode(Json.encodeToString(state.copy(schema = 2,
                session = state.session.copy(masker = masker, documents = emptyMap(), previewOriginal = "", previewMasked = ""),
                traffic = PrivateTraffic.State(0, emptyList()))))
            val traffic = encode(Json.encodeToString(persistedTraffic(state.traffic)))
            if (main != savedMain) { storage.setString(KEY, main); savedMain = main }
            if (traffic != savedTraffic) { storage.setString(TRAFFIC_KEY, traffic); savedTraffic = traffic }
            savedRevision = version; writeFailed = false; lastSaved = System.currentTimeMillis()
        } catch (e: Exception) {
            if (!writeFailed) logging.logToError("MCP privacy project checkpoint failed. No unfiltered data was exported; retry saving before closing the project.")
            writeFailed = true
            throw PrivacyException("Privacy state could not be saved in the Burp project")
        }
    }
    fun discardSavedFailure() { readFailed = false; changed() }
    fun close() {
        worker?.shutdownNow(); worker = null
        synchronized(this) {
            if (closed) return
            runCatching { flush() }; closed = true
        }
    }
}
