package net.portswigger.mcp.privacy

import kotlinx.serialization.Serializable
import java.net.URI
import java.security.MessageDigest
import java.util.UUID

@Serializable data class PrivateHistoryRow(val reference: String, val method: String, val status: Int?, val source: String = "proxy", val host: String? = null,
    /** Masked path and query, exactly as in the exchange's request document. */
    val path: String? = null)
@Serializable data class PrivateMatch(val offset: Int, val context: String)
@Serializable data class PrivateSearch(val document: String, val totalLength: Int, val matches: Int, val results: List<PrivateMatch>)
@Serializable data class PrivateExchange(val requestDocument: String, val responseDocument: String?, val responseBodyOmitted: Boolean = false, val responseOmissionReason: String? = null,
    /** Request bodies or multipart parts replaced by `[MCP: … BODY OMITTED #n; …]` markers; Burp restores them on send. */
    val requestOmissions: List<String> = emptyList(),
    /** Reference of the Organizer item saved by a send: pass it to privacy_set_verdict. */
    val organizer: String? = null)
@Serializable data class PrivatePage(val document: String, val offset: Int, val nextOffset: Int, val totalLength: Int, val hasMore: Boolean, val digest: String, val content: String)
@Serializable data class PrivateReference(val historyId: Int, val fingerprint: String, val origin: String, val generation: String, val source: String = "proxy")

/** Project-local state. Snapshots are local project data, never returned by MCP. */
class PrivacySession(key: PrivacyKey = PrivacyKey.random()) {
    @Serializable data class Document(val text: String, val digest: String)
    /** A note written through MCP: the client's masked text, and the digest of the note as saved in Burp (real values). */
    @Serializable data class MaskedNote(val masked: String, val digest: String)
    @Serializable data class State(val masker: HttpMasker.State, val generation: String,
        val references: Map<String, PrivateReference>, val documents: Map<String, Document>,
        val previewOriginal: String, val previewMasked: String, val notes: Map<String, MaskedNote> = emptyMap(),
        /** Opaque data of privacy plugins, by plugin id. */
        val plugins: Map<String, String> = emptyMap())
    var onChange: () -> Unit = {}
    @Synchronized fun snapshot() = State(masker.snapshot(), generation, references.toMap(), documents.toMap(), preview.first, preview.second, notes.toMap(), pluginData.toMap())
    private val notes = LinkedHashMap<String, MaskedNote>()
    private val pluginData = LinkedHashMap<String, String>()
    @Synchronized fun pluginData(id: String): String? = pluginData[id]
    /**
     * Stores a plugin's data (masked text only) in the project. Like notes, it is kept across new sessions with the same
     * key and dropped when the key changes, because its placeholders would no longer restore. null removes it.
     */
    @Synchronized fun putPluginData(id: String, value: String?) {
        require(PLUGIN_ID.matches(id)) { "Invalid plugin id" }
        if (value == null) { if (pluginData.remove(id) != null) onChange(); return }
        if (value.length > MAX_PLUGIN_DATA) throw PrivacyException("Plugin data limit reached ($MAX_PLUGIN_DATA characters)")
        if (pluginData[id] != value) { pluginData[id] = value; onChange() }
    }
    /** Remembers the masked form of a note written through MCP ([key] = item kind and Burp ID). */
    @Synchronized fun rememberNote(key: String, masked: String, real: String) {
        notes.remove(key); notes[key] = MaskedNote(masked, digest(real))
        while (notes.size > 2000) notes.remove(notes.keys.first())
        onChange()
    }
    /**
     * The note as the client may read it: its own masked text while the note in Burp is unchanged (second = true),
     * otherwise the current note masked locally (edited or written in Burp).
     */
    @Synchronized fun readNote(key: String, real: String, origin: String, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): Pair<String, Boolean> {
        notes[key]?.takeIf { it.digest == digest(real) }?.let { return it.masked to true }
        val masked = masker.maskText(origin, real, terms, allow)
        if (masker.size != visibleAliasCount) { visibleAliasCount = masker.size; onChange() }
        return masked to false
    }
    private var masker = HttpMasker(key)
    /** Numeric values of fields recognised as auto-increment identifiers stay readable (see [HttpMasker.revealSequentialIds]). */
    var revealSequentialIds: Boolean = true
        @Synchronized set(value) { field = value; masker.revealSequentialIds = value }
    @Synchronized fun sequentialIdFields(): List<String> = masker.sequentialIdFields()
    /** Masked values and sensitive terms that a request written by the client spells out in clear (see [HttpMasker.writtenInClear]). */
    @Synchronized fun writtenInClear(origin: String, clientText: String, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<String> =
        masker.writtenInClear(origin, clientText, terms, allow)
    @Synchronized fun rememberClientText(origin: String, clientText: String) = masker.rememberClientText(origin, clientText)
    @Volatile private var visibleAliasCount = 0
    @Volatile private var keyId = key.id
    private val references = LinkedHashMap<String, PrivateReference>()
    private val documents = LinkedHashMap<String, Document>()
    private var documentCharacters = 0
    private var preview = "No HTTP exchange has been prepared yet." to ""
    @Volatile private var generation = UUID.randomUUID().toString()

    /**
     * New session: references, documents and the local map are cleared. With the same key (default) every value gets
     * its previous placeholder again when it is read; a different key (rotation or restore) changes placeholders.
     */
    @Synchronized fun reset(newKey: PrivacyKey? = null) {
        val key = newKey ?: masker.key
        val rotated = key != masker.key
        masker = HttpMasker(key).also { it.revealSequentialIds = revealSequentialIds }
        keyId = key.id; visibleAliasCount = 0; references.clear(); documents.clear(); documentCharacters = 0
        // With the same key the saved masked notes keep their placeholders; a new key invalidates them.
        if (rotated) { notes.clear(); pluginData.clear() }
        preview = (if (rotated) "Placeholder key changed. Previous placeholders, references and documents are invalid."
            else "Privacy session reset. References and documents are invalid; values keep their placeholders.") to ""
        generation = UUID.randomUUID().toString()
        onChange()
    }
    @Synchronized fun key(): PrivacyKey = masker.key
    /** Key ID without locking, for status labels. */
    fun keyId(): String = keyId
    @Synchronized fun generation(): String = generation
    fun viewGeneration(): String = generation
    fun aliasCount(): Int = visibleAliasCount
    /** Map entries evicted since load to stay within limits (they come back with the same placeholder when read again). */
    fun evictedCount(): Long = masker.evicted
    @Synchronized fun localMappings() = masker.localMappings()
    @Synchronized fun localPreview(): Pair<String, String> = preview
    @Synchronized fun reference(id: Int, fingerprint: String, origin: String, source: String = "proxy"): String {
        val value = PrivateReference(id, fingerprint, origin, generation, source)
        references.entries.firstOrNull { it.value == value }?.let { return it.key }
        if (references.size >= 2000) throw PrivacyException("History reference limit reached; reset the privacy session locally")
        return UUID.randomUUID().toString().also { references[it] = value; onChange() }
    }
    @Synchronized fun resolve(reference: String): PrivateReference =
        references[reference] ?: throw PrivacyException("Unknown or expired history reference; list privacy history again")

    /** Masked form of an authority exactly as it appears in this origin's documents (same placeholder). */
    @Synchronized fun maskedAuthority(authority: String, origin: String, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): String {
        val before = masker.size
        val result = masker.maskAuthority(authority, origin, terms, allow)
        if (masker.size != before) { visibleAliasCount = masker.size; onChange() }
        return result
    }

    /** [clientText]: the masked request the client sent, when this exchange is the result of a client send (its clear values stay clear). */
    @Synchronized fun prepare(request: String, response: String, origin: String, terms: List<String>, expectedGeneration: String, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY,
        clientText: String? = null): PrivateExchange {
        if (expectedGeneration != generation) throw PrivacyException("Privacy session changed; list privacy history again")
        val requestRepresentation = OmittedBodies.request(request)
        val representation = responseRepresentation(response)
        onChange()
        val known = clientText?.let { masker.clientValues(it, terms, allow) }.orEmpty()
        val (safeRequest, safeResponse) = masker.maskPair(requestRepresentation.text, representation.first, origin, terms, allow, known)
        visibleAliasCount = masker.size
        if (safeRequest.length.toLong() + safeResponse.length > 32_000_000) throw PrivacyException("Sanitized exchange exceeds the privacy memory limit")
        // Preview is local UI only. Documents are the complete sanitized messages.
        preview = (request.take(200000) + "\n\n" + response.take(200000)) to
            (safeRequest.take(200000) + "\n\n" + safeResponse.take(200000))
        return PrivateExchange(save(safeRequest), if (response.isEmpty()) null else save(safeResponse), representation.second != null, representation.second, requestRepresentation.omissions)
    }
    /**
     * Masked `path?query` of each exchange ([origin], raw request, raw response), as its request document would show it.
     * Null when an exchange cannot be processed safely.
     */
    @Synchronized fun maskedPaths(exchanges: List<Triple<String, String, String>>, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<String?> {
        val result = arrayOfNulls<String>(exchanges.size)
        exchanges.withIndex().groupBy { it.value.first }.forEach { (origin, items) ->
            val prepared = items.map { (_, item) ->
                val request = runCatching { OmittedBodies.request(item.second).text }.getOrElse { item.second.substringBefore('\n') + "\n\n" }
                val response = runCatching { responseRepresentation(item.third).first }.getOrDefault("")
                request to response
            }
            masker.maskRequestLines(origin, prepared, terms, allow).forEachIndexed { i, line ->
                result[items[i].index] = line?.let { REQUEST_LINE.matchEntire(it)?.groupValues?.get(1) }
            }
        }
        if (masker.size != visibleAliasCount) { visibleAliasCount = masker.size; onChange() }
        return result.toList()
    }
    /** Masked request and response texts of each exchange ([origin], raw request, raw response), for content filters. Never saved as documents. */
    @Synchronized fun maskedExchanges(exchanges: List<Triple<String, String, String>>, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<Pair<String, String>?> {
        val result = arrayOfNulls<Pair<String, String>>(exchanges.size)
        exchanges.withIndex().groupBy { it.value.first }.forEach { (origin, items) ->
            val prepared = items.map { (_, item) ->
                runCatching { OmittedBodies.request(item.second).text }.getOrNull()?.let { request ->
                    request to runCatching { responseRepresentation(item.third).first }.getOrDefault("")
                }
            }
            masker.maskExchanges(origin, prepared, terms, allow).forEachIndexed { i, pair -> result[items[i].index] = pair }
        }
        if (masker.size != visibleAliasCount) { visibleAliasCount = masker.size; onChange() }
        return result.toList()
    }
    /** Case-insensitive occurrences of [needle] in a masked document: offsets for privacy_read_document, with short context. */
    @Synchronized fun find(id: String, needle: String, limit: Int = 20): PrivateSearch {
        val document = documents[id] ?: throw PrivacyException("Document expired; prepare the HTTP exchange again")
        if (needle.length !in 2..200) throw PrivacyException("Search text must contain 2–200 characters")
        val text = document.text
        val results = ArrayList<PrivateMatch>(); var count = 0; var from = 0
        while (true) {
            val at = text.indexOf(needle, from, ignoreCase = true); if (at < 0) break
            count++
            if (results.size < limit) results += PrivateMatch(at, text.substring(maxOf(0, at - 80), minOf(text.length, at + needle.length + 80)))
            from = at + needle.length
        }
        return PrivateSearch(id, text.length, count, results)
    }
    /**
     * Masked decoded content of the value behind [placeholder] (an encoded blob or a JWT), saved as a document.
     * Values inside are registered, so placeholders in it restore when the content is re-encoded in a request.
     */
    @Synchronized fun decode(placeholder: String, origin: String, expectedGeneration: String, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): Pair<EncodedValues.Decoded, String> {
        if (!Regex(HttpMasker.TOKEN_PATTERN).matches(placeholder)) throw PrivacyException("placeholder must be exactly one masked value")
        val raw = restore(placeholder, origin, expectedGeneration)
        val (decoded, masked) = masker.decodedView(origin, raw, terms, allow)
            ?: throw PrivacyException("This value does not decode to text (url, base64, base64url, hex, deflate, zlib, gzip, JWT)")
        if (masker.size != visibleAliasCount) { visibleAliasCount = masker.size; onChange() }
        return decoded to save(masked)
    }
    @Synchronized fun restore(message: String, origin: String, expectedGeneration: String): String {
        if (expectedGeneration != generation) throw PrivacyException("Privacy session changed; read the HTTP exchange again")
        return masker.restore(message, origin)
    }
    private fun save(text: String): String {
        if (text.length > 32_000_000) throw PrivacyException("Sanitized message exceeds the privacy memory limit")
        while (documents.size >= MAX_DOCUMENTS || documentCharacters + text.length > 32_000_000) {
            val oldest = documents.entries.first(); documentCharacters -= oldest.value.text.length; documents.remove(oldest.key)
        }
        val id = UUID.randomUUID().toString()
        documents[id] = Document(text, digest(text)); documentCharacters += text.length
        return id
    }
    /** Whole masked document, for local comparisons. */
    @Synchronized fun documentText(id: String): String = documents[id]?.text ?: throw PrivacyException("Document expired; prepare the HTTP exchange again")
    /** Placeholders of any origin restored, with the origins they belong to (see [HttpMasker.restoreAny]). */
    @Synchronized fun restoreAny(text: String): Pair<String, Set<String>> = masker.restoreAny(text)
    /** Origins with masked values, most recently used first. */
    @Synchronized fun knownOrigins(max: Int = 20): List<String> = masker.origins(max)
    /**
     * Text produced by Burp itself (a file of Burp's data, a tool result), masked for the client as data of [origin]: an
     * HTTP request or response keeps its structure; anything else is read like the body of a text response. Nothing is
     * saved as a document.
     */
    @Synchronized fun maskText(origin: String, text: String, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): String {
        if (text.isEmpty()) return text
        val first = text.substringBefore('\n').trimEnd('\r')
        val masked = when {
            first.startsWith("HTTP/") -> masker.maskPair("", text, origin, terms, allow).second
            REQUEST_START.matches(first) -> masker.maskPair(text, "", origin, terms, allow).first
            else -> masker.maskPair("", TEXT_HEAD + text, origin, terms, allow).second.removePrefix(TEXT_HEAD)
        }
        if (masker.size != visibleAliasCount) { visibleAliasCount = masker.size; onChange() }
        return masked
    }
    /** Names as the client may see them: known values of [origin] inside them are masked (see [HttpMasker.maskNames]). */
    @Synchronized fun maskedNames(names: List<String>, origin: String, terms: List<String>, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<String> {
        val result = masker.maskNames(origin, names, terms, allow)
        if (masker.size != visibleAliasCount) { visibleAliasCount = masker.size; onChange() }
        return result
    }
    /** True when [value] is a masked value of [origin]: it must never be shown in clear (for example as a parameter name). */
    @Synchronized fun isMaskedValue(value: String, origin: String) = masker.isKnown(origin, value)
    @Synchronized fun read(id: String, offset: Int, length: Int): PrivatePage {
        val document = documents[id] ?: throw PrivacyException("Document expired; prepare the HTTP exchange again")
        val text = document.text
        if (offset !in 0..text.length || length !in 2..16000) throw PrivacyException("Invalid document offset or length (2–16000)")
        if (offset in 1 until text.length && text[offset].isLowSurrogate() && text[offset - 1].isHighSurrogate()) throw PrivacyException("Offset splits a Unicode character")
        var end = minOf(text.length, offset + length)
        if (end < text.length && text[end].isLowSurrogate() && text[end - 1].isHighSurrogate()) end--
        return PrivatePage(id, offset, end, text.length, end < text.length, document.digest, text.substring(offset, end))
    }
    companion object {
        val PLUGIN_ID = Regex("[a-z][a-z0-9-]{1,39}")
        const val MAX_PLUGIN_DATA = 4_000_000
        /** Masked documents kept for reading and comparing (two per exchange; also bounded by total size). */
        const val MAX_DOCUMENTS = 40
        fun fromState(state: State, fallbackKey: PrivacyKey? = null): PrivacySession {
            require(UUID.fromString(state.generation).toString() == state.generation)
            require(state.references.size <= 2000 && state.documents.size <= MAX_DOCUMENTS)
            require(state.previewOriginal.length <= 400002 && state.previewMasked.length <= 400002)
            state.references.forEach { (id, ref) ->
                require(UUID.fromString(id).toString() == id && ref.generation == state.generation)
                require(ref.historyId >= 0 && origin(ref.origin) == ref.origin)
                require(ref.source in setOf("proxy", "organizer", "repeater", "intruder", "scanner", "extensions", "selected", "issue", "sitemap", "batch", "websocket"))
            }
            require(state.documents.values.sumOf { it.text.length.toLong() } <= 32_000_000)
            require(state.notes.size <= 2000 && state.notes.values.all { it.masked.length <= 10_000 && it.digest.matches(Regex("[0-9a-f]{64}")) })
            state.documents.forEach { (id, doc) -> require(UUID.fromString(id).toString() == id && digest(doc.text) == doc.digest) }
            require(state.plugins.size <= 20 && state.plugins.all { (id, value) -> PLUGIN_ID.matches(id) && value.length <= MAX_PLUGIN_DATA })
            val restored = HttpMasker.fromState(state.masker, fallbackKey)
            return PrivacySession(restored.key).apply {
                masker = restored; visibleAliasCount = masker.size
                generation = state.generation; references.putAll(state.references); documents.putAll(state.documents); notes.putAll(state.notes); pluginData.putAll(state.plugins)
                documentCharacters = documents.values.sumOf { it.text.length }
                preview = state.previewOriginal to state.previewMasked
            }
        }
        private val REQUEST_LINE = Regex("\\S+ (.*) HTTP/\\S+")
        private val REQUEST_START = Regex("[A-Za-z]{1,20} \\S+ HTTP/[0-9.]+")
        /** Free text is masked as the body of a plain-text response (the head is removed again). */
        private const val TEXT_HEAD = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
        fun digest(text: String): String = MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
        fun origin(url: String): String {
            val uri = URI(url)
            if (uri.scheme !in setOf("http", "https") || uri.host == null || uri.rawUserInfo != null) throw PrivacyException("Unsupported HTTP origin")
            return "${uri.scheme}://${uri.host.lowercase()}:${if (uri.port < 0) if (uri.scheme == "https") 443 else 80 else uri.port}"
        }
        /** Keep readable response headers even when its body cannot be inspected safely. */
        private fun responseRepresentation(message: String): Pair<String, String?> {
            if (message.isEmpty()) return "" to null
            val reason = try { checkSupported(message); return message to null } catch (e: PrivacyException) {
                when (e.message) {
                    "This content type is not supported by selective privacy mode" -> "unsupported_content_type"
                    "Compressed or transfer-encoded messages are not supported by selective privacy mode" -> "encoded_body"
                    "Binary or undecodable message blocked by selective privacy mode" -> "binary_or_undecodable_body"
                    else -> throw e
                }
            }
            val separator = Regex("\\r?\\n\\r?\\n").find(message) ?: throw PrivacyException("HTTP message has no header/body separator")
            val headers = message.substring(0, separator.range.first)
            val validationHeaders = headers.lineSequence().filterNot {
                it.substringBefore(':').lowercase() in setOf("content-type", "content-encoding", "transfer-encoding")
            }.joinToString("\r\n")
            checkSupported(validationHeaders + "\r\n\r\n")
            return (headers + "\r\n\r\n[MCP: RESPONSE BODY OMITTED; " + reason + "; original retained in Burp]") to reason
        }
        fun checkSupported(message: String) {
            if (message.length > HttpMasker.MAX_MESSAGE) throw PrivacyException("HTTP message exceeds the privacy memory limit")
            val separator = Regex("\\r?\\n\\r?\\n").find(message) ?: throw PrivacyException("HTTP message has no header/body separator")
            val headers = message.substring(0, separator.range.first)
            if (Regex("(?im)^Content-Encoding:[ \\t]*(?!identity[ \\t]*\\r?$)\\S").containsMatchIn(headers) ||
                Regex("(?im)^Transfer-Encoding:").containsMatchIn(headers)) throw PrivacyException("Compressed or transfer-encoded messages are not supported by selective privacy mode")
            val type = Regex("(?im)^Content-Type:[ \\t]*([^;\\r\\n]+)").find(headers)?.groupValues?.get(1)?.trim()?.lowercase()
            if (type != null && !type.startsWith("text/") && type !in setOf("application/json", "application/x-www-form-urlencoded", "application/javascript", "application/xml", "application/graphql", "multipart/form-data") && !type.endsWith("+json") && !type.endsWith("+xml"))
                throw PrivacyException("This content type is not supported by selective privacy mode")
            if (message.any { it == '\uFFFD' || it < ' ' && it !in "\r\n\t" }) throw PrivacyException("Binary or undecodable message blocked by selective privacy mode")
        }
    }
}
