package net.portswigger.mcp.privacy

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.util.Base64
import java.util.UUID

class PrivacyException(message: String) : IllegalArgumentException(message)

/**
 * Selective, reversible text masking. Unknown prose is not classified automatically.
 * Placeholders are derived from [key]: the same value on the same origin always gets the same placeholder,
 * so restoring the key after a lost mapping reproduces the placeholders a client already knows.
 * [legacyNamespace] identifies counter-based placeholders inherited from a legacy counter-format project state: they keep restoring.
 */
class HttpMasker(val key: PrivacyKey = PrivacyKey.random(), private val legacyNamespace: String? = null,
    private val maxValues: Int = MAX_VALUES, private val maxCharacters: Long = MAX_CHARACTERS) {
    /**
     * [token] is the placeholder shown now (short form). [aliases] are older placeholders of the same value that a client
     * may still hold (legacy counters, the legacy long form with an older category label): they keep restoring.
     */
    @Serializable data class Value(val origin: String, val original: String, val token: String, val derived: Boolean, val aliases: List<String> = emptyList())
    /** [idKey]: normalized name of the id-like field the value belongs to (see [idKey]), when detected by field name. */
    private data class Hit(val start: Int, val end: Int, val kind: String, val idKey: String? = null)
    /**
     * Auto-increment identifiers. Numbers of up to 9 digits seen in responses under an id-like field name (`id`, `userId`,
     * `order_id`) are remembered per field; once three distinct values look sequential (all below one million, or within
     * 10% of each other) the field's numeric values stay readable, so the client can reason about enumeration.
     * Learned from responses only: a client cannot make a field readable by writing numbers itself.
     */
    @Volatile var revealSequentialIds = true
    private val idValues = HashMap<String, java.util.TreeSet<Long>>()
    private fun sequential(idKey: String): Boolean {
        val seen = idValues[idKey] ?: return false
        if (seen.size < 3) return false
        val low = seen.first(); val high = seen.last()
        return high < 1_000_000 || high - low <= high / 10
    }
    /** Field names whose numeric values are identifiers readable by the client now. Local diagnostics only. */
    fun sequentialIdFields(): List<String> = synchronized(idValues) { idValues.keys.filter(::sequential).sorted() }

    /** Clear text of requests the client sent to an origin (most recent last, bounded): what it wrote itself is not a guess later. */
    private val clientTexts = ArrayDeque<Pair<String, String>>()
    @Synchronized fun rememberClientText(origin: String, clientText: String) {
        val clear = TOKEN.replace(clientText, " ").take(20_000)
        if (clear.isBlank() || clientTexts.any { it.first == origin && it.second == clear }) return
        clientTexts.addLast(origin to clear)
        while (clientTexts.size > 100) clientTexts.removeFirst()
    }
    /**
     * Masked values of [origin], and sensitive terms, that [clientText] spells out in clear. Placeholders are
     * deterministic, so the result of such a send confirms a guess: the client's own text stays readable where a
     * placeholder used to be (or comes back as the placeholder it already holds). The caller asks the user first.
     * Not reported: numbers of up to 9 digits, and values the client already wrote in an earlier request to this origin
     * (its own test data read back later); hosts and sensitive terms are always reported. Nothing is registered.
     */
    @Synchronized fun writtenInClear(origin: String, clientText: String, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<String> {
        if (clientText.length > MAX_MESSAGE) return emptyList()
        val clear = TOKEN.replace(clientText, " ")
        val written = terms.filter { clear.contains(it, ignoreCase = true) }
        val seen = LinkedHashSet<String>()
        pinned = HashSet()
        try { masking(origin, terms, allow, emptySet(), seen = seen)(clientText) } catch (_: PrivacyException) { } finally { pinned = null }
        val own = clientTexts.filter { it.first == origin }.map { it.second }
        return (written + seen.filter { v ->
            !(v.length <= 9 && v.all(Char::isDigit)) && written.none { v.contains(it, ignoreCase = true) } &&
                (category(v) == "HOST" || own.none { it.contains(v) })
        }).distinct().take(20)
    }
    private class Node { val children = HashMap<Char, Node>(); var token: String? = null; var raw: String? = null; var common = false }
    private data class Parts(val id: String, val label: String, val hex: String, val long: Boolean)
    data class LocalMapping(val placeholder: String, val category: String, val origin: String, val original: String)
    @Synchronized fun localMappings(): List<LocalMapping> = values.values.map {
        LocalMapping(it.token, parts(it.token)?.label.orEmpty(), it.origin, it.original)
    }
    private fun parts(token: String): Parts? {
        val m = TOKEN.matchEntire(token) ?: return null
        val long = m.groupValues[1].isNotEmpty()
        return Parts(if (long) m.groupValues[1] else m.groupValues[2], m.groupValues[3], m.groupValues[4], long)
    }
    /** Deterministic placeholder of the current key, in either form. */
    private fun ours(p: Parts) = p.hex.length >= 12 && if (p.long) p.id == key.id else p.id == key.id.take(8)
    /** Placeholders of the same value compare equal in either form; the label is compared too. */
    private fun canonical(token: String): String = parts(token)?.takeIf(::ours)?.let { "${it.label}_${it.hex.take(12)}" } ?: token
    /** [namespace] is the key ID; [key] is null only in states saved in the legacy counter format (then [namespace] was random). */
    @Serializable data class State(val namespace: String, val values: List<Value>, val key: String? = null, val legacyNamespace: String? = null)
    @Synchronized fun snapshot() = State(key.id, values.values.toList(), key.hex(), legacyNamespace)
    private val values = LinkedHashMap<Pair<String, String>, Value>()
    /** Keyed by [reverseKey]: a deterministic placeholder is identified by key ID and HMAC, not by its category label. */
    private val reverse = HashMap<String, Value>()
    private fun reverseKey(token: String): String {
        val p = parts(token) ?: return token
        return if (ours(p)) "K_" + p.hex.take(12) else token
    }
    private val lastUse = HashMap<Pair<String, String>, Long>()
    private var clock = 0L
    /** Values used by the operation in progress: never evicted while it runs. */
    private var pinned: HashSet<Pair<String, String>>? = null
    private var storedCharacters = 0L
    val size: Int get() = values.size
    /** Entries dropped to stay within limits since this map was loaded. Their placeholders come back unchanged when the value is read again. */
    @Volatile var evicted = 0L; private set

    private fun touch(id: Pair<String, String>) { lastUse[id] = ++clock; pinned?.add(id) }

    private fun register(origin: String, raw: String, derived: Boolean = false): String {
        if (raw.isEmpty()) return raw
        if (raw.contains(PREFIX)) throw PrivacyException("Reserved placeholder in target message")
        val id = origin to raw
        values[id]?.let { touch(id); return it.token }
        if (raw.length > MAX_VALUE) throw PrivacyException("Privacy map resource limit reached; start a new privacy session locally")
        ensureRoom(raw.length)
        val token = key.token(origin, raw, category(raw))
        // 64-bit identifiers: a collision is practically impossible, but never alias two originals.
        if (reverse.containsKey(reverseKey(token))) throw PrivacyException("Privacy placeholder collision; rotate the placeholder key locally")
        val value = Value(origin, raw, token, derived)
        values[id] = value; reverse[reverseKey(token)] = value; storedCharacters += raw.length
        touch(id)
        return token
    }

    /**
     * Keeps the map bounded without blocking the work: least recently used entries are dropped (encoded variants first,
     * legacy counter placeholders last). Placeholders are deterministic, so a dropped value gets the same placeholder when it
     * is read again; until then, restoring its placeholder asks the client to read the exchange again.
     */
    private fun ensureRoom(incoming: Int) {
        if (values.size < maxValues && storedCharacters + incoming <= maxCharacters) return
        val targetValues = maxValues * 9 / 10
        val targetCharacters = maxCharacters * 9 / 10
        val active = pinned.orEmpty()
        val candidates = values.entries.filter { it.key !in active }.sortedWith(compareBy(
            { if (it.value.derived) 0 else if (legacyNamespace != null && it.value.aliases.any { a -> a.startsWith(LEGACY_PREFIX + legacyNamespace + "_") }) 2 else 1 },
            { lastUse[it.key] ?: 0L })).map { it.key }
        for (id in candidates) {
            if (values.size <= targetValues && storedCharacters + incoming <= targetCharacters) break
            val value = values.remove(id) ?: continue
            (listOf(value.token) + value.aliases).forEach { reverse.remove(reverseKey(it)) }
            lastUse.remove(id); storedCharacters -= value.original.length; evicted++
        }
        if (values.size >= maxValues || storedCharacters + incoming > maxCharacters)
            throw PrivacyException("Privacy map resource limit reached; start a new privacy session locally")
    }

    private fun discover(origin: String, text: String, terms: List<String>, allow: PrivacyAllowlist, known: Set<String>) {
        hits(text, allow, terms, known).filter { it.kind != ALLOW }.forEach { hit ->
            val raw = text.substring(hit.start, hit.end)
            register(origin, raw)
            // An encoded value is masked whole, and what it hides is registered too, so it stays masked where it appears in clear.
            if (raw.length >= 24) discoverDecoded(origin, raw, terms, allow, 0)
            // Register decoded forms too; the exact spelling still gets its own reversible token.
            runCatching { Json.decodeFromString<String>("\"$raw\"") }.getOrNull()?.let {
                if (it != raw && it.isNotEmpty()) register(origin, it)
            }
            // Character references and JavaScript escapes: 'Anna\x20Bianchi' is also masked where it is written `Anna Bianchi`.
            if (raw.contains("&") || raw.contains("\\")) unescaped(raw).let { if (it != raw && it.isNotEmpty() && !it.contains(PREFIX)) register(origin, it) }
            var decoded = raw
            repeat(2) {
                val next = runCatching { URLDecoder.decode(decoded, UTF_8) }.getOrDefault(decoded)
                if (next != decoded && next.isNotEmpty()) register(origin, next)
                decoded = next
            }
        }
        terms.forEach { register(origin, it) }
    }

    private fun discoverDecoded(origin: String, raw: String, terms: List<String>, allow: PrivacyAllowlist, depth: Int) {
        if (depth > 2) return
        val decoded = EncodedValues.decode(raw) ?: return
        decodedHits(decoded.text, decoded.kind, allow, terms).filter { it.kind != ALLOW }.forEach { hit ->
            val inner = decoded.text.substring(hit.start, hit.end)
            if (inner.isEmpty() || inner.contains(PREFIX) || inner.length > MAX_VALUE) return@forEach
            register(origin, inner)
            if (inner.length >= 24) discoverDecoded(origin, inner, terms, allow, depth + 1)
        }
    }

    /**
     * Inside decoded content every XML text node and attribute value, JSON string, form value or text field is data
     * unless it is a protocol literal (timestamps, small numbers, algorithm names, public schema URIs) or a common
     * lowercase word: the structure (element, attribute and claim names) stays readable for testing.
     */
    private fun decodedHits(text: String, kind: String, allow: PrivacyAllowlist, terms: List<String>): List<Hit> {
        val out = ArrayList<Hit>()
        fun candidate(from: Int, to: Int) {
            var s = from; var e = to
            while (s < e && text[s].isWhitespace()) s++
            while (e > s && text[e - 1].isWhitespace()) e--
            if (e <= s) return
            val v = text.substring(s, e)
            out += Hit(s, e, when {
                terms.any(v::contains) -> "VALUE"
                safeLiteral(v) || stopword(v) || v == v.lowercase() && commonWord(v) || !allow.isEmpty && allow.allowsValue(v) -> ALLOW
                else -> "VALUE"
            })
        }
        when (kind) {
            "xml" -> {
                XML_TEXT.findAll(text).forEach { m -> m.groups[1]!!.range.let { candidate(it.first, it.last + 1) } }
                XML_ATTR.findAll(text).forEach { m -> (m.groups[1] ?: m.groups[2])?.range?.let { candidate(it.first, it.last + 1) } }
            }
            "json", "jwt" -> jsonStrings(text, ::candidate)
            "form" -> FORM_VALUE.findAll(text).forEach { m -> m.groups[1]?.range?.let { candidate(it.first, it.last + 1) } }
            else -> TEXT_PART.findAll(text).forEach { candidate(it.range.first, it.range.last + 1) }
        }
        // Typed detectors (e-mail, IP, token, card, host…) always apply; key-based ones (Name="…") yield to protocol literals.
        val literals = out.filter { it.kind == ALLOW }
        return hits(text, allow, terms).filter { h -> h.kind !in setOf("VALUE", "SECRET") || literals.none { it.start <= h.start && h.end <= it.end } } + out
    }

    /** Decoded content of an encoded value, masked (values inside are registered, so placeholders restore on send). */
    @Synchronized fun decodedView(origin: String, raw: String, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): Pair<EncodedValues.Decoded, String>? {
        checkTerms(terms)
        val decoded = EncodedValues.decode(raw) ?: return null
        pinned = HashSet()
        try {
            discoverDecoded(origin, raw, terms, allow, 0)
            return decoded to masking(origin, terms, allow, emptySet()) { decodedHits(it, decoded.kind, allow, terms) }(decoded.text)
        } finally { pinned = null }
    }

    @Synchronized fun isKnown(origin: String, value: String) = values.containsKey(origin to value)

    /**
     * Free text written in Burp (an Organizer or Proxy note), masked for the client: the usual detectors, plus every word
     * equal to a known value of [origin] whatever its length (short and numeric IDs are not propagated in HTTP text).
     */
    @Synchronized fun maskText(origin: String, text: String, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): String {
        checkTerms(terms)
        if (text.length > 100_000) throw PrivacyException("Text exceeds the privacy limit")
        if (text.contains(PREFIX)) throw PrivacyException("Text contains reserved placeholder syntax; read it in Burp")
        pinned = HashSet()
        try {
            discover(origin, text, terms, allow, emptySet())
            return masking(origin, terms, allow, emptySet()) { t ->
                hits(t, allow, terms) + NOTE_WORD.findAll(t).filter { w ->
                    values.containsKey(origin to w.value) && !stopword(w.value) && !allowed(w.value, allow, terms)
                }.map { Hit(it.range.first, it.range.last + 1, "VALUE") }.toList()
            }(text)
        } finally { pinned = null }
    }

    /** Placeholder for one authority of [origin] (as it appears in that origin's documents), or the value itself when allowlisted. */
    @Synchronized fun maskAuthority(authority: String, origin: String, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): String {
        if (authority.isEmpty()) return authority
        if (allowed(authority, allow, terms)) return authority
        return register(origin, authority)
    }

    /**
     * Names (parameter names, labels) as the client may see them: known values of [origin] inside them are masked
     * (`_com_acme_portlet_Login_formDate` when the portlet ID is a masked value). Nothing new is detected or learned.
     */
    @Synchronized fun maskNames(origin: String, names: List<String>, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<String> {
        checkTerms(terms)
        pinned = HashSet()
        try {
            terms.forEach { register(origin, it) }
            val mask = masking(origin, terms, allow, emptySet()) { emptyList() }
            return names.map { name -> if (name.contains(PREFIX)) "?" else runCatching { mask(name) }.getOrNull() ?: runCatching { register(origin, name) }.getOrDefault("?") }
        } finally { pinned = null }
    }

    /**
     * Values the client itself wrote in clear in a request it sent (masked text, placeholders excluded). They are
     * already known to the client, so the resulting exchange shows them verbatim instead of masking them again.
     * Comparing placeholders would reveal the same equalities, so this discloses nothing new.
     */
    @Synchronized fun clientValues(clientText: String, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): Set<String> =
        hits(clientText, allow, terms).asSequence().filter { it.kind != ALLOW }.map { clientText.substring(it.start, it.end) }
            .filter { it.isNotEmpty() && !it.contains(PREFIX) && !it.contains("[MCP:") && terms.none(it::contains) }.toSet()

    @Synchronized fun maskPair(request: String, response: String, origin: String, terms: List<String> = emptyList(), allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY,
        known: Set<String> = emptySet()): Pair<String, String> {
        pinned = HashSet()
        try { return maskPairPinned(request, response, origin, terms, allow, known) } finally { pinned = null }
    }

    /**
     * Masked request lines (`METHOD path HTTP/x`) for listing rows, exactly as the documents of these exchanges would show
     * them: each whole exchange is discovered first, so a value found only in a response is masked in the path too.
     * A null entry means the exchange could not be processed safely (the row then shows no path).
     */
    @Synchronized fun maskRequestLines(origin: String, exchanges: List<Pair<String, String>>, terms: List<String> = emptyList(),
        allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<String?> {
        checkTerms(terms)
        pinned = HashSet()
        try {
            val lines = exchanges.map { (request, response) ->
                runCatching {
                    checkMessage(request); checkMessage(response)
                    discover(origin, request, terms, allow, emptySet()); discover(origin, response, terms, allow, emptySet())
                    request.substringBefore('\n').trimEnd('\r')
                }.getOrNull()
            }
            val mask = masking(origin, terms, allow, emptySet())
            return lines.map { line -> line?.let { runCatching { mask("$it\r\n\r\n").substringBefore('\r') }.getOrNull() } }
        } finally { pinned = null }
    }

    /**
     * Masked request and response of each exchange, as their documents would show them, for searching masked content.
     * Discovery covers every exchange of the batch before any is masked. Null entries could not be processed safely.
     */
    @Synchronized fun maskExchanges(origin: String, exchanges: List<Pair<String, String>?>, terms: List<String> = emptyList(),
        allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY): List<Pair<String, String>?> {
        checkTerms(terms)
        pinned = HashSet()
        try {
            val usable = exchanges.map { pair ->
                pair != null && runCatching {
                    checkMessage(pair.first); checkMessage(pair.second)
                    discover(origin, pair.first, terms, allow, emptySet()); discover(origin, pair.second, terms, allow, emptySet())
                }.isSuccess
            }
            val mask = masking(origin, terms, allow, emptySet())
            return exchanges.mapIndexed { i, pair -> if (pair == null || !usable[i]) null else runCatching { mask(pair.first) to mask(pair.second) }.getOrNull() }
        } finally { pinned = null }
    }

    private fun checkMessage(message: String) {
        if (message.length > MAX_MESSAGE) throw PrivacyException("HTTP message exceeds the privacy memory limit")
        if (message.contains(PREFIX)) throw PrivacyException("Reserved placeholder in target message")
    }
    private fun checkTerms(terms: List<String>) {
        if (terms.any { it.length !in 3..200 } || terms.size > 200) throw PrivacyException("Extra sensitive terms must contain 3–200 characters (maximum 200 terms)")
    }

    private fun maskPairPinned(request: String, response: String, origin: String, terms: List<String>, allow: PrivacyAllowlist, known: Set<String>): Pair<String, String> {
        checkMessage(request); checkMessage(response); checkTerms(terms)
        // Discover the complete pair first, including secrets identified only in its response.
        discover(origin, request, terms, allow, known); discover(origin, response, terms, allow, known)
        val mask = masking(origin, terms, allow, known)
        return mask(request) to mask(response)
    }

    /** Builds the propagation index of [origin]'s known values once; the returned function masks one message. */
    private fun masking(origin: String, terms: List<String>, allow: PrivacyAllowlist, known: Set<String>,
        /** Dry run: collects the registered values the text contains, registers nothing; the returned text is not meant to be used. */
        seen: MutableSet<String>? = null, direct: ((String) -> List<Hit>)? = null): (String) -> String {
        val termSet = terms.toHashSet()
        // Known values propagate to free text, also URL/Base64-encoded. Encoded variants are not stored up front:
        // their placeholders are deterministic, so they are registered only when they actually occur.
        // Values registered before an allowlist change keep their placeholder (restore still works) but are no longer propagated.
        val trie = Node()
        fun add(raw: String, token: String) {
            var node = trie
            raw.forEach { node = node.children.getOrPut(it) { Node() } }
            if (node.token == null) { node.token = token; node.raw = raw; node.common = raw !in termSet && commonWord(raw) }
        }
        // Common words (HTTP/HTML/JSON vocabulary) are never propagated, even if an older version registered them.
        values.values.filter { it.origin == origin && !allowed(it.original, allow, terms) && it.original !in known && (it.original in termSet || !stopword(it.original)) }.toList().forEach { value ->
            val raw = value.original
            if (raw.length >= 4 && !raw.all(Char::isDigit)) add(raw, value.token)
            if (!value.derived && raw.length in 4..4096) {
                val variants = ArrayList<String>(4)
                val encoded = URLEncoder.encode(raw, UTF_8).replace("+", "%20")
                if (encoded != raw) { variants += encoded; variants += URLEncoder.encode(encoded, UTF_8).replace("+", "%20") }
                variants += Base64.getEncoder().encodeToString(raw.toByteArray(UTF_8))
                variants += Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray(UTF_8))
                // Only marks the end of a variant: the placeholder is computed when the variant actually occurs.
                variants.filter { it != raw && !it.contains(PREFIX) && it.length <= 65536 }.forEach { add(it, "") }
            }
        }
        fun mask(text: String): String {
            // Precise field spans also hide short/numeric IDs without changing HTTP framing/status metadata.
            val all = direct?.invoke(text) ?: hits(text, allow, terms, known)
            // Allowlisted spans stay verbatim: known values are not propagated into them.
            val kept = java.util.BitSet(text.length)
            all.filter { it.kind == ALLOW }.forEach { kept.set(it.start, it.end) }
            // HTTP syntax (header names, method, status line, multipart delimiters/part headers): only sensitive terms enter it.
            val syntax = structure(text)
            // JSON object keys and parameter names are field names: identifiers and plain words are not propagated into them
            // (`appian_environment` stays readable even if `appian` is a masked value).
            val keys = jsonKeys(text)
            KEY_VALUE.findAll(text).forEach { m -> m.groups[1]!!.range.let { keys.set(it.first, it.last + 1) } }
            // In code (scripts, stylesheets, HTML tags) dictionary words and identifiers made of them (`function`, `links`,
            // `getElementById`) are code, not data: registered values equal to them are not propagated there.
            val code = codeZones(text)
            // Known values written with escapes ('Anna\x20Bianchi', host&#x2e;tld, or a value between \x3d and \x26) are matched
            // on the decoded view, under the same rules as below, and masked as spans of the message.
            val escaped = ArrayList<Hit>()
            val view = if (seen == null && direct == null && text.length <= MAX_UNESCAPE) unescape(text) else null
            if (view != null) {
                val v = view.text; var i = 0
                while (i < v.length) {
                    if (TOKEN.matchesAt(v, i)) { i += TOKEN.matchAt(v, i)!!.value.length; continue }
                    var node = trie; var j = i; var best: Node? = null; var bestEnd = i
                    while (j < v.length) {
                        node = node.children[v[j]] ?: break; j++
                        if (node.token != null && wordBounded(v, i, j, node.raw!!)) { best = node; bestEnd = j }
                    }
                    val raw = best?.raw
                    if (raw == null) { i++; continue }
                    val start = view.starts[i]; val end = view.starts[bestEnd]
                    // Only what decoding revealed: an escape inside the value or right next to it. The rest is matched below.
                    val revealed = end - start != bestEnd - i || i > 0 && start - view.starts[i - 1] > 1 || bestEnd < v.length && view.starts[bestEnd + 1] - end > 1
                    val inside = { bits: java.util.BitSet -> bits.nextSetBit(start).let { it in 0 until end } }
                    val term = raw in termSet
                    if (revealed && !inside(kept) && (term || !inside(syntax)) && (term || !inside(keys) || !IDENTIFIER.matches(raw) && !raw.all(Char::isLetter)) &&
                        (!best!!.common || !inside(code))) escaped += Hit(start, end, ESCAPED)
                    i = bestEnd
                }
            }
            // Overlapping spans are masked as one: the tail of the later one never stays readable.
            val direct = ArrayList<Hit>()
            (all.filter { it.kind != ALLOW } + escaped).sortedWith(compareBy<Hit> { it.start }.thenByDescending { it.end }).forEach { hit ->
                val last = direct.lastOrNull()
                if (last != null && hit.start < last.end) { if (hit.end > last.end) direct[direct.size - 1] = last.copy(end = hit.end) } else direct += hit
            }
            val prepared = StringBuilder(); val keptOut = java.util.BitSet(); val syntaxOut = java.util.BitSet(); val keyOut = java.util.BitSet()
            val codeOut = java.util.BitSet(); var end = 0
            fun copy(from: Int, to: Int) {
                if (kept.isEmpty && syntax.isEmpty && keys.isEmpty && code.isEmpty) { prepared.append(text, from, to); return }
                for (k in from until to) {
                    if (kept[k]) keptOut.set(prepared.length)
                    if (syntax[k]) syntaxOut.set(prepared.length)
                    if (keys[k]) keyOut.set(prepared.length)
                    if (code[k]) codeOut.set(prepared.length)
                    prepared.append(text[k])
                }
            }
            for (hit in direct) {
                if (hit.start < end) continue
                copy(end, hit.start)
                val raw = text.substring(hit.start, hit.end)
                if (seen == null) prepared.append(register(origin, raw, derived = hit.kind == ESCAPED))
                else { if (values.containsKey(origin to raw)) seen += raw; prepared.append(key.token(origin, raw, category(raw))) }
                end = hit.end
            }
            copy(end, text.length)
            val source = prepared.toString(); val out = StringBuilder(); var i = 0
            while (i < source.length) {
                if (keptOut[i]) { out.append(source[i]); i++; continue }
                val placeholder = TOKEN.matchAt(source, i)
                if (placeholder != null) { out.append(placeholder.value); i += placeholder.value.length; continue }
                var node = trie; var j = i; var match: Node? = null; var tokenEnd = i
                var inSyntax = false; var inKey = false; var inCode = false
                while (j < source.length && !keptOut[j]) {
                    if (syntaxOut[j]) inSyntax = true
                    if (keyOut[j]) inKey = true
                    if (codeOut[j]) inCode = true
                    node = node.children[source[j]] ?: break; j++
                    val raw = node.raw
                    if (node.token != null && (!inSyntax || raw in termSet) && (!inKey || raw in termSet || !IDENTIFIER.matches(raw!!) && !raw.all(Char::isLetter)) &&
                        (!inCode || !node.common) &&
                        wordBounded(source, i, j, raw!!)) { match = node; tokenEnd = j }
                }
                if (match != null) {
                    // Registers (or refreshes) the value so the returned placeholder always restores.
                    val raw = match.raw!!
                    if (seen != null) { seen += raw; out.append(source, i, tokenEnd); i = tokenEnd; continue }
                    val token = register(origin, raw, derived = values[origin to raw]?.derived ?: true)
                    out.append(token); i = tokenEnd
                } else { out.append(source[i]); i++ }
            }
            return out.toString()
        }
        return ::mask
    }

    @Synchronized fun restore(text: String, origin: String): String {
        if (text.length > MAX_MESSAGE) throw PrivacyException("HTTP message exceeds the privacy memory limit")
        val stripped = TOKEN.replace(text, "")
        if (stripped.contains(PREFIX)) throw PrivacyException("Unknown or altered privacy placeholder")
        return TOKEN.replace(text) { match ->
            // Short and long forms of a placeholder name the same value; a value saved before a category change
            // (for example a file name once labelled HOST) answers to its old label too.
            val p = parts(match.value)!!
            val wanted = canonical(match.value)
            val value = reverse[reverseKey(match.value)]?.takeIf { v ->
                val current = category(v.original)
                // Encoded values are labelled ENCODED and random tokens TOKEN; legacy placeholders of those values said VALUE.
                p.label == current || p.label == "VALUE" && current in setOf(ENCODED, "TOKEN") || (listOf(v.token) + v.aliases).any { canonical(it) == wanted }
            } ?: throw PrivacyException(
                if (!ours(p) && p.id != legacyNamespace) "Privacy placeholder was made with another placeholder key; restore that key locally or read the exchange again"
                else "Unknown or expired privacy placeholder")
            if (value.origin != origin) throw PrivacyException("Privacy placeholder belongs to another origin")
            value.original
        }
    }

    /**
     * Restores placeholders of any origin, for text that is not bound to one target (arguments of Burp's own tools).
     * Returns the text and the origins its placeholders belong to; unknown placeholders fail as in [restore].
     */
    @Synchronized fun restoreAny(text: String): Pair<String, Set<String>> {
        if (text.length > MAX_MESSAGE) throw PrivacyException("Text exceeds the privacy memory limit")
        if (TOKEN.replace(text, "").contains(PREFIX)) throw PrivacyException("Unknown or altered privacy placeholder")
        val origins = LinkedHashSet<String>()
        val restored = TOKEN.replace(text) { match ->
            val p = parts(match.value)!!
            val wanted = canonical(match.value)
            val value = reverse[reverseKey(match.value)]?.takeIf { v ->
                val current = category(v.original)
                p.label == current || p.label == "VALUE" && current in setOf(ENCODED, "TOKEN") || (listOf(v.token) + v.aliases).any { canonical(it) == wanted }
            } ?: throw PrivacyException(if (!ours(p) && p.id != legacyNamespace) "Privacy placeholder was made with another placeholder key"
                else "Unknown or expired privacy placeholder: read the item that contains it again")
            origins += value.origin
            value.original
        }
        return restored to origins
    }

    /** Origins with masked values, most recently used first (at most [max]). */
    @Synchronized fun origins(max: Int = 20): List<String> =
        values.entries.sortedByDescending { lastUse[it.key] ?: 0L }.map { it.value.origin }.distinct().take(max)

    private fun allowed(value: String, allow: PrivacyAllowlist, terms: List<String>) =
        !allow.isEmpty && allow.allowsValue(value) && terms.none(value::contains)

    /**
     * Detected spans. Allowlisted spans, values the client wrote itself ([known]) and common words get kind [ALLOW];
     * extra sensitive terms always win. Spans inside HTTP syntax (see [structure]) are not data and are dropped.
     */
    private fun hits(text: String, allow: PrivacyAllowlist = PrivacyAllowlist.EMPTY, terms: List<String> = emptyList(), known: Set<String> = emptySet()): List<Hit> {
        val syntax = structure(text)
        return fieldHits(text, allow).filter { syntax.nextSetBit(it.start).let { s -> s < 0 || s >= it.end } }.map { hit ->
            val value = text.substring(hit.start, hit.end)
            when {
                terms.any(value::contains) -> if (hit.kind == ALLOW) hit.copy(kind = "VALUE") else hit
                hit.kind == ALLOW -> hit
                value in known || stopword(value) || !allow.isEmpty && allow.allowsValue(value) -> hit.copy(kind = ALLOW)
                else -> hit
            }
        }
    }

    /**
     * Positions that are HTTP syntax rather than data: request method and version, the status line, header names,
     * multipart delimiters and part headers (a part's filename stays data).
     */
    private fun structure(text: String): java.util.BitSet {
        val out = java.util.BitSet()
        val separator = SEPARATOR.find(text) ?: return out
        val headerEnd = separator.range.first
        val firstEnd = text.indexOf('\n').let { if (it < 0 || it > headerEnd) headerEnd else it }
        val first = text.substring(0, firstEnd).trimEnd('\r')
        if (first.startsWith("HTTP/")) out.set(0, first.length)
        else if (REQUEST_LINE.matches(first)) {
            out.set(0, first.indexOf(' '))
            out.set(first.lastIndexOf(' ') + 1, first.length)
        } else return out
        HEADER_NAME.findAll(text.substring(0, headerEnd)).forEach { out.set(it.range.first, it.range.last + 1) }
        val contentType = Regex("(?im)^Content-Type:[ \\t]*([^\\r\\n]+)").find(text.substring(0, headerEnd))?.groupValues?.get(1).orEmpty()
        if (!contentType.trim().lowercase().startsWith("multipart/")) return out
        val boundary = Regex("(?i)boundary=(\"?)([^\";\\r\\n]{1,200})\\1").find(contentType)?.groupValues?.get(2) ?: return out
        val delimiter = "--$boundary"
        var pos = separator.range.last + 1; var partHeaders = false
        while (pos < text.length) {
            val lineEnd = text.indexOf('\n', pos).let { if (it < 0) text.length else it }
            val contentEnd = if (lineEnd > pos && text[lineEnd - 1] == '\r') lineEnd - 1 else lineEnd
            val length = contentEnd - pos
            if ((length == delimiter.length || length == delimiter.length + 2) && text.startsWith(delimiter, pos) &&
                (length == delimiter.length || text.startsWith("--", pos + delimiter.length))) {
                out.set(pos, contentEnd); partHeaders = length == delimiter.length
            } else if (partHeaders) {
                if (length == 0) partHeaders = false
                else {
                    out.set(pos, contentEnd)
                    FILENAME.findAll(text.substring(pos, contentEnd)).forEach { m ->
                        val value = m.groups[1] ?: m.groups[2] ?: return@forEach
                        out.clear(pos + value.range.first, pos + value.range.last + 1)
                    }
                }
            }
            pos = lineEnd + 1
        }
        return out
    }

    /** Words (no digits) propagate only as whole words: `Mario` is masked in `Mario Rossi`, not inside `Marione`. */
    private fun wordBounded(text: String, start: Int, end: Int, raw: String): Boolean {
        if (raw.any(Char::isDigit) || !raw.any(Char::isLetter)) return true
        if (raw.first().isLetterOrDigit() && start > 0 && text[start - 1].isLetterOrDigit()) return false
        if (raw.last().isLetterOrDigit() && end < text.length && text[end].isLetterOrDigit()) return false
        return true
    }

    private fun fieldHits(text: String, allow: PrivacyAllowlist): List<Hit> {
        val out = ArrayList<Hit>()
        fun add(start: Int, end: Int, kind: String, idKey: String? = null) { if (end > start) out.add(Hit(start, end, kind, idKey)) }
        fun field(key: String, kind: String) = if (allow.allowsKey(key)) ALLOW else kind
        // Header parsing is separate from the body so arbitrary status lines remain readable.
        val separator = SEPARATOR.find(text)
        val headerEnd = separator?.range?.first ?: 0
        val html = HTML_TYPE.containsMatchIn(text.substring(0, headerEnd))
        // Scripts and stylesheets are code: `name=e`, `"id":"contents"` are identifiers, not data. Only credential keys count there.
        val code = CODE_TYPE.containsMatchIn(text.substring(0, headerEnd))
        fun dataKey(key: String, inBody: Boolean) = if (code && inBody) secret(key) else sensitive(key)
        val bodyStart = separator?.range?.last?.plus(1) ?: 0
        /**
         * Detectors that read a text on its own: [t] is the message, or a view of it with escapes decoded; [bodyAt] is
         * where its body starts; [put] receives spans of [t].
         */
        fun scan(t: String, bodyAt: Int, put: (Int, Int, String, String?) -> Unit) {
            // URL authorities are structural: do not depend on a public-suffix list.
            // Include user info and port; leave scheme, path, query and fragment readable.
            URL_AUTHORITY.findAll(t).forEach { match ->
                val authority = match.groups[1]!!
                // A host written as a regular expression (`https://shop\.example\.com/`) is one host, not its first label.
                var end = authority.range.last + 1
                if (t.startsWith("\\.", end)) {
                    // Any escape inside it counts (`\.`, and `.\p` as tools sometimes write it), but not `\/`, which ends the host.
                    fun escape(at: Int) = t[at] == '\\' && at + 1 < t.length && (t[at + 1].isLetterOrDigit() || t[at + 1] == '.')
                    while (end < t.length && (t[end].isLetterOrDigit() || t[end] in ".-:" || escape(end))) end += if (t[end] == '\\') 2 else 1
                }
                val host = t.substring(authority.range.first, end)
                // Standard namespaces/schemas (xmlns="http://www.w3.org/2000/svg") identify formats, not targets.
                if (!publicHost(host.replace("\\", ""))) put(authority.range.first, end, "HOST", null)
            }
            val body = t.substring(bodyAt)
            // Linear JSON string scanner, avoiding regex backtracking on long bodies.
            fun quotedEnd(start: Int): Int {
                var p = start + 1
                while (p < body.length) {
                    if (body[p] == '\\') p += 2 else if (body[p] == '"') return p else p++
                }
                return -1
            }
            var p = 0
            while (p < body.length) {
                if (body[p] != '"') { p++; continue }
                val end = quotedEnd(p); if (end < 0) break
                val keyRaw = body.substring(p, end + 1); var next = end + 1
                while (next < body.length && body[next].isWhitespace()) next++
                if (next < body.length && body[next] == ':' && keyRaw.length <= 256) {
                    val key = runCatching { Json.decodeFromString<String>(keyRaw) }.getOrDefault("")
                    next++; while (next < body.length && body[next].isWhitespace()) next++
                    if (dataKey(key, true) && next < body.length) {
                        if (body[next] == '"') {
                            val valueEnd = quotedEnd(next)
                            if (valueEnd >= 0) put(bodyAt + next + 1, bodyAt + valueEnd, field(key, "VALUE"), idKey(key))
                        } else if (body[next].isDigit() || body[next] == '-') {
                            var valueEnd = next + 1
                            while (valueEnd < body.length && body[valueEnd] in "0123456789.eE+-") valueEnd++
                            put(bodyAt + next, bodyAt + valueEnd, field(key, "VALUE"), idKey(key))
                        }
                    }
                }
                p = end + 1
            }
            // A value that is not data itself may carry parameters (href="/page?userId=…", url='/a?p_auth=…'): they are read too.
            fun pairs(s: String, offset: Int, depth: Int) {
                KEY_VALUE.findAll(s).forEach { m ->
                    val at = offset + m.range.first
                    val key = runCatching { URLDecoder.decode(m.groupValues[1], UTF_8) }.getOrDefault(m.groupValues[1])
                    // In HTML, name/id attributes of elements (<meta name="title">, <input name="q">, <div id="main">) are markup, not data.
                    if (html && key.lowercase() in setOf("name", "id") && insideTag(t, at)) return@forEach
                    val value = m.groups[2] ?: m.groups[3] ?: m.groups[4] ?: return@forEach
                    if (dataKey(key, at >= bodyAt && separator != null)) put(offset + value.range.first, offset + value.range.last + 1, field(key, "VALUE"), idKey(key))
                    else if (depth < 3 && value.value.indexOf('=') > 0) pairs(value.value, offset + value.range.first, depth + 1)
                }
            }
            pairs(t, 0, 0)
            listOf(EMAIL to "EMAIL", IPV4 to "IP", JWT to "TOKEN", DOMAIN to "HOST", PROVIDER_TOKEN to "TOKEN", IBAN to "IBAN").forEach { (pattern, kind) ->
                pattern.findAll(t).filter { kind != "HOST" || !publicHost(it.value) }.forEach { put(it.range.first, it.range.last + 1, kind, null) }
            }
            TAX_CODE.findAll(t).filter { taxCode(it.value) }.forEach { put(it.range.first, it.range.last + 1, "TAXID", null) }
            // Phone numbers have no checksum: in scripts and stylesheets a ten-digit number is far more often code than a phone.
            if (!code) listOf(PHONE_INTERNATIONAL, PHONE_MOBILE).forEach { pattern -> pattern.findAll(t).forEach { put(it.range.first, it.range.last + 1, "PHONE", null) } }
        }
        scan(text, bodyStart) { start, end, kind, idKey -> add(start, end, kind, idKey) }
        HEADER.findAll(text.substring(0, headerEnd)).forEach { m ->
            val name = m.groupValues[1].lowercase(); val value = m.groups[2] ?: return@forEach
            when {
                name == "host" || name == ":authority" -> add(value.range.first, value.range.last + 1, field(name, "HOST"))
                name == "cookie" || name == "set-cookie" -> COOKIE.findAll(value.value).forEach { cookie ->
                    val v = cookie.groups[2]!!
                    add(value.range.first + v.range.first, value.range.first + v.range.last + 1, field(cookie.groupValues[1].trim(), "COOKIE"))
                }
                name == "authorization" || name == "proxy-authorization" -> {
                    val scheme = Regex("^[A-Za-z]+[ \\t]+").find(value.value)
                    add(value.range.first + (scheme?.value?.length ?: 0), value.range.last + 1, field(name, "TOKEN"))
                }
                sensitive(name) -> add(value.range.first, value.range.last + 1, field(name, "SECRET"))
            }
        }
        val body = text.substring(bodyStart)
        COLON_VALUE.findAll(body).forEach { m ->
            if (dataKey(m.groupValues[1], true)) {
                val value = m.groups[2] ?: m.groups[3] ?: m.groups[4] ?: return@forEach
                add(bodyStart + value.range.first, bodyStart + value.range.last + 1, field(m.groupValues[1], "VALUE"), idKey(m.groupValues[1]))
            }
        }
        // Values handed out by JavaScript getters (`getUserName:function(){return"…"}`), as portals publish the session's context.
        GETTER.findAll(body).forEach { m ->
            if (dataKey(m.groupValues[1], true)) {
                val value = m.groups[2] ?: m.groups[3] ?: m.groups[4] ?: return@forEach
                add(bodyStart + value.range.first, bodyStart + value.range.last + 1, field(m.groupValues[1], "VALUE"), idKey(m.groupValues[1]))
            }
        }
        // Text fields of a multipart body: the field name is in the part's headers, its value is the part's content.
        multipartFields(text, headerEnd, bodyStart) { name, start, end -> if (dataKey(name, true)) add(start, end, field(name, "VALUE"), idKey(name)) }
        // The same data written with escapes (href="https&#x3a;&#x2f;&#x2f;host", '\x3fp_auth\x3dabc', url=https%3A%2F%2Fhost)
        // is found on a decoded view and mapped back to the message; a second level covers nested encodings.
        var view = if (text.length <= MAX_UNESCAPE) unescape(text) else null
        repeat(2) {
            val v = view ?: return@repeat
            val bodyAt = v.starts.indexOfFirst { it >= bodyStart }.let { if (it < 0) v.text.length else minOf(it, v.text.length) }
            scan(v.text, bodyAt) { start, end, kind, idKey -> if (end > start) add(v.starts[start], v.starts[end], kind, idKey) }
            view = unescape(v.text)?.let { inner -> Unescaped(inner.text, IntArray(inner.starts.size) { k -> v.starts[inner.starts[k]] }) }
        }
        // Values hiding content (base64/url/hex, deflate/zlib/gzip, nested) are masked whole whatever their field name;
        // long random-looking tokens too. Data URIs and subresource-integrity hashes are static assets, not data.
        EncodedValues.candidates(text).forEach { range ->
            val v = text.substring(range.first, range.last + 1)
            if (v.contains(PREFIX) || v.length > MAX_VALUE || SRI.matchesAt(v, 0) ||
                text.regionMatches(maxOf(0, range.first - 7), "base64,", 0, 7, ignoreCase = true)) return@forEach
            when {
                EncodedValues.decode(v) != null -> add(range.first, range.last + 1, ENCODED)
                v.length <= 1024 && EncodedValues.opaqueSecret(v) -> add(range.first, range.last + 1, "TOKEN")
                v.contains('/') -> {
                    var at = range.first
                    v.split('/').forEach { seg -> if (seg.length in 32..1024 && EncodedValues.opaqueSecret(seg)) add(at, at + seg.length, "TOKEN"); at += seg.length + 1 }
                }
            }
        }
        IPV6.findAll(text).filter { it.value.contains("::") || it.value.count { c -> c == ':' } == 7 }
            .forEach { add(it.range.first, it.range.last + 1, "IP") }
        CARD.findAll(text).filter { match ->
            var sum = 0
            match.value.reversed().forEachIndexed { i, c -> var n = c.digitToInt(); if (i % 2 == 1) { n *= 2; if (n > 9) n -= 9 }; sum += n }
            sum % 10 == 0
        }.forEach { add(it.range.first, it.range.last + 1, "CARD") }
        if (revealSequentialIds) {
            val numeric = out.indices.filter { i ->
                val h = out[i]
                h.kind == "VALUE" && h.idKey != null && h.end - h.start <= 9 && (h.start until h.end).all { text[it] in '0'..'9' }
            }
            if (numeric.isNotEmpty()) synchronized(idValues) {
                // Only what the target itself returned teaches the sequence.
                if (text.startsWith("HTTP/")) numeric.forEach { i ->
                    val seen = idValues[out[i].idKey!!] ?: if (idValues.size < 500) java.util.TreeSet<Long>().also { idValues[out[i].idKey!!] = it } else return@forEach
                    if (seen.size < 64) seen.add(text.substring(out[i].start, out[i].end).toLong())
                }
                numeric.forEach { i -> if (sequential(out[i].idKey!!)) out[i] = out[i].copy(kind = ALLOW) }
            }
        }
        // A number kept readable on purpose (allowlisted field, sequential identifier) is not a phone number.
        val readable = out.filter { it.kind == ALLOW }.mapTo(HashSet()) { it.start to it.end }
        if (readable.isNotEmpty()) out.removeAll { it.kind == "PHONE" && (it.start to it.end) in readable }
        return out
    }

    companion object {
        /**
         * Restores a saved map. A legacy counter-format state (no key) is migrated: its counter placeholders keep restoring,
         * new values get deterministic placeholders from [fallbackKey] (or a new random key).
         */
        fun fromState(state: State, fallbackKey: PrivacyKey? = null): HttpMasker {
            require(state.namespace.matches(Regex("[a-f0-9]{32}")))
            require(state.values.size <= MAX_VALUES)
            val key = state.key?.let { PrivacyKey.fromHex(it) }
            val legacy = if (key == null) state.namespace else state.legacyNamespace
            if (key != null) require(state.namespace == key.id)
            require(legacy == null || legacy.matches(Regex("[a-f0-9]{32}")))
            val result = HttpMasker(key ?: fallbackKey ?: PrivacyKey.random(), legacy)
            require(legacy != result.key.id)
            state.values.forEachIndexed { index, stored ->
                require(stored.original.isNotEmpty() && stored.original.length <= MAX_VALUE && !stored.original.contains(PREFIX))
                require(PrivacySession.origin(stored.origin) == stored.origin)
                val all = (listOf(stored.token) + stored.aliases).distinct()
                require(all.size <= 8)
                val mac = result.key.mac(stored.origin, stored.original)
                all.forEach { token ->
                    val p = result.parts(token)
                    require(p != null)
                    if (legacy != null && p.long && p.id == legacy) {
                        // Legacy counter placeholders (some may have been evicted since): a counter within the legacy limit.
                        require(p.hex.matches(Regex("[1-9][0-9]{0,4}")) && p.hex.toInt() <= 20000)
                    } else {
                        // The HMAC must match (long form: 16 hex, short form: 12); the label may come from an older classification.
                        require(result.ours(p) && p.hex.length == (if (p.long) 16 else 12) && mac.startsWith(p.hex))
                    }
                }
                // Values are always shown with the current short placeholder; older forms that differ stay as aliases.
                val current = result.key.token(stored.origin, stored.original, category(stored.original))
                val value = stored.copy(token = current, aliases = all.filter { result.canonical(it) != result.canonical(current) }.distinctBy(result::canonical))
                require(result.values.put(value.origin to value.original, value) == null)
                (listOf(value.token) + value.aliases).map(result::reverseKey).distinct().forEach { require(result.reverse.put(it, value) == null) }
                result.lastUse[value.origin to value.original] = index.toLong()
                result.storedCharacters += value.original.length
                require(result.storedCharacters <= MAX_CHARACTERS)
            }
            result.clock = state.values.size.toLong()
            return result
        }
        /** Map bounds. Beyond them the least recently used entries are evicted (see ensureRoom). */
        const val MAX_VALUES = 100_000
        const val MAX_CHARACTERS = 32_000_000L

        /** Longest message searched for escaped data (the decoded view keeps one index per character). */
        private const val MAX_UNESCAPE = 4_000_000
        /** [text] with one level of escapes decoded. Decoded character k comes from `starts[k] until starts[k + 1]` of the source. */
        private class Unescaped(val text: String, val starts: IntArray)
        private val NAMED_REFERENCES = mapOf("amp" to '&', "quot" to '"', "apos" to '\'', "lt" to '<', "gt" to '>', "sol" to '/', "colon" to ':',
            "period" to '.', "equals" to '=', "quest" to '?', "num" to '#', "commat" to '@', "nbsp" to ' ')
        /**
         * HTML character references (`&#x2e;`, `&#46;`, `&amp;`), JavaScript escapes (`\x3d`, `=`, `\/`) and
         * percent-encoded printable ASCII (`%3D`), decoded once. Null when [text] has none. Control characters stay encoded,
         * so lines keep their meaning.
         */
        private fun unescape(text: String): Unescaped? {
            if (text.indexOf('&') < 0 && text.indexOf('\\') < 0 && text.indexOf('%') < 0) return null
            val out = StringBuilder(text.length); val starts = IntArray(text.length + 1)
            var i = 0; var changed = false
            fun digits(from: Int, count: Int): Int {
                if (from + count > text.length) return -1
                var value = 0
                for (k in from until from + count) { val d = Character.digit(text[k], 16); if (d < 0) return -1; value = value * 16 + d }
                return value
            }
            while (i < text.length) {
                var code = -1; var next = i + 1; var ascii = false
                when (text[i]) {
                    '%' -> { code = digits(i + 1, 2); next = i + 3; ascii = true }
                    '\\' -> if (i + 1 < text.length) when (text[i + 1]) {
                        'x' -> { code = digits(i + 2, 2); next = i + 4 }
                        'u' -> { code = digits(i + 2, 4); next = i + 6 }
                        '/', '\\' -> { code = text[i + 1].code; next = i + 2 }
                    }
                    '&' -> {
                        // A reference is short: never search the rest of the message for its end.
                        var end = i + 2
                        while (end < text.length && end <= i + 10 && text[end] != ';') end++
                        if (end < text.length && end <= i + 10) {
                            val name = text.substring(i + 1, end)
                            code = when {
                                name.startsWith("#x") || name.startsWith("#X") -> name.drop(2).takeIf { it.length in 1..6 }?.toIntOrNull(16) ?: -1
                                name.startsWith("#") -> name.drop(1).takeIf { it.length in 1..7 }?.toIntOrNull() ?: -1
                                else -> NAMED_REFERENCES[name]?.code ?: -1
                            }
                            next = end + 1
                        }
                    }
                }
                val usable = code in 0x20..0x7e || !ascii && code in 0xa0..0xffff && !Character.isSurrogate(code.toChar())
                starts[out.length] = i
                if (usable) { out.append(code.toChar()); i = next; changed = true } else { out.append(text[i]); i++ }
            }
            if (!changed) return null
            starts[out.length] = text.length
            return Unescaped(out.toString(), starts.copyOf(out.length + 1))
        }
        /** [raw] with its escapes decoded (see [unescape]), or [raw] itself. */
        private fun unescaped(raw: String): String = unescape(raw)?.text ?: raw

        /** Name and content span of each text field of a multipart body (file parts are skipped). */
        private fun multipartFields(text: String, headerEnd: Int, bodyStart: Int, field: (String, Int, Int) -> Unit) {
            val contentType = Regex("(?im)^Content-Type:[ \\t]*([^\\r\\n]+)").find(text.substring(0, headerEnd))?.groupValues?.get(1).orEmpty()
            if (!contentType.trim().lowercase().startsWith("multipart/")) return
            val boundary = Regex("(?i)boundary=(\"?)([^\";\\r\\n]{1,200})\\1").find(contentType)?.groupValues?.get(2) ?: return
            val delimiter = "--$boundary"
            var pos = text.indexOf(delimiter, bodyStart)
            while (pos >= 0) {
                val headersStart = text.indexOf('\n', pos).let { if (it < 0) return else it + 1 }
                val blank = SEPARATOR.find(text, headersStart - 1) ?: return
                // A part without headers starts with the blank line itself.
                val partHeaders = if (blank.range.first < headersStart) "" else text.substring(headersStart, blank.range.first)
                val contentStart = blank.range.last + 1
                val next = text.indexOf(delimiter, contentStart)
                if (next < 0) return
                var contentEnd = next
                if (contentEnd > contentStart && text[contentEnd - 1] == '\n') contentEnd--
                if (contentEnd > contentStart && text[contentEnd - 1] == '\r') contentEnd--
                val name = Regex("(?i)\\bname=\"([^\"\\r\\n]{1,200})\"").find(partHeaders)?.groupValues?.get(1)
                if (name != null && !FILENAME.containsMatchIn(partHeaders) && contentEnd - contentStart in 1..4096) field(name, contentStart, contentEnd)
                pos = next
            }
        }

        /** Category shown in a placeholder. It depends only on the value, so it is the same in every session. */
        fun category(raw: String): String = when {
            EMAIL.matches(raw) -> "EMAIL"
            TAX_CODE.matches(raw) && taxCode(raw) -> "TAXID"
            PHONE_INTERNATIONAL.matches(raw) || PHONE_MOBILE.matches(raw) -> "PHONE"
            // A host written with character references or JavaScript escapes is still a host.
            (raw.contains("&#") || raw.contains("\\x") || raw.contains("\\u")) && HOST_VALUE.matches(unescaped(raw)) -> "HOST"
            raw.contains("\\") && HOST_VALUE.matches(raw.replace("\\", "")) -> "HOST"
            IPV4.matches(raw) || IPV6.matches(raw) && (raw.contains("::") || raw.count { it == ':' } == 7) -> "IP"
            JWT.matches(raw) || PROVIDER_TOKEN.matches(raw) -> "TOKEN"
            CARD.matches(raw) && luhn(raw) -> "CARD"
            IBAN.matches(raw) -> "IBAN"
            FILE_VALUE.matches(raw) -> "FILE"
            HOST_VALUE.matches(raw) -> "HOST"
            raw.length >= 32 && EncodedValues.isCandidate(raw) && EncodedValues.decode(raw) != null -> ENCODED
            raw.length in 32..1024 && EncodedValues.opaqueSecret(raw) -> "TOKEN"
            else -> "VALUE"
        }
        /** Longest single value kept in the map (large encoded blobs such as SAML messages are one value). */
        const val MAX_VALUE = 2_000_000
        const val ENCODED = "ENCODED"
        private val SRI = Regex("sha(?:256|384|512)-")
        private val NOTE_WORD = Regex("[A-Za-z0-9](?:[A-Za-z0-9._@+-]*[A-Za-z0-9])?")
        private val CODE_TYPE = Regex("(?im)^Content-Type:[ \\t]*[^\\r\\n]*(?:javascript|ecmascript|text/css)")
        private val HTML_TYPE = Regex("(?im)^Content-Type:[ \\t]*text/html")
        private val TAG = Regex("<[A-Za-z/!][^<>]{0,10000}>")
        /** Attributes whose values are content shown to users (or URLs), not code. */
        private val CONTENT_ATTRIBUTE = Regex("(?i)\\s(?:value|content|title|alt|placeholder|label|aria-label|href|src|action|data-[\\w-]+)\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s>]+)")
        /** Body positions holding code: a script or stylesheet body; in HTML, script/style blocks and tags (minus content attributes). */
        private fun codeZones(text: String): java.util.BitSet {
            val out = java.util.BitSet()
            val separator = SEPARATOR.find(text) ?: return out
            val headers = text.substring(0, separator.range.first)
            val start = separator.range.last + 1
            if (CODE_TYPE.containsMatchIn(headers)) { out.set(start, text.length); return out }
            if (!HTML_TYPE.containsMatchIn(headers)) return out
            for (tag in listOf("<script", "<style")) {
                var p = start
                while (p < text.length) {
                    val open = text.indexOf(tag, p, ignoreCase = true); if (open < 0) break
                    val close = text.indexOf("</" + tag.drop(1), open, ignoreCase = true).let { if (it < 0) text.length else it }
                    out.set(open, close); p = close + 1
                }
            }
            TAG.findAll(text, start).forEach { m ->
                out.set(m.range.first, m.range.last + 1)
                CONTENT_ATTRIBUTE.findAll(m.value).forEach { a -> a.groups[1]!!.range.let { out.clear(m.range.first + it.first, m.range.first + it.last + 1) } }
            }
            return out
        }
        private val XML_TEXT = Regex(">([^<>]{1,4000})<")
        private val XML_ATTR = Regex("\\s[A-Za-z_:][-A-Za-z0-9_:.]*\\s*=\\s*(?:\"([^\"<]{0,4000})\"|'([^'<]{0,4000})')")
        private val FORM_VALUE = Regex("(?:^|&)[^=&\\s]*=([^&]*)")
        private val TEXT_PART = Regex("[^\\s:;,|&=]+")
        private val SAFE_NUMBER = Regex("-?[0-9]{1,4}(?:\\.[0-9]{1,3})?")
        /** Timestamps with a time of day (a bare date may be a birth date). */
        private val TIMESTAMP = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\\.[0-9]+)?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?")
        private val PROTOCOL_LITERALS = setOf("RS256", "RS384", "RS512", "HS256", "HS384", "HS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
            "EdDSA", "none", "JWT", "at+jwt", "RSA-OAEP", "RSA-OAEP-256", "A128GCM", "A256GCM", "A128CBC-HS256", "dir", "Bearer", "sig", "enc", "RSA", "EC")
        private val URN_PREFIXES = listOf("urn:oasis:", "urn:ietf:", "urn:mace:", "urn:federation:", "urn:microsoft:", "urn:x-oca:")
        /** Literals of protocols and formats inside decoded content: never personal data. */
        private fun safeLiteral(v: String): Boolean {
            if (v.length <= 2 || v in PROTOCOL_LITERALS || SAFE_NUMBER.matches(v) || TIMESTAMP.matches(v)) return true
            val l = v.lowercase()
            if (l == "true" || l == "false" || l == "null" || URN_PREFIXES.any(l::startsWith)) return true
            return Regex("^https?://([^/:?#\\s]+)").find(l)?.groupValues?.get(1)?.let { it in PUBLIC_HOSTS } ?: false
        }
        private fun jsonStrings(text: String, value: (Int, Int) -> Unit) {
            var p = 0
            while (p < text.length) {
                if (text[p] != '"') { p++; continue }
                var q = p + 1
                while (q < text.length && text[q] != '"') { if (text[q] == '\\') q += 2 else q++ }
                if (q >= text.length) break
                var next = q + 1
                while (next < text.length && text[next].isWhitespace()) next++
                if (next >= text.length || text[next] != ':') value(p + 1, q)
                p = q + 1
            }
        }
        private val WORDS: Set<String> by lazy {
            HttpMasker::class.java.getResourceAsStream("/privacy/common-words.txt")?.bufferedReader(UTF_8)?.use { r ->
                r.readText().split(Regex("\\s+")).filter { it.isNotEmpty() }.map { it.lowercase() }.toHashSet()
            } ?: emptySet()
        }
        private val CAMEL = Regex("[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
        private fun word(w: String) = w in WORDS || w.length > 4 && (w.endsWith("s") && w.dropLast(1) in WORDS ||
            w.endsWith("es") && w.dropLast(2) in WORDS || w.endsWith("ed") && (w.dropLast(2) in WORDS || w.dropLast(1) in WORDS) ||
            w.endsWith("ing") && (w.dropLast(3) in WORDS || w.dropLast(3) + "e" in WORDS) || w.endsWith("er") && w.dropLast(2) in WORDS)
        /**
         * A lowercase dictionary word (`links`, `placeholder`) or a program identifier made only of such words
         * (`getElementById`, `appian_environment`). Capitalised words (`Rose`) are not: they may be names.
         */
        fun commonWord(value: String): Boolean {
            if (value.length !in 2..60 || !value.all { it.isLetter() || it == '_' || it == '-' }) return false
            if (value.any(Char::isUpperCase) && !IDENTIFIER.matches(value)) return false
            val parts = value.split('_', '-').flatMap { CAMEL.findAll(it).map { m -> m.value.lowercase() }.toList() }
            return parts.isNotEmpty() && parts.all(::word)
        }
        private fun luhn(digits: String): Boolean {
            var sum = 0
            digits.reversed().forEachIndexed { i, c -> var n = c.digitToInt(); if (i % 2 == 1) { n *= 2; if (n > 9) n -= 9 }; sum += n }
            return sum % 10 == 0
        }
        const val MAX_MESSAGE = 16_000_000
        /** Reserved in target messages: every placeholder, short or long, starts with it. */
        const val PREFIX = "__MCP_"
        /** Legacy long form (also used by legacy counter placeholders). */
        const val LEGACY_PREFIX = "__MCP_PRIVATE_"
        /**
         * Placeholder syntax. Short (current): `__MCP_<key ID, 8 hex>_<category>_<12 hex>__`. Long (legacy):
         * `__MCP_PRIVATE_<key ID or legacy namespace, 32 hex>_<category>_<16 hex, or a legacy counter>__`.
         * Groups: 1 long ID, 2 short ID, 3 category, 4 identifier.
         */
        const val TOKEN_PATTERN = "__MCP_(?:PRIVATE_([a-f0-9]{32})|([a-f0-9]{8}))_([A-Z][A-Z0-9]*)_([0-9a-f]+)__"
        private const val ALLOW = "ALLOW"
        /** A known value found written with escapes: its spelling is registered as a variant of that value. */
        private const val ESCAPED = "ESCAPED"
        private val TOKEN = Regex(TOKEN_PATTERN)
        /** Program identifiers (labelPosition, _actionName): field names, never personal data inside a JSON key. */
        private val IDENTIFIER = Regex("_?[a-z]+(?:[A-Z][a-z]*)+|[a-z][a-z0-9]*(?:_[a-z0-9]+)+")
        private val SEPARATOR = Regex("\\r?\\n\\r?\\n")
        /** Any method token: verb-tampering tests send unusual or invented ones. */
        private val REQUEST_LINE = Regex("[A-Za-z]{1,20} \\S+ HTTP/[0-9.]+")
        private val HEADER_NAME = Regex("(?m)^:?[^\\s:]+:")
        private val FILENAME = Regex("(?i)filename\\*?=[ \\t]*(?:\"([^\"\\r\\n]*)\"|([^;\\r\\n]+))")
        private val FILE_VALUE = Regex("(?i)[^/\\\\\\s]{1,200}\\.(?:svg|png|jpe?g|gif|webp|bmp|ico|tiff?|pdf|docx?|xlsx?|pptx?|odt|ods|rtf|txt|csv|json|xml|ya?ml|zip|rar|7z|gz|tgz|tar|html?|js|css|exe|dll|msi|apk|jar|war|php|aspx?|jsp|mp3|mp4|mov|avi|wav|eml|msg|p12|pfx|pem|crt|cer|key|log)")
        /** Hosts that only name public standards (XML namespaces, schemas). */
        private val PUBLIC_HOSTS = setOf("www.w3.org", "w3.org", "schemas.xmlsoap.org", "schemas.openxmlformats.org", "schemas.microsoft.com",
            "json-schema.org", "schema.org", "purl.org", "ns.adobe.com", "xmlns.com", "www.ietf.org", "docs.oasis-open.org", "java.sun.com", "xmlns.jcp.org")
        /** HTTP, HTML and JSON vocabulary: never personal data, never masked as a value or propagated into text. */
        private val STOPWORDS = setOf(
            "accept", "agent", "application", "array", "auto", "body", "boolean", "boundary", "button", "cache", "charset", "checkbox", "class",
            "close", "connection", "content", "control", "cookie", "cors", "data", "date", "default", "description", "dest", "disposition",
            "document", "empty", "encoding", "error", "false", "fetch", "field", "file", "filename", "footer", "form", "form-data", "get",
            "head", "header", "hidden", "host", "href", "html", "http", "https", "image", "input", "item", "items", "json", "keep-alive",
            "key", "label", "language", "length", "link", "list", "main", "message", "meta", "mode", "name", "navigate", "none", "null",
            "number", "object", "option", "origin", "page", "path", "post", "put", "referer", "script", "select", "server",
            "site", "same-origin", "same-site", "cross-site", "status", "string", "style", "submit", "text", "textarea", "title", "true",
            "type", "upgrade", "url", "user", "user-agent", "utf-8", "value", "version", "view", "viewport", "webkitformboundary", "xml",
            "delete", "patch", "options", "undefined", "success", "result", "results", "response", "request", "username", "email",
            "id", "uuid", "code", "query", "search", "filter", "sort", "order", "limit", "offset", "count", "total", "size", "width", "height",
            "left", "right", "top", "bottom", "center", "color", "font", "icon", "logo", "menu", "nav", "section", "table", "row", "column")
        fun stopword(value: String) = value.length <= 32 && value.lowercase() in STOPWORDS
        private fun insideTag(text: String, at: Int): Boolean {
            val open = text.lastIndexOf('<', at)
            return open >= 0 && text.lastIndexOf('>', at) < open && open + 1 < text.length && text[open + 1].isLetter()
        }
        private val HOST_VALUE = Regex("(?i)(?:[a-z0-9_-]{1,63}\\.)+[a-z][a-z0-9-]{0,62}\\.?(?::[0-9]{1,5})?|\\[[0-9a-f:.]+\\](?::[0-9]{1,5})?|(?:[0-9]{1,3}\\.){3}[0-9]{1,3}:[0-9]{1,5}|[a-z][a-z0-9-]{0,62}:[0-9]{1,5}")
        private val URL_AUTHORITY = Regex("""(?i)(?:(?:https?|wss?):)?(?<![A-Za-z0-9])(?:/{2}|\\/\\/)([^/\\\s?#"'<>]+)""")
        private val HEADER = Regex("(?m)^([^\\s:]+|:authority):[ \\t]*([^\\r\\n]*?)[ \\t]*\\r?$" )
        private val COOKIE = Regex("(?:^|;[ \\t]*)([^=;]+)=[ \\t]*([^;\\r\\n]+)")
        private val KEY_VALUE = Regex("(?i)(?<![A-Za-z0-9_.%+-])([A-Za-z_][A-Za-z0-9_.%+-]{0,100})[ \\t]*=[ \\t]*(?:\"([^\"\\r\\n]*)\"|'([^'\\r\\n]*)'|([^&;\\s<>\"']+))")
        private val COLON_VALUE = Regex("(?m)^[ \\t]*([A-Za-z_][A-Za-z0-9_.-]{0,100})[ \\t]*:[ \\t]*(?:\"([^\"\\r\\n]*)\"|'([^'\\r\\n]*)'|([^\\r\\n,]+))")
        private val EMAIL = Regex("(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\\.[A-Za-z]{2,24}")
        /** Valid octets only; browser versions (Chrome/158.0.0.0) are not addresses. */
        private val IPV4 = Regex("(?<![0-9.])(?<!(?i:chrome|chromium|firefox|safari|version|edg|edge|opr|applewebkit|crios|fxios|samsungbrowser|mozilla|gecko)/)" +
            "(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![0-9.])")
        private val IPV6 = Regex("(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
        private val IBAN = Regex("(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}(?![A-Za-z0-9])")
        private val CARD = Regex("(?<![0-9])[3456][0-9]{12,18}(?![0-9])")
        private val JWT = Regex("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*")
        /** Not inside a percent-escape (`%2Fexample.com` is `/example.com`): the decoded view finds that host with its real start. */
        private val DOMAIN = Regex("(?i)(?<![A-Za-z0-9_.-])(?<!%[0-9A-Fa-f]?)(?:[A-Za-z0-9-]{1,63}\\.){1,8}(?:com|net|org|io|dev|test|internal|local|corp|it|de|fr|uk|eu|cloud|one)(?![A-Za-z0-9_-])")
        /** Italian tax code (codice fiscale), including the letters that replace digits for namesakes; the check character is verified by [taxCode]. */
        private val TAX_CODE = Regex("(?i)(?<![A-Za-z0-9])[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z](?![A-Za-z0-9])")
        private val TAX_ODD = intArrayOf(1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23)
        private fun taxCode(value: String): Boolean {
            val v = value.uppercase()
            if (v.length != 16) return false
            var sum = 0
            for (i in 0 until 15) {
                val c = v[i]
                val n = if (c.isDigit()) c - '0' else c - 'A'
                sum += if (i % 2 == 0) TAX_ODD[n] else n
            }
            return 'A' + sum % 26 == v[15]
        }
        /** International format: `+` or `00`, country code, 7–12 more digits with optional separators. */
        private val PHONE_INTERNATIONAL = Regex("(?<![A-Za-z0-9+])(?:\\+|00)[1-9][0-9]{0,2}(?:[ .\\-/]?[0-9]){7,12}(?![0-9])")
        /** Italian mobile numbers without prefix: 3xx and 6–7 more digits. */
        private val PHONE_MOBILE = Regex("(?<![A-Za-z0-9.,+])3[1-9][0-9](?:[ .\\-]?[0-9]){6,7}(?![0-9A-Za-z]|[.,][0-9])")
        /** `getUserName: function () { return "…" }`, also as a method or an arrow function. Groups: name without `get`, then the returned literal. */
        private val GETTER = Regex("(?<![A-Za-z0-9_$])get([A-Z][A-Za-z0-9_]{1,60})\\s*[:=]?\\s*(?:function\\s*)?\\(\\s*\\)\\s*(?:=>\\s*)?\\{\\s*return\\s*(?:\"([^\"\\r\\n]{0,2000})\"|'([^'\\r\\n]{0,2000})'|(-?[0-9][0-9.]{0,30}))")
        /** Reserved for documentation (RFC 2606): never a target, and what a tester writes in a redirect or SSRF payload. */
        private val RESERVED_HOST = Regex("(?:.+\\.)?example\\.(?:com|org|net)")
        private fun publicHost(authority: String): Boolean {
            val host = authority.lowercase().replace(Regex(":[0-9]{1,5}$"), "")
            return host in PUBLIC_HOSTS || !host.contains('@') && RESERVED_HOST.matches(host)
        }
        private val PROVIDER_TOKEN = Regex("(?:AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})")
        /** Also by the last part of a namespaced name (`_com_acme_portlet_user`, `form.code`, `data[pin]`). */
        private fun sensitive(key: String): Boolean {
            if (sensitiveName(key)) return true
            val last = key.split('_', '.', ':', '[', ']').lastOrNull { it.isNotEmpty() } ?: return false
            return last.length != key.length && sensitiveName(last)
        }
        private fun sensitiveName(key: String): Boolean {
            val k = key.lowercase().filter(Char::isLetterOrDigit)
            return k in setOf("sub", "jti", "sid", "iss", "aud", "azp", "oid", "tid", "clientid", "id", "user", "username", "name", "firstname", "lastname", "fullname", "email", "mail", "phone", "address", "street", "city", "postcode", "iban", "ssn", "pan", "cvv", "dob", "birthdate", "dateofbirth", "cardnumber", "creditcard", "accountnumber", "documentnumber", "passportnumber", "ip", "host", "server", "code", "ticket", "xforwardedfor", "xrealip", "forwarded", "xforwardedhost") ||
                secret(key) || k.endsWith("id") || k.endsWith("uuid") || k.endsWith("name") || k in PERSONAL_KEYS || PERSONAL_PARTS.any(k::contains) ||
                k.startsWith("nome") || k.endsWith("nome") || k.startsWith("cod") && k.length > 3 || k.endsWith("login")
        }
        /** Field names of personal data beyond the English ones above (Italian forms, payment cards). */
        private val PERSONAL_KEYS = setOf("cf", "piva", "vat", "tel", "cell", "mobile", "pin", "cvc", "cvv2", "nominativo", "denominazione", "ragionesociale", "indirizzo", "msisdn", "surname")
        private val PERSONAL_PARTS = listOf("phone", "telefon", "cellular", "email", "address", "fiscal", "taxcode", "partitaiva", "cognome", "birth", "nascita",
            "cardholder", "accountholder", "titolare", "intestatar", "iban")
        /** Normalized name of a field that holds an object identifier (`id`, `userId`, `order_id`), or null. */
        private fun idKey(key: String): String? {
            val k = key.lowercase().filter(Char::isLetterOrDigit)
            return k.takeIf { (it == "id" || it.endsWith("id") && it.length > 3) && !secret(key) }
        }
        /** Keys that hold credentials wherever they appear, including inside scripts and stylesheets. */
        private fun secret(key: String): Boolean {
            val k = key.lowercase().filter(Char::isLetterOrDigit)
            return listOf("password", "passwd", "secret", "token", "apikey", "session", "csrf", "authorization", "cookie", "privatekey", "accesskey").any(k::contains) ||
                // p_auth, x_auth, oauth; otp, otpCode, smsOtp.
                k.endsWith("auth") || k == "otp" || k.startsWith("otp") || k.endsWith("otp")
        }
        /** Body positions of JSON object keys (the text between the quotes of `"key":`). */
        private fun jsonKeys(text: String): java.util.BitSet {
            val out = java.util.BitSet()
            val separator = SEPARATOR.find(text) ?: return out
            val start = separator.range.last + 1
            var p = start
            while (p < text.length) {
                if (text[p] != '"') { p++; continue }
                var q = p + 1
                while (q < text.length && text[q] != '"') { if (text[q] == '\\') q += 2 else q++ }
                if (q >= text.length) break
                var next = q + 1
                while (next < text.length && text[next].isWhitespace()) next++
                if (next < text.length && text[next] == ':' && q - p <= 257) out.set(p + 1, q)
                p = q + 1
            }
            return out
        }
    }
}
