package net.portswigger.mcp.privacy

import java.io.ByteArrayOutputStream
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets.UTF_8
import java.util.Base64
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import java.util.zip.Inflater

/**
 * Values that hide text behind an encoding (SAML messages, JWTs, serialized cookies, state parameters…).
 * Masking only the visible text would leave their content readable to anyone who decodes them, so such values
 * are recognised generically, masked as a whole, and their content is examined like any other text.
 */
object EncodedValues {
    /** Decoded content: [steps] from outside in (for example url, base64, deflate), [kind] xml, json, jwt, form or text. */
    data class Decoded(val text: String, val steps: List<String>, val kind: String)

    private fun runChar(c: Char) = c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '+' || c == '/' || c == '_' || c == '-'
    private fun escape(text: String, at: Int) = at + 2 < text.length && text[at] == '%' && text[at + 1].isLetterOrDigit() && text[at + 2].isLetterOrDigit() &&
        text.substring(at + 1, at + 3).toIntOrNull(16) != null
    /** Length of one encoded character at [at]: a base64/hex character, `%2B`/`%2F`, `\/`, or `&#43;`/`&#47;`/`&#x2B;`/`&#x2F;`; 0 if none. */
    private fun unit(text: String, at: Int): Int {
        val c = text[at]
        if (runChar(c)) return 1
        if (c == '%' && at + 2 < text.length && text[at + 1] == '2' && text[at + 2] in "BbFf") return 3
        if (c == '\\' && at + 1 < text.length && text[at + 1] == '/') return 2
        if (c == '&') for (e in ENTITIES) if (text.startsWith(e, at, ignoreCase = true)) return e.length
        return 0
    }
    private val ENTITIES = listOf("&#43;", "&#47;", "&#x2B;", "&#x2F;")
    private fun pad(text: String, at: Int): Int = when {
        at >= text.length -> 0
        text[at] == '=' -> 1
        text.startsWith("%3D", at, ignoreCase = true) -> 3
        text.startsWith("&#61;", at) -> 5
        text.startsWith("&#x3D;", at, ignoreCase = true) -> 6
        else -> 0
    }

    /**
     * Runs of at least 32 base64/base64url/hex characters (enough to hide content), possibly URL-encoded, JSON-escaped (`\/`)
     * or HTML-entity-encoded, with optional padding. A run starts at a delimiter or after a percent-escape (nested parameter
     * values) and must end at one: a fragment of a longer word, path or dotted token is not a candidate. Linear scan, no regex
     * recursion on long values.
     */
    fun candidates(text: String): Sequence<IntRange> = sequence {
        var i = 0
        while (i < text.length) {
            if (unit(text, i) == 0) { i++; continue }
            val before = if (i == 0) ' ' else text[i - 1]
            val startOk = !(runChar(before) || before == '%' || before == '.') || i >= 3 && escape(text, i - 3)
            var j = i; var units = 0
            while (j < text.length) { val u = unit(text, j); if (u == 0) break; j += u; units++ }
            repeat(2) { j += pad(text, j) }
            val endOk = j >= text.length || text[j].let { c -> !runChar(c) && c != '=' && c != '.' }
            if (startOk && endOk && units >= 32) yield(i until j)
            i = maxOf(j, i + 1)
        }
    }
    fun isCandidate(value: String) = value.isNotEmpty() && candidates(value).firstOrNull() == 0 until value.length
    private val JWT = Regex("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*")
    private val B64 = Regex("[A-Za-z0-9+/]+={0,2}")
    private const val MAX_DECODED = 2_000_000

    fun decode(raw: String): Decoded? = runCatching { decode(raw, 0) }.getOrNull()

    private fun decode(raw: String, depth: Int): Decoded? {
        if (depth > 3 || raw.length < 24) return null
        if (JWT.matches(raw)) {
            val parts = raw.split('.')
            val header = text(Base64.getUrlDecoder().decode(parts[0])) ?: return null
            val payload = text(Base64.getUrlDecoder().decode(parts[1])) ?: return null
            return Decoded("$header\n$payload", listOf("jwt"), "jwt")
        }
        var s = raw.replace("\\/", "/"); val steps = ArrayList<String>()
        if (s.contains("&#")) s = s.replace(Regex("&#(?:43|x2[Bb]);"), "+").replace(Regex("&#(?:47|x2[Ff]);"), "/").replace(Regex("&#(?:61|x3[Dd]);"), "=")
        // Percent-decoding only: a literal + in base64 is not a space.
        repeat(2) {
            if (PERCENT.containsMatchIn(s)) { s = percentDecode(s); steps += "url" }
        }
        val bytes: ByteArray = when {
            s.length >= 40 && s.length % 2 == 0 && s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } ->{ steps += "hex"; s.chunked(2).map { it.toInt(16).toByte() }.toByteArray() }
            B64.matches(s.replace('-', '+').replace('_', '/')) -> {
                val url = s.contains('-') || s.contains('_')
                val normalized = s.replace('-', '+').replace('_', '/').trimEnd('=')
                if (normalized.length % 4 == 1) return null
                steps += if (url) "base64url" else "base64"
                Base64.getDecoder().decode(normalized + "=".repeat((4 - normalized.length % 4) % 4))
            }
            else -> return null
        }
        if (bytes.size < 16) return null
        var content = text(bytes)
        if (content == null) {
            for ((name, inflate) in listOf<Pair<String, (ByteArray) -> ByteArray>>("gzip" to ::gunzip, "deflate" to { b -> inflate(b, true) }, "zlib" to { b -> inflate(b, false) })) {
                val inflated = runCatching { inflate(bytes) }.getOrNull() ?: continue
                content = text(inflated) ?: continue
                steps += name; break
            }
        }
        val decoded = content ?: return null
        // Nested encodings (a base64 value inside another one) are opened too.
        val trimmed = decoded.trim()
        if (isCandidate(trimmed) || JWT.matches(trimmed)) decode(trimmed, depth + 1)?.let { inner -> return Decoded(inner.text, steps + inner.steps, inner.kind) }
        return Decoded(decoded, steps, kind(trimmed))
    }

    private val PERCENT = Regex("%[0-9A-Fa-f]{2}")
    private fun percentDecode(s: String): String {
        val out = ByteArrayOutputStream(); var i = 0
        while (i < s.length) {
            if (s[i] == '%' && i + 2 < s.length && s[i + 1].isLetterOrDigit() && s[i + 2].isLetterOrDigit() &&
                s.substring(i + 1, i + 3).toIntOrNull(16) != null) { out.write(s.substring(i + 1, i + 3).toInt(16)); i += 3 }
            else { out.write(s[i].toString().toByteArray(UTF_8)); i++ }
        }
        return String(out.toByteArray(), UTF_8)
    }

    private fun kind(text: String) = when {
        text.startsWith("<") -> "xml"
        text.startsWith("{") || text.startsWith("[") -> "json"
        text.contains('=') && !text.contains(' ') -> "form"
        else -> "text"
    }

    /** Strict UTF-8 text with almost no control characters, or null for binary data. */
    private fun text(bytes: ByteArray): String? {
        if (bytes.size > MAX_DECODED) return null
        val decoded = runCatching {
            UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
        }.getOrNull() ?: return null
        if (decoded.isEmpty()) return null
        val control = decoded.count { it.isISOControl() && it != '\n' && it != '\r' && it != '\t' }
        val printable = decoded.count { it.isLetterOrDigit() || it in " <>{}[]\":=,./-_" }
        return decoded.takeIf { control * 50 < decoded.length && printable * 2 > decoded.length }
    }

    private fun gunzip(bytes: ByteArray): ByteArray = GZIPInputStream(bytes.inputStream()).use { it.readNBytes(MAX_DECODED + 1) }
    private fun inflate(bytes: ByteArray, raw: Boolean): ByteArray {
        val inflater = Inflater(raw); inflater.setInput(bytes)
        val out = ByteArrayOutputStream(); val buffer = ByteArray(8192)
        try {
            while (!inflater.finished()) {
                val n = inflater.inflate(buffer)
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) break
                out.write(buffer, 0, n)
                if (out.size() > MAX_DECODED) throw IllegalStateException("too large")
            }
            if (!inflater.finished()) throw IllegalStateException("truncated")
        } finally { inflater.end() }
        return out.toByteArray()
    }

    /**
     * Long random-looking tokens (session IDs, keys, signatures) that do not decode to text: mixed case and digits,
     * high entropy. Hex-only strings and paths are excluded (content hashes and URLs stay readable).
     */
    fun opaqueSecret(raw: String): Boolean {
        if (raw.length < 32 || raw.contains('/') || raw.contains('%')) return false
        if (!raw.any(Char::isUpperCase) || !raw.any(Char::isLowerCase) || !raw.any(Char::isDigit)) return false
        val counts = raw.groupingBy { it }.eachCount().values
        val entropy = -counts.sumOf { c -> val p = c.toDouble() / raw.length; p * Math.log(p) / Math.log(2.0) }
        return entropy >= 4.2
    }

    /** `[MCP: ENCODE steps]content[/MCP]` blocks, applied after placeholders are restored. */
    val MACRO = Regex("\\[MCP: ENCODE ([a-z0-9]+(?:[ ,]+[a-z0-9]+)*)\\]([\\s\\S]*?)\\[/MCP\\]")
    val STEPS = listOf("jwt", "deflate", "zlib", "gzip", "base64", "base64url", "url", "hex")

    /**
     * Applies each step in order: jwt (content = header JSON, newline, payload JSON, optional newline + signature),
     * deflate (raw, as SAML redirect binding), zlib, gzip, base64, base64url (no padding), url, hex. The last step
     * must produce text.
     */
    fun encodeMacros(message: String): String = MACRO.replace(message) { m ->
        val steps = m.groupValues[1].split(',', ' ').filter { it.isNotEmpty() }
        if (steps.isEmpty() || steps.any { it !in STEPS }) throw PrivacyException("ENCODE steps must be among ${STEPS.joinToString(",")}")
        if (steps.drop(1).contains("jwt")) throw PrivacyException("jwt must be the first ENCODE step")
        var bytes = m.groupValues[2].toByteArray(UTF_8); var binary = false
        for (step in steps) {
            when (step) {
                "jwt" -> {
                    val lines = String(bytes, UTF_8).trim().split(Regex("\\r?\\n"), limit = 3)
                    if (lines.size < 2) throw PrivacyException("jwt content needs the header JSON and the payload JSON on separate lines")
                    val enc = Base64.getUrlEncoder().withoutPadding()
                    bytes = (enc.encodeToString(lines[0].trim().toByteArray(UTF_8)) + "." + enc.encodeToString(lines[1].trim().toByteArray(UTF_8)) + "." +
                        (lines.getOrNull(2)?.trim().orEmpty())).toByteArray(UTF_8)
                    binary = false
                }
                "deflate", "zlib" -> {
                    val out = ByteArrayOutputStream()
                    DeflaterOutputStream(out, Deflater(Deflater.DEFAULT_COMPRESSION, step == "deflate")).use { it.write(bytes) }
                    bytes = out.toByteArray(); binary = true
                }
                "gzip" -> { val out = ByteArrayOutputStream(); GZIPOutputStream(out).use { it.write(bytes) }; bytes = out.toByteArray(); binary = true }
                "base64" -> { bytes = Base64.getEncoder().encode(bytes); binary = false }
                "base64url" -> { bytes = Base64.getUrlEncoder().withoutPadding().encode(bytes); binary = false }
                "url" -> { bytes = URLEncoder.encode(String(bytes, UTF_8), UTF_8).replace("+", "%20").toByteArray(UTF_8); binary = false }
                "hex" -> { bytes = bytes.joinToString("") { "%02x".format(it) }.toByteArray(UTF_8); binary = false }
            }
        }
        if (binary) throw PrivacyException("ENCODE must end with a text step (base64, base64url, url or hex)")
        String(bytes, UTF_8)
    }
}
