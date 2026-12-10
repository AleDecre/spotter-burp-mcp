package net.portswigger.mcp.privacy

/**
 * Request bodies the masker cannot inspect (file uploads, binary, compressed) are not shared: each one is replaced
 * by a numbered marker. Text parts of a multipart body stay readable and masked. When the client sends a modified
 * request that still contains a marker, Burp puts the original bytes back from the source request.
 * HTTP messages are handled as Burp strings (one char per byte), so reinsertion is byte-exact.
 */
object OmittedBodies {
    data class Representation(val text: String, val omissions: List<String>, val originals: List<String>)

    private val MARKER = Regex("\\[MCP: (?:PART|REQUEST) BODY OMITTED #([0-9]{1,4}); [^\\]\\r\\n]{0,300}\\]")
    private val SEPARATOR = Regex("\\r?\\n\\r?\\n")
    private const val MAX_PARTS = 500

    fun hasMarkers(text: String) = MARKER.containsMatchIn(text)

    private fun reason(e: PrivacyException) = when (e.message) {
        "This content type is not supported by selective privacy mode" -> "unsupported_content_type"
        "Compressed or transfer-encoded messages are not supported by selective privacy mode" -> "encoded_body"
        "Binary or undecodable message blocked by selective privacy mode" -> "binary_or_undecodable_body"
        else -> throw e
    }

    private fun binary(text: String) = text.any { it == '�' || it < ' ' && it !in "\r\n\t" }
    private fun textualType(type: String?) = type == null || type.startsWith("text/") || type in setOf("application/json", "application/x-www-form-urlencoded", "application/javascript", "application/xml", "application/graphql") || type.endsWith("+json") || type.endsWith("+xml")

    /** Representation of a request for masking. Throws only when even the headers cannot be shared. */
    fun request(message: String): Representation {
        val failure = try { PrivacySession.checkSupported(message); return Representation(message, emptyList(), emptyList()) } catch (e: PrivacyException) { reason(e) }
        val separator = SEPARATOR.find(message) ?: throw PrivacyException("HTTP message has no header/body separator")
        val headers = message.substring(0, separator.range.first)
        val bodyStart = separator.range.last + 1
        val body = message.substring(bodyStart)
        val encoded = Regex("(?im)^Content-Encoding:[ \\t]*(?!identity[ \\t]*\\r?$)\\S").containsMatchIn(headers) || Regex("(?im)^Transfer-Encoding:").containsMatchIn(headers)
        val contentType = Regex("(?im)^Content-Type:[ \\t]*([^\\r\\n]+)").find(headers)?.groupValues?.get(1).orEmpty()
        val boundary = Regex("(?i)boundary=(\"?)([^\";\\r\\n]{1,200})\\1").find(contentType)?.groupValues?.get(2)
        if (!encoded && contentType.trim().lowercase().startsWith("multipart/form-data") && boundary != null) {
            multipart(message.substring(0, bodyStart), body, boundary)?.let { rep ->
                if (runCatching { PrivacySession.checkSupported(rep.text) }.isSuccess) return rep
            }
        }
        // Whole body: keep the (masked) headers readable, never the bytes.
        val validationHeaders = headers.lineSequence().filterNot {
            it.substringBefore(':').lowercase() in setOf("content-type", "content-encoding", "transfer-encoding")
        }.joinToString("\r\n")
        PrivacySession.checkSupported(validationHeaders + "\r\n\r\n")
        val marker = "[MCP: REQUEST BODY OMITTED #1; $failure; ${body.length} bytes; original kept in Burp and restored on send]"
        return Representation(message.substring(0, bodyStart) + marker, listOf("request body #1: $failure"), listOf(body))
    }

    private fun multipart(prefix: String, body: String, boundary: String): Representation? {
        val delimiter = "--$boundary"
        val out = StringBuilder(prefix); val omissions = ArrayList<String>(); val originals = ArrayList<String>()
        var cursor = body.indexOf(delimiter).takeIf { it >= 0 } ?: return null
        out.append(body, 0, cursor)
        var parts = 0
        while (true) {
            val lineEnd = body.indexOf('\n', cursor)
            val afterDelimiter = body.substring(cursor + delimiter.length, if (lineEnd < 0) body.length else lineEnd)
            if (afterDelimiter.startsWith("--") || lineEnd < 0) { out.append(body, cursor, body.length); break }
            val next = body.indexOf("\r\n$delimiter", lineEnd).let { if (it < 0) body.indexOf("\n$delimiter", lineEnd) else it }
            if (next < 0) return null
            if (++parts > MAX_PARTS) return null
            val part = body.substring(lineEnd + 1, next)
            val headerEnd = SEPARATOR.find(part) ?: return null
            val partHeaders = part.substring(0, headerEnd.range.first)
            val partBody = part.substring(headerEnd.range.last + 1)
            val type = Regex("(?im)^Content-Type:[ \\t]*([^;\\r\\n]+)").find(partHeaders)?.groupValues?.get(1)?.trim()?.lowercase()
            out.append(body, cursor, lineEnd + 1).append(partHeaders).append(headerEnd.value)
            if (!textualType(type) || binary(partBody)) {
                originals += partBody
                val n = originals.size
                val label = type ?: "binary"
                omissions += "multipart part #$n: $label, ${partBody.length} bytes"
                out.append("[MCP: PART BODY OMITTED #$n; $label; ${partBody.length} bytes; original kept in Burp and restored on send]")
            } else out.append(partBody)
            cursor = next
            // Keep the line break that precedes the next delimiter.
            val breakLength = if (body.startsWith("\r\n", cursor)) 2 else 1
            out.append(body, cursor, cursor + breakLength); cursor += breakLength
        }
        if (originals.isEmpty()) return null
        return Representation(out.toString(), omissions, originals)
    }

    /** A client-supplied request must be supported text; only bodies with omitted-body or file markers get the binary tolerance. */
    fun checkSendable(message: String) {
        if (!hasMarkers(message) && !hasFiles(message) || runCatching { PrivacySession.checkSupported(message) }.isSuccess) {
            PrivacySession.checkSupported(message); return
        }
        // Whole-body marker: the headers may still declare the original binary/compressed format.
        val separator = SEPARATOR.find(message) ?: throw PrivacyException("HTTP message has no header/body separator")
        val validationHeaders = message.substring(0, separator.range.first).lineSequence().filterNot {
            it.substringBefore(':').lowercase() in setOf("content-type", "content-encoding", "transfer-encoding")
        }.joinToString("\r\n")
        PrivacySession.checkSupported(validationHeaders + "\r\n\r\n")
        if (binary(message.substring(separator.range.last + 1))) throw PrivacyException("Binary or undecodable message blocked by selective privacy mode")
    }

    /** Puts the original bytes of [source] back in place of each marker of [message]. */
    fun reinsert(message: String, source: String): String {
        if (!hasMarkers(message)) return message
        val originals = request(source).originals
        return MARKER.replace(message) { match ->
            originals.getOrNull(match.groupValues[1].toInt() - 1) ?: throw PrivacyException("Omitted body marker does not match the original request; prepare the exchange again")
        }
    }

    /** `[MCP: FILE BASE64 <data>]`: bytes supplied by the client itself (for example a binary or polyglot upload). */
    private val FILE = Regex("\\[MCP: FILE BASE64 ([A-Za-z0-9+/=\\r\\n]{0,$MAX_FILE_BASE64})\\]")
    private const val MAX_FILE_BASE64 = 14_000_000
    fun hasFiles(text: String) = text.contains("[MCP: FILE BASE64 ")

    /** Replaces each `[MCP: FILE BASE64 …]` with its decoded bytes (one char per byte, as Burp strings are). */
    fun insertFiles(message: String): String {
        if (!hasFiles(message)) return message
        val out = FILE.replace(message) { match ->
            val bytes = runCatching { java.util.Base64.getMimeDecoder().decode(match.groupValues[1]) }.getOrNull()
                ?: throw PrivacyException("Invalid base64 in [MCP: FILE BASE64 …]")
            String(bytes, Charsets.ISO_8859_1)
        }
        if (hasFiles(out)) throw PrivacyException("Malformed or oversized [MCP: FILE BASE64 …] marker (maximum $MAX_FILE_BASE64 base64 characters)")
        return out
    }

    /**
     * Multipart framing needs CRLF. Clients often write LF only: lone LFs in a multipart body become CRLF.
     * Call before reinserting omitted parts or files, so their bytes are never touched.
     */
    fun normalizeMultipart(message: String): String {
        val separator = SEPARATOR.find(message) ?: return message
        if (!Regex("(?im)^Content-Type:[ \\t]*multipart/").containsMatchIn(message.substring(0, separator.range.first))) return message
        val bodyStart = separator.range.last + 1
        return message.substring(0, bodyStart) + message.substring(bodyStart).replace(Regex("(?<!\\r)\\n"), "\r\n")
    }
}
