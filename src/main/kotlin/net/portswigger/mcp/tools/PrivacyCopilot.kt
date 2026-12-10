package net.portswigger.mcp.tools

/**
 * Helpers of the copilot tools (variant anomalies, recent activity, coverage). They read raw traffic only to compute
 * closed-vocabulary flags and counts: no original text is ever returned from here.
 */
internal object Copilot {
    /** Error signatures of stacks, SQL and template engines: a fixed vocabulary, so a hit reveals nothing chosen by the client. */
    val ERROR_SIGNATURE = Regex("(?i)(exception\\b|stack ?trace|traceback \\(most recent|\\bsyntax error|sqlstate|sql syntax|ORA-\\d{5}|mysql_|pg_query|sqlite3?\\.|odbc|" +
        "unterminated|unexpected (end|token)|fatal error|warning: [a-z_]+\\(|\\bat [a-z0-9_.$]+\\([a-z0-9_]+\\.java:\\d+\\)|internal server error|undefined (index|variable|method)|nullreference)")
    private val STATIC = Regex("(?i)\\.(png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|css|map|mp4|webm|mp3|pdf)$")
    private val ID_SEGMENT = Regex("(?i)^([0-9]+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,}|(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{24,})$")
    private val PLACEHOLDER_SEGMENT = Regex(net.portswigger.mcp.privacy.HttpMasker.TOKEN_PATTERN)

    fun error(body: String?) = body != null && ERROR_SIGNATURE.containsMatchIn(body.take(200_000))
    fun static(path: String, type: String) = type in setOf("image", "font", "css") || STATIC.containsMatchIn(path.substringBefore('?'))
    /** Endpoint of a path: query dropped, identifier-like segments (numbers, UUIDs, long tokens, placeholders) become {id}. */
    fun endpoint(path: String, placeholders: Boolean = true): String = path.substringBefore('?').substringBefore('#').split('/').joinToString("/") {
        when {
            PLACEHOLDER_SEGMENT.matches(it) -> if (placeholders) "{id}" else it
            ID_SEGMENT.matches(it) -> "{id}"
            else -> it
        }
    }.ifEmpty { "/" }

    data class Variant(val index: Int, val status: Int?, val bytes: Int, val ms: Long, val reference: String, val contains: Boolean?, val error: Boolean, val reflected: Boolean)

    /** Anomaly flags of each variant against the batch baseline (most common status, median size and time). */
    fun flags(all: List<Variant>): Map<Int, List<String>> {
        val answered = all.filter { it.status != null }
        val status = answered.groupingBy { it.status }.eachCount().maxByOrNull { it.value }?.key
        val bytes = answered.map { it.bytes }.sorted().let { if (it.isEmpty()) 0 else it[it.size / 2] }
        val ms = answered.map { it.ms }.sorted().let { if (it.isEmpty()) 0L else it[it.size / 2] }
        // A page that always shows error text (a debug footer, a help page) is the baseline, not an anomaly.
        val errorBaseline = all.size >= 3 && answered.count { it.error } * 2 > answered.size
        return all.associate { v ->
            v.index to buildList {
                if (v.status == null) add("noresp")
                else {
                    if (v.status != status) add("status")
                    if (kotlin.math.abs(v.bytes - bytes) > maxOf(50, bytes / 10)) add("size")
                    if (v.ms > 3 * ms + 1000) add("slow")
                }
                if (v.error && !errorBaseline) add("error")
                if (v.reflected) add("reflect")
                if (v.contains == true) add("contains")
            }
        }
    }

    /** Compact batch result: baseline header, anomalous variants (or all), then the normal ones as ranges. */
    fun variants(all: List<Variant>, onlyAnomalies: Boolean, withContains: Boolean): String {
        val flags = flags(all)
        val answered = all.filter { it.status != null }
        val status = answered.groupingBy { it.status }.eachCount().maxByOrNull { it.value }
        val shownAll = !onlyAnomalies || all.size < 3
        val anomalies = all.filter { flags[it.index].orEmpty().isNotEmpty() }
        val out = StringBuilder("[variants: ").append(all.size)
        if (status != null) out.append("; baseline status ").append(status.key).append(" (").append(status.value).append('/').append(all.size).append("), ~")
            .append(answered.map { it.bytes }.sorted()[answered.size / 2]).append(" bytes, ~").append(answered.map { it.ms }.sorted()[answered.size / 2]).append(" ms")
        out.append("; ").append(anomalies.size).append(if (anomalies.size == 1) " anomaly" else " anomalies")
        out.append("; columns: # status bytes ms reference").append(if (withContains) " contains" else "").append(" flags]\n")
        (if (shownAll) all else anomalies).forEach { v ->
            out.append(v.index).append(' ').append(v.status ?: "-").append(' ').append(v.bytes).append(' ').append(v.ms).append(' ').append(v.reference)
            if (withContains) out.append(' ').append(when (v.contains) { true -> "yes"; false -> "no"; null -> "?" })
            out.append(' ').append(flags[v.index].orEmpty().joinToString(",").ifEmpty { "-" }).append('\n')
        }
        if (!shownAll) {
            val normal = all.filter { flags[it.index].orEmpty().isEmpty() }.map { it.index }
            if (normal.isNotEmpty()) out.append("normal: ").append(ranges(normal)).append(" (list source=batch for their references)\n")
        }
        return out.toString()
    }
    fun ranges(numbers: List<Int>): String {
        val out = ArrayList<String>(); var i = 0
        while (i < numbers.size) {
            var j = i
            while (j + 1 < numbers.size && numbers[j + 1] == numbers[j] + 1) j++
            out += if (j > i) "${numbers[i]}-${numbers[j]}" else "${numbers[i]}"
            i = j + 1
        }
        return out.joinToString(",")
    }

    /** One replay of a request as another identity. [reference] is set only where the exchange is worth reading. */
    data class AccessCell(val status: Int?, val bytes: Int, val outcome: String, val reference: String? = null)
    /** One request of the matrix: the owner's stored response and one cell per identity, or the reason it was not replayed. */
    data class AccessRow(val reference: String, val method: String, val path: String, val ownerStatus: Int?, val ownerBytes: Int,
        val cells: List<AccessCell> = emptyList(), val skipped: String? = null)

    /**
     * Outcome of a replay against the owner's stored response, as a closed vocabulary: noresp, denied (401/403), error (5xx),
     * nobase (nothing to compare with), same (identical body), similar (same status, size within 10%), differs, redirect, other.
     */
    fun access(ownerStatus: Int?, ownerBytes: Int, status: Int?, bytes: Int, identical: Boolean): String = when {
        status == null -> "noresp"
        status == 401 || status == 403 -> "denied"
        status >= 500 -> "error"
        ownerStatus == null -> "nobase"
        status == ownerStatus -> if (identical) "same" else if (kotlin.math.abs(bytes - ownerBytes) <= ownerBytes / 10) "similar" else "differs"
        status in 300..399 -> "redirect"
        else -> "other"
    }
    /** Another identity got what the owner got: a lead for broken access control, not a verdict. */
    fun lead(ownerStatus: Int?, outcome: String) = ownerStatus != null && ownerStatus in 200..299 && (outcome == "same" || outcome == "similar")

    /** The access matrix as a Markdown table (it can be saved as is): one row per request, one column per identity. */
    fun matrix(host: String, columns: List<String>, legend: List<String>, rows: List<AccessRow>): String {
        val tested = rows.filter { it.skipped == null }
        val leads = tested.sumOf { r -> r.cells.count { lead(r.ownerStatus, it.outcome) } }
        val out = StringBuilder("[access matrix of ").append(host).append(": ").append(tested.size).append(if (tested.size == 1) " request" else " requests").append(" × ")
            .append(columns.size).append(if (columns.size == 1) " identity" else " identities").append(", ").append(tested.sumOf { it.cells.size }).append(" sent, ")
            .append(leads).append(if (leads == 1) " lead" else " leads")
        if (tested.size < rows.size) out.append(", ").append(rows.size - tested.size).append(" skipped")
        if (legend.isNotEmpty()) out.append("; ").append(legend.joinToString(", "))
        out.append("]\n| reference | method | path | owner | ").append(columns.joinToString(" | ")).append(" |\n|").append("---|".repeat(4 + columns.size)).append('\n')
        fun cell(text: String) = text.replace("|", "\\|")
        rows.forEach { r ->
            out.append("| ").append(r.reference).append(" | ").append(r.method).append(" | ").append(cell(r.path)).append(" | ")
                .append(r.ownerStatus?.let { "$it ${r.ownerBytes}b" } ?: "-")
            columns.indices.forEach { i ->
                out.append(" | ")
                val c = r.cells.getOrNull(i)
                if (c == null) { if (i == 0 && r.skipped != null) out.append("skip:").append(r.skipped) } else {
                    out.append(c.status ?: "-").append(' ').append(c.outcome)
                    if (lead(r.ownerStatus, c.outcome)) out.append(" lead")
                    if (c.outcome in setOf("differs", "other", "nobase")) out.append(' ').append(c.bytes).append('b')
                    c.reference?.let { out.append(' ').append(it) }
                }
            }
            out.append(" |\n")
        }
        return out.toString()
    }

    /** Activity cursor: last seen Proxy, captured-traffic and Organizer IDs. */
    data class Cursor(val proxy: Int, val captured: Int, val organizer: Int) {
        override fun toString() = "p${proxy}c${captured}o$organizer"
        companion object {
            private val FORMAT = Regex("p(-?\\d+)c(-?\\d+)o(-?\\d+)")
            fun parse(text: String): Cursor = FORMAT.matchEntire(text.trim())?.let { m -> Cursor(m.groupValues[1].toInt(), m.groupValues[2].toInt(), m.groupValues[3].toInt()) }
                ?: throw net.portswigger.mcp.privacy.PrivacyException("since must be a cursor returned by privacy_recent_activity (like p120c4o9)")
        }
    }
}
