package net.portswigger.mcp.privacy

/** Test reader for the plain-text clipboard format (burp-mcp-masked-exchange-v2). */
class SharedCopy(val text: String) {
    init { require(text.startsWith(PrivateSharing.FORMAT + "\n")) { text.take(200) } }
    private val header = text.substringBefore("----- BEGIN MASKED ")
    fun field(name: String): String? = header.lines().firstOrNull { it.startsWith("$name: ") }?.removePrefix("$name: ")
    fun fields(name: String): List<String> = header.lines().filter { it.startsWith("$name: ") }.map { it.removePrefix("$name: ") }
    val reference: String get() = field("reference")!!
    fun section(name: String): String? {
        val begin = "----- BEGIN MASKED $name -----\n"
        val start = text.indexOf(begin).takeIf { it >= 0 } ?: return null
        val end = text.lastIndexOf("\n----- END MASKED $name -----\n")
        return text.substring(start + begin.length, end)
    }
    val request: String? get() = section("REQUEST")
    val response: String? get() = section("RESPONSE")
}

fun pageContent(page: String): String {
    require(page.startsWith("[masked document ")) { page.take(200) }
    return page.substringAfter("]\n")
}
