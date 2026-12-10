package net.portswigger.mcp.privacy

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.HttpService
import kotlinx.serialization.Serializable
import java.util.Base64
import burp.api.montoya.core.ToolType
import burp.api.montoya.http.handler.*
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.ui.contextmenu.ContextMenuEvent
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider
import java.awt.Component
import javax.swing.JMenuItem
import javax.swing.SwingWorker
import javax.swing.JOptionPane
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import net.portswigger.mcp.config.McpConfig

/** Bounded local evidence, including requests sent outside Proxy. Never exported raw. */
class PrivateTraffic {
    data class Entry(val id: Int, val source: String, val request: HttpRequest, val response: HttpResponse?, val size: Int)
    @Serializable data class StoredEntry(val id: Int, val source: String, val host: String, val port: Int, val secure: Boolean, val request: String, val response: String?)
    @Serializable data class State(val nextId: Int, val entries: List<StoredEntry>)
    var onChange: () -> Unit = {}
    @Synchronized fun snapshot() = State(nextId, entries.values.map {
        val service = it.request.httpService()
        StoredEntry(it.id, it.source, service.host(), service.port(), service.secure(),
            Base64.getEncoder().encodeToString(it.request.toByteArray().bytes),
            it.response?.let { r -> Base64.getEncoder().encodeToString(r.toByteArray().bytes) })
    })
    companion object {
        const val HOTKEY = "Ctrl+Alt+M"
        fun fromState(state: State): PrivateTraffic {
            require(state.nextId >= 0 && state.nextId < Int.MAX_VALUE && state.entries.size <= 500)
            val result = PrivateTraffic(); result.nextId = state.nextId
            state.entries.forEach { item ->
                require(item.id > 0 && item.id <= state.nextId && !result.entries.containsKey(item.id))
                require(item.source in setOf("repeater", "intruder", "scanner", "extensions", "selected"))
                require(item.host.isNotBlank() && item.host.length <= 253 && item.port in 1..65535)
                require(item.request.length <= 90_000_000 && (item.response?.length ?: 0) <= 90_000_000)
                val service = HttpService.httpService(item.host, item.port, item.secure)
                val request = HttpRequest.httpRequest(service, burp.api.montoya.core.ByteArray.byteArray(*Base64.getDecoder().decode(item.request)))
                val response = item.response?.let { HttpResponse.httpResponse(burp.api.montoya.core.ByteArray.byteArray(*Base64.getDecoder().decode(it))) }
                val size = request.toString().length.toLong() + (response?.toString()?.length ?: 0)
                require(result.characters + size <= 32_000_000)
                result.entries[item.id] = Entry(item.id, item.source, request, response, size.toInt()); result.characters += size
            }
            return result
        }
    }
    private val entries = LinkedHashMap<Int, Entry>()
    private var nextId = 0
    private var characters = 0L
    @Synchronized fun add(source: String, request: HttpRequest, response: HttpResponse?): Int? {
        val size = request.toString().length.toLong() + (response?.toString()?.length ?: 0)
        if (size > 32_000_000) return null
        while (entries.size >= 500 || characters + size > 32_000_000) {
            val oldest = entries.entries.first(); characters -= oldest.value.size; entries.remove(oldest.key)
        }
        val id = ++nextId
        entries[id] = Entry(id, source, request, response, size.toInt()); characters += size
        onChange(); return id
    }
    /** The entry of [source] holding exactly this exchange, or a new one (a Repeater tab read again is not stored twice). */
    @Synchronized fun findOrAdd(source: String, request: HttpRequest, response: HttpResponse?): Int? {
        val text = request.toString(); val answer = response?.toString()
        entries.values.lastOrNull { it.source == source && it.request.toString() == text && it.response?.toString() == answer }?.let { return it.id }
        return add(source, request, response)
    }
    @Synchronized fun list(source: String): List<Entry> = entries.values.filter { source == "captured" || it.source == source }
    @Synchronized fun get(id: Int): Entry? = entries[id]
    @Synchronized fun clear() { entries.clear(); characters = 0; onChange() }

    fun install(api: MontoyaApi, config: McpConfig) {
        api.http().registerHttpHandler(object : HttpHandler {
            override fun handleHttpRequestToBeSent(request: HttpRequestToBeSent): RequestToBeSentAction = RequestToBeSentAction.continueWith(request)
            override fun handleHttpResponseReceived(response: HttpResponseReceived): ResponseReceivedAction {
                // Observation must never affect Burp traffic, including unsupported HTTP formats.
                runCatching {
                    val source = when (response.toolSource().toolType()) {
                        ToolType.REPEATER -> "repeater"
                        ToolType.INTRUDER -> "intruder"
                        ToolType.SCANNER -> "scanner"
                        ToolType.EXTENSIONS -> "extensions"
                        else -> null
                    }
                    if (source != null) add(source, response.initiatingRequest(), response)
                }
                return ResponseReceivedAction.continueWith(response)
            }
        })
        api.userInterface().registerContextMenuItemsProvider(object : ContextMenuItemsProvider {
            override fun provideMenuItems(event: ContextMenuEvent): List<Component> {
                val selected = event.selectedRequestResponses().ifEmpty {
                    event.messageEditorRequestResponse().map { listOf(it.requestResponse()) }.orElse(emptyList())
                }
                if (selected.isEmpty()) return emptyList()
                /** Prepares the text off the UI thread; the clipboard is replaced only when everything succeeded. */
                fun copyItem(label: String, tip: String, enabled: Boolean, activity: String, produce: () -> String) = JMenuItem(label).apply {
                    toolTipText = tip; isEnabled = enabled
                    addActionListener {
                        val eventId = config.activity.begin(activity)
                        val generation = config.privacySession.viewGeneration()
                        object : SwingWorker<String, Unit>() {
                            override fun doInBackground() = produce()
                            override fun done() {
                                var clipboardPhase = false
                                try {
                                    val text = get()
                                    if (!config.privacyEnabled || generation != config.privacySession.viewGeneration()) throw PrivacyException("Privacy session changed while copying")
                                    clipboardPhase = true
                                    Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
                                    config.activity.finish(eventId, "COPIED")
                                } catch (e: Exception) {
                                    val failure = PrivateCopyErrors.describe(e, clipboardPhase)
                                    config.activity.finish(eventId, "BLOCKED: ${failure.code}")
                                    JOptionPane.showMessageDialog(null, "$label failed [${failure.code}].\n${failure.message}\nClipboard was not replaced.", "MCP privacy", JOptionPane.ERROR_MESSAGE)
                                }
                            }
                        }.execute()
                    }
                }
                val requests = selected.map { it.request() }
                val one = selected.first()
                // Text selected in a message editor: byte offsets of the request or of the response.
                val editor = event.messageEditorRequestResponse().orElse(null)
                val range = editor?.selectionOffsets()?.orElse(null)?.takeIf { it.endIndexExclusive() > it.startIndexInclusive() }
                val inResponse = editor?.selectionContext() == burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse.SelectionContext.RESPONSE
                val items = mutableListOf<Component>(
                    copyItem("Copy masked target for MCP prompt",
                        "Copies https://__MCP_…_HOST_…__/ — the placeholder the MCP client sees for this host. The real host stays in Burp.",
                        true, "local_copy_masked_target") { requests.map { PrivateTargets.maskedTarget(config, it) }.distinct().joinToString("\n") },
                    copyItem("Copy MCP reference",
                        "Copies one line: the reference of this exchange and its masked URL. The agent reads the rest through MCP.",
                        selected.size == 1, "local_copy_reference") { PrivateSharing.reference(config, one.request(), one.response()) },
                    copyItem("Copy masked selection + MCP reference",
                        "Copies the reference and only the text you selected, masked.",
                        selected.size == 1 && range != null, "local_copy_masked") {
                        val bytes = if (inResponse) one.response()?.toByteArray() else one.request().toByteArray()
                        fun chars(byteOffset: Int) = if (bytes == null || byteOffset <= 0) 0 else bytes.subArray(0, minOf(byteOffset, bytes.length())).toString().length
                        PrivateSharing.selection(config, one.request(), one.response(), inResponse, chars(range!!.startIndexInclusive()), chars(range.endIndexExclusive()))
                    })
                return items
            }
        })
        // Ctrl+Alt+M copies the MCP reference of the selected item (Burp 2026.7+). An older Burp has only the context menu.
        // Burp's hotkeys are global: one registration covers tables and editors (several would collide with each other).
        val handler = burp.api.montoya.ui.hotkey.HotKeyHandler { event ->
            val selected = runCatching { event.selectedRequestResponses() }.getOrDefault(emptyList()).ifEmpty {
                event.messageEditorRequestResponse().map { listOf(it.requestResponse()) }.orElse(emptyList())
            }
            if (selected.size == 1) copyReference(config, selected.first())
        }
        runCatching { api.userInterface().registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKey.hotKey("Copy MCP reference", HOTKEY), handler) }
            .recoverCatching { api.userInterface().registerHotKeyHandler(burp.api.montoya.ui.hotkey.HotKeyContext.HTTP_MESSAGE_EDITOR, HOTKEY, handler) }
    }

    /** Copies the MCP reference line of one item, off the UI thread; the clipboard is replaced only on success. */
    private fun copyReference(config: McpConfig, item: burp.api.montoya.http.message.HttpRequestResponse) {
        val eventId = config.activity.begin("local_copy_reference_hotkey")
        val generation = config.privacySession.viewGeneration()
        object : SwingWorker<String, Unit>() {
            override fun doInBackground() = PrivateSharing.reference(config, item.request(), item.response())
            override fun done() {
                try {
                    val text = get()
                    if (!config.privacyEnabled || generation != config.privacySession.viewGeneration()) throw PrivacyException("Privacy session changed while copying")
                    Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
                    config.activity.finish(eventId, "COPIED")
                } catch (e: Exception) {
                    val failure = PrivateCopyErrors.describe(e, false)
                    config.activity.finish(eventId, "BLOCKED: ${failure.code}")
                    JOptionPane.showMessageDialog(null, "Copy MCP reference failed [${failure.code}].\n${failure.message}\nClipboard was not replaced.", "MCP privacy", JOptionPane.ERROR_MESSAGE)
                }
            }
        }.execute()
    }
}
