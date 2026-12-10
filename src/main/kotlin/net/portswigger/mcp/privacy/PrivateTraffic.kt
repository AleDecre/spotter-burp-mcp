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
                val items = mutableListOf<Component>(JMenuItem("Share selected exchanges with MCP privacy").apply {
                    addActionListener {
                        selected.forEach { item -> runCatching { add("selected", item.request(), item.response()) } }
                    }
                })
                items.add(JMenuItem("Copy masked target for MCP prompt").apply {
                    toolTipText = "Copies https://__MCP_…_HOST_…__/ — the placeholder the MCP client sees for this host. The real host stays in Burp."
                    addActionListener {
                        val requests = selected.map { it.request() }
                        val eventId = config.activity.begin("local_copy_masked_target")
                        val generation = config.privacySession.viewGeneration()
                        object : SwingWorker<String, Unit>() {
                            override fun doInBackground() = requests.map { PrivateTargets.maskedTarget(config, it) }.distinct().joinToString("\n")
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
                                    JOptionPane.showMessageDialog(null, "Masked target copy failed [${failure.code}].\n${failure.message}\nClipboard was not replaced.", "MCP privacy", JOptionPane.ERROR_MESSAGE)
                                }
                            }
                        }.execute()
                    }
                })
                for ((part, label) in listOf("exchange" to "Copy masked exchange + MCP reference", "request" to "Copy masked request + MCP reference", "response" to "Copy masked response + MCP reference")) {
                    items.add(JMenuItem(label).apply {
                        isEnabled = selected.size == 1 && (part != "response" || selected.first().response() != null)
                        addActionListener {
                            val item = selected.first()
                            val eventId = config.activity.begin("local_copy_masked")
                            val generation = config.privacySession.viewGeneration()
                            object : SwingWorker<String, Unit>() {
                                override fun doInBackground() = PrivateSharing.create(config, item.request(), item.response(), part)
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
                                        JOptionPane.showMessageDialog(null, "Masked copy failed [${failure.code}].\n${failure.message}\nClipboard was not replaced.", "MCP privacy", JOptionPane.ERROR_MESSAGE)
                                    }
                                }
                            }.execute()
                        }
                    })
                }
                return items
            }
        })
    }
}
