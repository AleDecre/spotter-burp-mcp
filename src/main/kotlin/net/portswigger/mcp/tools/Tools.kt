// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.PAUSED
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING
import burp.api.montoya.collaborator.InteractionFilter
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.requests.HttpRequest
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.schema.encodeHistoryItem
import net.portswigger.mcp.schema.toSerializableForm
import net.portswigger.mcp.security.DataAccessSecurity
import net.portswigger.mcp.security.DataAccessType
import net.portswigger.mcp.security.HttpRequestSecurity
import net.portswigger.mcp.security.filterConfigCredentials
import java.awt.KeyboardFocusManager
import java.security.MessageDigest
import java.net.URI
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.regex.Pattern
import javax.swing.JTextArea

private suspend fun checkDataAccessOrDeny(
    accessType: DataAccessType, config: McpConfig, api: MontoyaApi, logMessage: String
): Boolean {
    val allowed = DataAccessSecurity.checkDataAccessPermission(accessType, config)
    if (!allowed) {
        api.logging().logToOutput("MCP $logMessage access denied")
        return false
    }
    api.logging().logToOutput("MCP $logMessage access granted")
    return true
}

private fun buildHttp2HeaderList(
    pseudoHeaders: Map<String, String>, headers: Map<String, String>
): List<HttpHeader> {
    val orderedPseudoHeaderNames = listOf(":scheme", ":method", ":path", ":authority")

    val fixedPseudoHeaders = LinkedHashMap<String, String>().apply {
        orderedPseudoHeaderNames.forEach { name ->
            val value = pseudoHeaders[name.removePrefix(":")] ?: pseudoHeaders[name]
            if (value != null) {
                put(name, value)
            }
        }

        pseudoHeaders.forEach { (key, value) ->
            val properKey = if (key.startsWith(":")) key else ":$key"
            if (!containsKey(properKey)) {
                put(properKey, value)
            }
        }
    }

    return (fixedPseudoHeaders + headers).map { HttpHeader.httpHeader(it.key.lowercase(), it.value) }
}

/**
 * Normalizes HTTP request line endings from MCP clients.
 *
 * MCP clients (e.g. Claude Code) often emit `\r\n` as the 4-character literal
 * sequence backslash-r-backslash-n in JSON tool parameters rather than actual
 * CR (0x0D) + LF (0x0A) bytes. The resulting text parses as a single line,
 * which strict servers (e.g. Apache-Coyote) reject with 400 Bad Request and
 * which Burp/Montoya may "repair" by injecting headers after the body
 * separator.
 *
 * Normalization is applied only to the request prelude (request line and
 * headers, up to and including the first blank line). The body is preserved
 * verbatim so that legitimate escape sequences in bodies — e.g. `\n` inside a
 * JSON string literal — and binary payloads remain byte-exact. If no blank
 * line is present, the entire content is treated as prelude.
 */
internal fun normalizeHttpContent(content: String): String {
    val preludeEnd = findPreludeEnd(content) ?: return normalizePrelude(content)
    return normalizePrelude(content.substring(0, preludeEnd)) + content.substring(preludeEnd)
}

private val BLANK_LINE_MARKERS = listOf(
    "\r\n\r\n",         // actual CRLF blank line
    "\n\n",              // actual LF blank line
    "\\r\\n\\r\\n",     // literal CRLF blank line
    "\\n\\n",            // literal LF blank line
)

private fun findPreludeEnd(content: String): Int? {
    var bestStart = -1
    var bestLen = 0
    for (marker in BLANK_LINE_MARKERS) {
        val idx = content.indexOf(marker)
        if (idx >= 0 && (bestStart < 0 || idx < bestStart)) {
            bestStart = idx
            bestLen = marker.length
        }
    }
    return if (bestStart < 0) null else bestStart + bestLen
}

private fun normalizePrelude(prelude: String): String = prelude
    .replace("\\r\\n", "\n")   // Literal \r\n escape sequences → LF
    .replace("\\n", "\n")      // Remaining literal \n → LF
    .replace("\\r", "")        // Remaining literal \r → remove
    .replace("\r", "")          // Actual CR → remove
    .replace("\n", "\r\n")      // All LF → proper CRLF

fun Server.registerTools(api: MontoyaApi, config: McpConfig) {
    setPrivacyPolicy { config.privacyEnabled }
    setActivityLog(config.activity)
    registerPrivacyTools(api, config)
    val managedAudits = ConcurrentHashMap<String, Pair<String, burp.api.montoya.scanner.audit.Audit>>()

    mcpTool<SendScopedHttp2ToOrganizer>("Send an in-scope HTTPS request with Burp approval and store the request and response in Organizer with notes. Returns only status and response body.") {
        val uri = checkedHttpsUri(url)
        require(method.matches(Regex("[A-Z]+"))) { "Invalid method" }
        require(headers.keys.none { it.startsWith(":") || it.equals("host", true) }) { "Host and pseudo headers are not allowed" }
        require(api.scope().isInScope(uri.toASCIIString())) { "URL is outside Burp project scope" }
        val port = if (uri.port == -1) 443 else uri.port
        val service = HttpService.httpService(uri.host, port, true)
        val pseudo = mapOf("method" to method, "scheme" to "https", "authority" to uri.rawAuthority, "path" to (uri.rawPath.ifEmpty { "/" } + (uri.rawQuery?.let { "?$it" } ?: "")))
        val request = HttpRequest.http2Request(service, buildHttp2HeaderList(pseudo, headers), body)
        val allowed = HttpRequestSecurity.checkHttpRequestPermission(uri.host, port, config, request.toString(), api)
        if (!allowed) return@mcpTool "Send HTTP request denied by Burp Suite"
        currentCoroutineContext().ensureActive()
        val result = api.http().sendRequest(request, HttpMode.HTTP_2) ?: return@mcpTool "<no response>"
        val response = result.response() ?: return@mcpTool "<no response>"
        api.organizer().sendToOrganizer(result.withAnnotations(burp.api.montoya.core.Annotations.annotations(notes)))
        Json.encodeToString(ScopedResponse(response.statusCode().toInt(), response.bodyToString()))
    }

    mcpTool<SendScopedHttp2Request>("Send a scoped HTTPS request through Burp and return status and body as JSON. Burp's project scope and request approval are enforced.") {
        val uri = checkedHttpsUri(url)
        require(method.matches(Regex("[A-Z]+"))) { "Invalid method" }
        require(headers.keys.none { it.startsWith(":") || it.equals("host", true) }) { "Host and pseudo headers are not allowed" }
        require(api.scope().isInScope(uri.toASCIIString())) { "URL is outside Burp project scope" }
        val port = if (uri.port == -1) 443 else uri.port
        val service = HttpService.httpService(uri.host, port, true)
        val pseudo = mapOf("method" to method, "scheme" to "https", "authority" to uri.rawAuthority, "path" to (uri.rawPath.ifEmpty { "/" } + (uri.rawQuery?.let { "?$it" } ?: "")))
        val request = HttpRequest.http2Request(service, buildHttp2HeaderList(pseudo, headers), body)
        val allowed = HttpRequestSecurity.checkHttpRequestPermission(uri.host, port, config, request.toString(), api)
        if (!allowed) return@mcpTool "Send HTTP request denied by Burp Suite"
        currentCoroutineContext().ensureActive()
        val result = api.http().sendRequest(request, HttpMode.HTTP_2)?.response() ?: return@mcpTool "<no response>"
        Json.encodeToString(ScopedResponse(result.statusCode().toInt(), result.bodyToString()))
    }

    mcpTool<SendHttp1Request>("Issues an HTTP/1.1 request and returns the response.") {
        val allowed = HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, content, api)
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/1.1 request: $targetHostname:$targetPort")

        val fixedContent = normalizeHttpContent(content)

        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        currentCoroutineContext().ensureActive()
        val response = api.http().sendRequest(request)

        response?.toString() ?: "<no response>"
    }

    mcpTool<SendHttp2Request>("Issues an HTTP/2 request and returns the response. Do NOT pass headers to the body parameter.") {
        val http2RequestDisplay = buildString {
            pseudoHeaders.forEach { (key, value) ->
                val headerName = if (key.startsWith(":")) key else ":$key"
                appendLine("$headerName: $value")
            }
            headers.forEach { (key, value) ->
                appendLine("$key: $value")
            }
            if (requestBody.isNotBlank()) {
                appendLine()
                append(requestBody)
            }
        }

        val allowed = HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, http2RequestDisplay, api)
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/2 request: $targetHostname:$targetPort")

        val headerList = buildHttp2HeaderList(pseudoHeaders, headers)

        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        currentCoroutineContext().ensureActive()
        val response = api.http().sendRequest(request, HttpMode.HTTP_2)

        response?.toString() ?: "<no response>"
    }

    mcpUnitTool<CreateRepeaterTab>("Creates an HTTP/1.1 Repeater tab with the specified raw HTTP request and optional tab name. Make sure to use carriage returns appropriately. Prefer create_repeater_tab_http2 for modern web targets that speak HTTP/2.") {
        val fixedContent = normalizeHttpContent(content)
        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        api.repeater().sendToRepeater(request, tabName)
    }

    mcpUnitTool<CreateRepeaterTabHttp2>("Creates an HTTP/2 Repeater tab with the specified HTTP/2 request and optional tab name. Use this by default for modern web targets. Do NOT pass headers to the body parameter.") {
        val headerList = buildHttp2HeaderList(pseudoHeaders, headers)
        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        api.repeater().sendToRepeater(request, tabName)
    }

    mcpUnitTool<SendToIntruder>("Sends an HTTP request to Intruder with the specified HTTP request and optional tab name. Make sure to use carriage returns appropriately.") {
        val fixedContent = normalizeHttpContent(content)
        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        api.intruder().sendToIntruder(request, tabName)
    }

    mcpTool<UrlEncode>("URL encodes the input string") {
        api.utilities().urlUtils().encode(content)
    }

    mcpTool<UrlDecode>("URL decodes the input string") {
        api.utilities().urlUtils().decode(content)
    }

    mcpTool<Base64Encode>("Base64 encodes the input string") {
        api.utilities().base64Utils().encodeToString(content)
    }

    mcpTool<Base64Decode>("Base64 decodes the input string") {
        api.utilities().base64Utils().decode(content).toString()
    }

    mcpTool<GenerateRandomString>("Generates a random string of specified length and character set") {
        api.utilities().randomUtils().randomString(length, characterSet)
    }

    mcpTool(
        "output_project_options",
        "Outputs current project-level configuration in JSON format. You can use this to determine the schema for available config options."
    ) {
        val json = api.burpSuite().exportProjectOptionsAsJson()
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    mcpTool(
        "output_user_options",
        "Outputs current user-level configuration in JSON format. You can use this to determine the schema for available config options."
    ) {
        val json = api.burpSuite().exportUserOptionsAsJson()
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    val toolingDisabledMessage =
        "User has disabled configuration editing. They can enable it in the MCP tab in Burp by selecting 'Enable tools that can edit your config'"

    mcpTool<SetProjectOptions>("Sets project-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know what the schema is. Make sure the JSON has a top level 'user_options' object!") {
        if (config.configEditingTooling) {
            api.logging().logToOutput("Setting project-level configuration: $json")
            api.burpSuite().importProjectOptionsFromJson(json)

            "Project configuration has been applied"
        } else {
            toolingDisabledMessage
        }
    }


    mcpTool<SetUserOptions>("Sets user-level configuration in JSON format. This will be merged with existing configuration. Make sure to export before doing this, so you know what the schema is. Make sure the JSON has a top level 'project_options' object!") {
        if (config.configEditingTooling) {
            api.logging().logToOutput("Setting user-level configuration: $json")
            api.burpSuite().importUserOptionsFromJson(json)

            "User configuration has been applied"
        } else {
            toolingDisabledMessage
        }
    }

    if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
        mcpTool<StartHistoryAudit>("Start a Burp Scanner audit from one in-scope proxy history request. Active mode generates attack traffic and uses Burp's Scanner configuration and resource limits.") {
            require(mode == "passive" || mode == "active") { "mode must be passive or active" }
            val entry = api.proxy().history().firstOrNull { it.id() == historyId } ?: return@mcpTool "History item not found"
            val request = entry.request()
            require(request.isInScope && api.scope().isInScope(request.url())) { "History request is outside Burp scope" }
            val service = request.httpService()
            val allowed = HttpRequestSecurity.checkHttpRequestPermission(service.host(), service.port(), config, "Burp Scanner audit mode=$mode\n${request}", api)
            if (!allowed) return@mcpTool "Audit request denied by Burp Suite"
            val auditType = if (mode == "active") burp.api.montoya.scanner.BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS else burp.api.montoya.scanner.BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS
            val audit = api.scanner().startAudit(burp.api.montoya.scanner.AuditConfiguration.auditConfiguration(auditType))
            val id = UUID.randomUUID().toString()
            try { audit.addRequest(request) } catch (e: Exception) { audit.delete(); throw e }
            managedAudits[id] = mode to audit
            Json.encodeToString(ManagedAudit(id, mode, audit.statusMessage(), audit.requestCount(), audit.errorCount(), audit.issues().size))
        }
        mcpTool<GetManagedAudit>("Read status and counts for an audit started in this MCP session. IDs are not persistent across reconnects.") {
            val (auditMode, audit) = managedAudits[id] ?: return@mcpTool "Managed audit not found"
            Json.encodeToString(ManagedAudit(id, auditMode, audit.statusMessage(), audit.requestCount(), audit.errorCount(), audit.issues().size))
        }
        mcpTool<StopManagedAudit>("Stop and delete an audit started by this MCP server.") {
            val entry = managedAudits[id] ?: return@mcpTool "Managed audit not found"
            val audit = entry.second
            audit.delete()
            managedAudits.remove(id, entry)
            "Managed audit deleted"
        }
        mcpTool<ListIssueSummaries>("List scanner issue summaries with pagination, excluding HTTP messages. Use the issue index and fingerprint to read evidence.") {
            require(offset >= 0 && count in 1..100) { "Invalid offset or count (1..100)" }
            val issues = api.siteMap().issues()
            val result = issues.withIndex().drop(offset).take(count).map { (index, issue) ->
                IssueSummary(index, issue.name(), issue.baseUrl(), issue.severity().name, issue.confidence().name,
                    issue.requestResponses().size, messageDigest(listOf(issue.name(), issue.baseUrl(), issue.detail()).joinToString("\u0000")))
            }
            Json.encodeToString(result)
        }
        mcpTool<GetIssueEvidenceChunk>("Read scanner issue request or response evidence in chunks. Supply the issue fingerprint from list_issue_summaries to detect changes.") {
            require(issueIndex >= 0 && evidenceIndex >= 0 && offset >= 0 && length in 1..16000) { "Invalid index, offset or length" }
            require(part == "request" || part == "response") { "part must be request or response" }
            val issue = api.siteMap().issues().getOrNull(issueIndex) ?: return@mcpTool "Issue not found"
            val actual = messageDigest(listOf(issue.name(), issue.baseUrl(), issue.detail()).joinToString("\u0000"))
            require(fingerprint == actual) { "Issue changed; refresh summaries" }
            val evidence = issue.requestResponses().getOrNull(evidenceIndex) ?: return@mcpTool "Evidence not found"
            val message = (if (part == "request") evidence.request()?.toString() else evidence.response()?.toString()) ?: return@mcpTool "No $part available"
            val digest = messageDigest(message)
            require(expectedDigest == null || expectedDigest == digest) { "Evidence changed; restart reading" }
            Json.encodeToString(historyChunk(evidenceIndex, part, if (bodyOnly) messageBody(message) else message, offset, length, digest))
        }
        mcpPaginatedTool<GetScannerIssues>("Displays information about issues identified by the scanner") {
            api.siteMap().issues().asSequence().map { Json.encodeToString(it.toSerializableForm()) }
        }

        val collaboratorClient by lazy { api.collaborator().createClient() }

        mcpTool<GenerateCollaboratorPayload>(
            "Generates a Burp Collaborator payload URL for out-of-band (OOB) testing. " +
            "Inject this payload into requests to detect server-side interactions (DNS lookups, HTTP requests, SMTP). " +
            "Use get_collaborator_interactions with the returned payloadId to check for interactions."
        ) {
            api.logging().logToOutput("MCP generating Collaborator payload${customData?.let { " with custom data" } ?: ""}")

            val payload = if (customData != null) {
                collaboratorClient.generatePayload(customData)
            } else {
                collaboratorClient.generatePayload()
            }

            val server = collaboratorClient.server()
            "Payload: $payload\nPayload ID: ${payload.id()}\nCollaborator server: ${server.address()}"
        }

        mcpTool<GetCollaboratorInteractions>(
            "Polls Burp Collaborator for out-of-band interactions (DNS, HTTP, SMTP). " +
            "Optionally filter by payloadId from generate_collaborator_payload. " +
            "Returns interaction details including type, timestamp, client IP, and protocol-specific data."
        ) {
            api.logging().logToOutput("MCP polling Collaborator interactions${payloadId?.let { " for payload: $it" } ?: ""}")

            val interactions = if (payloadId != null) {
                collaboratorClient.getInteractions(InteractionFilter.interactionIdFilter(payloadId))
            } else {
                collaboratorClient.getAllInteractions()
            }

            if (interactions.isEmpty()) {
                "No interactions detected"
            } else {
                interactions.joinToString("\n\n") {
                    Json.encodeToString(it.toSerializableForm())
                }
            }
        }
    }

    mcpTool<GetProxyHttpHistoryChunk>("Read one matching proxy history request or response in bounded character chunks. The index is zero-based within regex matches; offsets are UTF-16 character offsets. Use body_only to omit headers.") {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        if (!allowed) return@mcpTool "HTTP history access denied by Burp Suite"
        require(index >= 0 && offset >= 0 && length in 1..16000) { "Invalid index, offset, or length (1..16000)" }
        require(part == "request" || part == "response") { "part must be request or response" }
        val item = (if (historyId != null) api.proxy().history().firstOrNull { it.id() == historyId } else api.proxy().history { it.contains(Pattern.compile(regex)) }.getOrNull(index))
            ?: return@mcpTool "No matching history item at index $index"
        val message = if (part == "request") (if (useFinal) item.finalRequest() ?: item.request() else item.request())?.toString() else item.response()?.toString()
        if (message == null) return@mcpTool "No $part available"
        val content = if (bodyOnly) messageBody(message) else message
        val digest = messageDigest(message)
        require(expectedDigest == null || expectedDigest == digest) { "History item changed; restart reading" }
        Json.encodeToString(historyChunk(index, part, content, offset, length, digest))
    }

    mcpTool<GetProxyInventory>("List compact HTTP proxy history metadata without headers, bodies, or query values. Pagination is zero-based. Optionally filter by host and in-scope status.") {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        if (!allowed) return@mcpTool "HTTP history access denied by Burp Suite"
        require(offset >= 0 && count in 1..200) { "Invalid offset or count (1..200)" }
        val items = api.proxy().history().asSequence().map { item -> item to (item.finalRequest() ?: item.request()) }.filter { (_, request) ->
            (host == null || request.httpService().host().equals(host, ignoreCase = true)) && (!inScopeOnly || request.isInScope)
        }.drop(offset).take(count).map { (item, request) ->
            val service = request.httpService()
            InventoryItem(item.id(), service.host(), service.port(), service.secure(), request.method(), request.pathWithoutQuery(), item.response()?.statusCode()?.toInt(), request.isInScope, messageDigest(request.toString()))
        }.toList()
        Json.encodeToString(items)
    }

    mcpPaginatedTool<GetProxyHttpHistory>("Displays items within the proxy HTTP history") {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Burp Suite")
        }

        api.proxy().history().asSequence().map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyHttpHistoryRegex>("Displays items matching a specified regex within the proxy HTTP history") {
        val allowed = checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("HTTP history access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.proxy().history { it.contains(compiledRegex) }.asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpTool<CopyHistoryToOrganizer>("Copy a proxy history request and its response to Organizer without sending another request.") {
        if (!checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")) return@mcpTool "HTTP history access denied by Burp Suite"
        if (!checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")) return@mcpTool "Organizer access denied by Burp Suite"
        val item = api.proxy().history().firstOrNull { it.id() == historyId } ?: return@mcpTool "History item not found"
        val request = item.finalRequest() ?: item.request()
        require(expectedDigest == null || messageDigest(request.toString()) == expectedDigest) { "History item changed; refresh inventory" }
        val response = item.response()
        if (response == null) api.organizer().sendToOrganizer(request)
        else api.organizer().sendToOrganizer(burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(request, response, item.annotations()))
        "Copied history item $historyId to Organizer"
    }

    mcpTool<GetOrganizerMessageChunk>("Read a request or response from an Organizer item by ID in bounded chunks. Supply expectedDigest when continuing to detect changes.") {
        val allowed = checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        if (!allowed) return@mcpTool "Organizer access denied by Burp Suite"
        require(part == "request" || part == "response") { "part must be request or response" }
        val item = api.organizer().items().firstOrNull { it.id() == id } ?: return@mcpTool "Organizer item not found"
        val message = (if (part == "request") item.request()?.toString() else item.response()?.toString()) ?: return@mcpTool "No $part available"
        val digest = messageDigest(message)
        require(expectedDigest == null || expectedDigest == digest) { "Organizer item changed; restart reading" }
        Json.encodeToString(historyChunk(id, part, if (bodyOnly) messageBody(message) else message, offset, length, digest))
    }

    mcpPaginatedTool<GetOrganizerItems>("Displays items within the Organizer tab") {
        val allowed = checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("Organizer access denied by Burp Suite")
        }

        api.organizer().items().asSequence().map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetOrganizerItemsRegex>("Displays items matching a specified regex within the Organizer tab") {
        val allowed = checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("Organizer access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.organizer().items { it.contains(compiledRegex) }.asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistory>("Displays items within the proxy WebSocket history") {
        val allowed = checkDataAccessOrDeny(DataAccessType.WEBSOCKET_HISTORY, config, api, "WebSocket history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Burp Suite")
        }

        api.proxy().webSocketHistory().asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpPaginatedTool<GetProxyWebsocketHistoryRegex>("Displays items matching a specified regex within the proxy WebSocket history") {
        val allowed = checkDataAccessOrDeny(DataAccessType.WEBSOCKET_HISTORY, config, api, "WebSocket history")
        if (!allowed) {
            return@mcpPaginatedTool sequenceOf("WebSocket history access denied by Burp Suite")
        }

        val compiledRegex = Pattern.compile(regex)
        api.proxy().webSocketHistory { it.contains(compiledRegex) }.asSequence()
            .map { encodeHistoryItem(it.toSerializableForm()) }
    }

    mcpTool<SetTaskExecutionEngineState>("Sets the state of Burp's task execution engine (paused or unpaused)") {
        api.burpSuite().taskExecutionEngine().state = if (running) RUNNING else PAUSED

        "Task execution engine is now ${if (running) "running" else "paused"}"
    }

    mcpTool<SetProxyInterceptState>("Enables or disables Burp Proxy Intercept") {
        if (intercepting) {
            api.proxy().enableIntercept()
        } else {
            api.proxy().disableIntercept()
        }

        "Intercept has been ${if (intercepting) "enabled" else "disabled"}"
    }

    mcpTool("get_active_editor_contents", "Outputs the contents of the user's active message editor") {
        getActiveEditor(api)?.text ?: "<No active editor>"
    }

    mcpTool<SetActiveEditorContents>("Sets the content of the user's active message editor") {
        val editor = getActiveEditor(api) ?: return@mcpTool "<No active editor>"

        if (!editor.isEditable) {
            return@mcpTool "<Current editor is not editable>"
        }

        editor.text = text

        "Editor text has been set"
    }
}

fun getActiveEditor(api: MontoyaApi): JTextArea? {
    val frame = api.userInterface().swingUtils().suiteFrame()

    val focusManager = KeyboardFocusManager.getCurrentKeyboardFocusManager()
    val permanentFocusOwner = focusManager.permanentFocusOwner

    val isInBurpWindow = generateSequence(permanentFocusOwner) { it.parent }.any { it == frame }

    return if (isInBurpWindow && permanentFocusOwner is JTextArea) {
        permanentFocusOwner
    } else {
        null
    }
}

interface HttpServiceParams {
    val targetHostname: String
    val targetPort: Int
    val usesHttps: Boolean

    fun toMontoyaService(): HttpService = HttpService.httpService(targetHostname, targetPort, usesHttps)
}

internal fun checkedHttpsUri(value: String): URI {
    val uri = URI(value)
    require(uri.scheme == "https" && uri.host != null && uri.userInfo == null && uri.fragment == null && uri.port in -1..65535 && uri.port != 0) { "Invalid HTTPS URL" }
    return uri
}

@Serializable
data class SendScopedHttp2Request(val url: String, val method: String, val headers: Map<String, String>, val body: String)

@Serializable
data class SendScopedHttp2ToOrganizer(val url: String, val method: String, val headers: Map<String, String>, val body: String, val notes: String)

@Serializable
data class ScopedResponse(val status: Int, val body: String)

@Serializable
data class GetProxyHttpHistoryChunk(val regex: String, val index: Int, val part: String, val offset: Int, val length: Int, val bodyOnly: Boolean, val expectedDigest: String? = null, val historyId: Int? = null, val useFinal: Boolean = false)

@Serializable
data class GetProxyInventory(val offset: Int, val count: Int, val host: String? = null, val inScopeOnly: Boolean = true)

@Serializable
data class InventoryItem(val id: Int, val host: String, val port: Int, val secure: Boolean, val method: String, val path: String, val status: Int?, val inScope: Boolean, val digest: String)

@Serializable
data class ListIssueSummaries(val offset: Int, val count: Int)

@Serializable
data class IssueSummary(val index: Int, val name: String?, val baseUrl: String?, val severity: String, val confidence: String, val evidenceCount: Int, val fingerprint: String)

@Serializable
data class GetIssueEvidenceChunk(val issueIndex: Int, val fingerprint: String, val evidenceIndex: Int, val part: String, val offset: Int, val length: Int, val bodyOnly: Boolean, val expectedDigest: String? = null)

@Serializable
data class StartHistoryAudit(val historyId: Int, val mode: String)

@Serializable
data class GetManagedAudit(val id: String)

@Serializable
data class GetOrganizerMessageChunk(val id: Int, val part: String, val offset: Int, val length: Int, val bodyOnly: Boolean, val expectedDigest: String? = null)

@Serializable
data class CopyHistoryToOrganizer(val historyId: Int, val expectedDigest: String? = null)

@Serializable
data class StopManagedAudit(val id: String)

@Serializable
data class ManagedAudit(val id: String, val mode: String, val status: String?, val requests: Int, val errors: Int, val issues: Int)

@Serializable
data class HistoryChunk(val index: Int, val part: String, val offset: Int, val nextOffset: Int, val totalLength: Int, val hasMore: Boolean, val content: String, val digest: String)

internal fun messageBody(message: String): String {
    val separator = Regex("\\r?\\n\\r?\\n").find(message) ?: return ""
    return message.substring(separator.range.last + 1)
}

internal fun messageDigest(message: String): String = MessageDigest.getInstance("SHA-256")
    .digest(message.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }

internal fun historyChunk(index: Int, part: String, content: String, offset: Int, length: Int, digest: String): HistoryChunk {
    require(offset in 0..content.length && length in 1..16000) { "Invalid offset or length" }
    require(offset == 0 || offset == content.length || !(content[offset].isLowSurrogate() && content[offset - 1].isHighSurrogate())) { "offset splits a Unicode character" }
    var end = minOf(content.length.toLong(), offset.toLong() + length).toInt()
    if (end < content.length && end > offset && content[end].isLowSurrogate() && content[end - 1].isHighSurrogate()) end--
    require(end > offset || offset == content.length) { "length too small for Unicode character" }
    return HistoryChunk(index, part, offset, end, content.length, end < content.length, content.substring(offset, end), digest)
}

@Serializable
data class SendHttp1Request(
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendHttp2Request(
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class CreateRepeaterTab(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class CreateRepeaterTabHttp2(
    val tabName: String?,
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendToIntruder(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class UrlEncode(val content: String)

@Serializable
data class UrlDecode(val content: String)

@Serializable
data class Base64Encode(val content: String)

@Serializable
data class Base64Decode(val content: String)

@Serializable
data class GenerateRandomString(val length: Int, val characterSet: String)

@Serializable
data class SetProjectOptions(val json: String)

@Serializable
data class SetUserOptions(val json: String)

@Serializable
data class SetTaskExecutionEngineState(val running: Boolean)

@Serializable
data class SetProxyInterceptState(val intercepting: Boolean)

@Serializable
data class SetActiveEditorContents(val text: String)

@Serializable
data class GetScannerIssues(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyHttpHistoryRegex(val regex: String, override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetOrganizerItems(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetOrganizerItemsRegex(val regex: String, override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistory(override val count: Int, override val offset: Int) : Paginated

@Serializable
data class GetProxyWebsocketHistoryRegex(val regex: String, override val count: Int, override val offset: Int) :
    Paginated

@Serializable
data class GenerateCollaboratorPayload(
    val customData: String? = null
)

@Serializable
data class GetCollaboratorInteractions(
    val payloadId: String? = null
)
