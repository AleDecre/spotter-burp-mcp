// Modified by the Burp MCP privacy fork, 2026 (GPL-3.0 section 5a); see NOTICE.
package net.portswigger.mcp.tools

import io.modelcontextprotocol.kotlin.sdk.server.ClientConnection
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolRequest
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.ContentBlock
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import io.modelcontextprotocol.kotlin.sdk.types.ToolSchema
import kotlinx.coroutines.CancellationException
import kotlinx.serialization.InternalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.serializer
import net.portswigger.mcp.schema.asInputSchema
import kotlin.experimental.ExperimentalTypeInference
import net.portswigger.mcp.privacy.PrivacyException
import java.util.Collections
import java.util.WeakHashMap

private val activityLogs = Collections.synchronizedMap(WeakHashMap<Server, Pair<net.portswigger.mcp.privacy.LocalActivity, String>>())
fun Server.setActivityLog(log: net.portswigger.mcp.privacy.LocalActivity) { activityLogs[this] = log to java.util.UUID.randomUUID().toString().take(8) }

private val privacyPolicies = Collections.synchronizedMap(WeakHashMap<Server, () -> Boolean>())
fun Server.setPrivacyPolicy(enabled: () -> Boolean) { privacyPolicies[this] = enabled }

/** Privacy-mode equivalent of a blocked tool, so clients do not conclude that the task is impossible. */
internal fun privacyAlternative(name: String): String = when {
    name.startsWith("send_http") || name.startsWith("create_repeater_tab") ->
        "Repeater-style testing works through privacy_send_http_request: pass any reference of the same origin (from privacy_list_http_history) and the full modified masked request " +
            "(method, path, headers and body may change; placeholders are restored locally, the host cannot change); it returns masked request/response document IDs. " +
            "privacy_send_to_tool destination=repeater opens the request in a Repeater tab for the user, and what the user sends from Repeater is readable with privacy_list_http_history source=repeater."
    name == "send_to_intruder" -> "Use privacy_send_to_tool destination=intruder (the user starts the attack in Burp; results are readable with source=intruder)."
    name.contains("http_history") || name.contains("organizer") ->
        "Use privacy_list_http_history (source=proxy or organizer, optional inScopeOnly) and privacy_prepare_http_exchange."
    name.contains("websocket") -> "WebSocket history is not available in privacy mode; ask the user for a masked copy of the relevant HTTP exchange instead."
    name.contains("scanner") || name.contains("audit") || name.contains("issue") ->
        "Use privacy_list_issues / privacy_prepare_issue for findings and privacy_start_audit / privacy_audit_status for scans."
    name.contains("editor") -> "Ask the user to select the request in Burp and use the context menu Copy masked request + MCP reference, then use that reference."
    else -> "Use the privacy_* tools listed by the server."
}

/** Every handler uses the same gate, including named/config tools and late mode changes. */
suspend fun Server.runGuardedTool(name: String, execute: suspend () -> List<ContentBlock>): CallToolResult {
    fun privacyOn() = privacyPolicies[this]?.invoke() == true
    fun checkAccess() {
        if (privacyOn() && !name.startsWith("privacy_"))
            throw PrivacyException("Selective HTTP privacy is enabled, so $name is blocked (it would return unfiltered target data). " +
                "Do not ask the user to disable privacy: ${privacyAlternative(name)} " +
                "Workflow: privacy_list_http_history (source=proxy|repeater|intruder|organizer|selected|captured) -> privacy_prepare_http_exchange -> privacy_read_document; " +
                "privacy_send_http_request sends a modified request and returns the masked response.")
    }
    net.portswigger.mcp.ClientActivity.recordCall(name)
    val trace = activityLogs[this]
    val event = trace?.first?.begin(name, trace.second)
    return try {
        checkAccess(); val content = execute(); checkAccess()
        if (event != null) trace.first.finish(event, "OK")
        CallToolResult(content = content, isError = false)
    } catch (e: CancellationException) {
        if (event != null) trace.first.finish(event, "CANCELLED")
        throw e
    }
    catch (e: Exception) {
        if (event != null) trace.first.finish(event, if (e is PrivacyException) "BLOCKED" else "ERROR")
        val message = if (e is PrivacyException) e.message else if (privacyOn()) "Privacy operation failed; inspect Burp locally" else "Error: ${e.message}"
        CallToolResult(content = listOf(TextContent(message ?: "Privacy operation failed")), isError = true)
    }
}

@OptIn(InternalSerializationApi::class)
inline fun <reified I : Any> Server.mcpTool(
    description: String,
    crossinline execute: suspend I.() -> List<ContentBlock>
) {
    val toolName = I::class.simpleName?.toLowerSnakeCase() ?: error("Couldn't find name for ${I::class}")
    val serializer = I::class.serializer()
    val inputSchema = I::class.asInputSchema()

    val handler: suspend (ClientConnection, CallToolRequest) -> CallToolResult = { _, request ->
        runGuardedTool(toolName) {
            execute(
                    Json.decodeFromJsonElement(
                        serializer,
                        request.params.arguments ?: JsonObject(emptyMap())
                    )
            )
        }
    }

    addTool(name = toolName, description = description, inputSchema = inputSchema, handler = handler)
}

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
@JvmName("mcpToolString")
inline fun <reified I : Any> Server.mcpTool(
    description: String,
    crossinline execute: suspend I.() -> String
) {
    mcpTool<I>(description, execute = {
        listOf(TextContent(execute(this)))
    })
}

inline fun <reified I : Any> Server.mcpUnitTool(
    description: String,
    crossinline execute: suspend I.() -> Unit
) {
    mcpTool<I>(description, execute = {
        execute(this)

        listOf(TextContent("Executed tool"))
    })
}

inline fun <reified I : Paginated, J : Any> Server.mcpPaginatedTool(
    description: String,
    noinline mapper: (J) -> CharSequence = { it.toString() },
    crossinline execute: suspend I.() -> List<J>
) {
    mcpTool<I>(description, execute = {

        val items = execute(this)

        when {
            offset >= items.size -> {
                "Reached end of items"
            }

            else -> {
                val upperLimit = (offset + count).coerceAtMost(items.size)

                items.subList(offset, upperLimit)
                    .joinToString(separator = "\n\n", transform = mapper)
            }
        }
    })
}

inline fun <reified I : Paginated> Server.mcpPaginatedTool(
    description: String,
    crossinline execute: suspend I.() -> Sequence<String>
) {
    mcpTool<I>(description, execute = {
        val seq = execute(this)
        val paginated = seq.drop(offset).take(count).toList()

        if (paginated.isEmpty()) {
            listOf(TextContent("Reached end of items"))
        } else {
            listOf(TextContent(paginated.joinToString(separator = "\n\n")))
        }
    })
}

@OptIn(ExperimentalTypeInference::class)
@OverloadResolutionByLambdaReturnType
@JvmName("mcpNamedToolString")
inline fun Server.mcpTool(
    name: String,
    description: String,
    crossinline execute: suspend () -> List<ContentBlock>
) {
    val handler: suspend (ClientConnection, CallToolRequest) -> CallToolResult = { _, _ ->
        runGuardedTool(name) { execute() }
    }
    addTool(name = name, description = description, inputSchema = ToolSchema(), handler = handler)
}

inline fun Server.mcpTool(
    name: String,
    description: String,
    crossinline execute: suspend () -> String
) {
    val handler: suspend (ClientConnection, CallToolRequest) -> CallToolResult = { _, _ ->
        runGuardedTool(name) { listOf(TextContent(execute())) }
    }
    addTool(name = name, description = description, inputSchema = ToolSchema(), handler = handler)
}

fun String.toLowerSnakeCase(): String {
    return this
        .replace(Regex("([a-z0-9])([A-Z])"), "$1_$2")
        .replace(Regex("([A-Z])([A-Z][a-z])"), "$1_$2")
        .replace(Regex("[\\s-]+"), "_")
        .lowercase()
}

interface Paginated {
    val count: Int
    val offset: Int
}
