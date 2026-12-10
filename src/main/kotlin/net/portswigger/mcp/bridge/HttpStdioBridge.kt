package net.portswigger.mcp.bridge

import kotlinx.serialization.json.*
import java.io.BufferedReader
import java.io.InputStream
import java.io.InputStreamReader
import java.io.IOException
import java.io.OutputStreamWriter
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets.UTF_8
import java.time.Duration
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import kotlin.system.exitProcess

/** Transparent stdio -> Streamable HTTP relay. No SDK server, cached catalog or fallback identity. */
class HttpStdioBridge(endpoint: URI, private val startupWait: Duration = startupWaitFromEnv()) : AutoCloseable {
    private val endpoint = validateEndpoint(endpoint)
    private val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
        .followRedirects(HttpClient.Redirect.NEVER).build()
    private val output = OutputStreamWriter(System.out, UTF_8).buffered()
    private val workers = Executors.newVirtualThreadPerTaskExecutor()
    private val pending = ConcurrentHashMap<String, FutureTask<Unit>>()
    @Volatile private var session: String? = null
    @Volatile private var protocol: String? = null
    @Volatile private var initialized = false
    @Volatile private var initializeMessage: JsonObject? = null
    private val sessionLock = Any()
    private var reinitCount = 0

    fun run(input: InputStream = System.`in`): Int {
        val reader = BufferedReader(InputStreamReader(input, UTF_8))
        System.err.println("Burp MCP bridge: waiting for MCP client initialization on stdin.")
        while (true) {
            val line = try { reader.readLine() } catch (e: IOException) {
                System.err.println("Burp MCP bridge: cannot read client stdin (${e.javaClass.simpleName}). Start the bridge through the MCP client with piped stdio; no HTTP failure is implied.")
                return 1
            } ?: run {
                if (!initialized) System.err.println("Burp MCP bridge: client closed stdin before initialization; no connection to Burp was attempted.")
                return 0
            }
            if (line.isBlank()) continue
            val message = try { Json.parseToJsonElement(line).jsonObject } catch (_: Exception) {
                error(JsonNull, -32700, "Invalid JSON-RPC message.")
                continue
            }
            val id = message["id"]
            val method = message["method"]?.jsonPrimitive?.contentOrNull
            if (!initialized) {
                if (method != "initialize") {
                    if (id != null) error(id, -32601, "Initialize the Burp MCP connection first.")
                    continue
                }
                try {
                    initializeMessage = message
                    initializeWhenBurpIsUp(message)
                    if (!initialized) return 1
                } catch (_: Exception) {
                    System.err.println("Burp MCP bridge: cannot initialize the local Burp connection. Check that the MCP server is running on the configured port.")
                    error(id ?: JsonNull, -32000, "Cannot initialize Burp MCP. Check the local server and port; reconnect after correcting them.")
                    return 1
                }
                continue
            }
            if (method == "notifications/initialized") {
                try { exchange(message) } catch (_: Exception) {
                    System.err.println("Burp MCP bridge: initialization notification failed; reconnect the client.")
                    return 1
                }
                continue
            }
            if (method == "notifications/cancelled") {
                val requestId = message["params"]?.jsonObject?.get("requestId")?.toString()
                workers.submit {
                    try { exchange(message) } catch (_: Exception) {
                        System.err.println("Burp MCP bridge: cancellation delivery failed.")
                    } finally { requestId?.let { pending[it]?.cancel(true) } }
                }
                continue
            }
            val key = id?.toString()
            val task = FutureTask<Unit> {
                try { exchange(message) } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                } catch (_: Exception) {
                    System.err.println("Burp MCP bridge: local HTTP request failed; no operation was retried.")
                    if (id != null) error(id, -32000, "Burp MCP connection failed. Reconnect the client. The request was not retried.")
                } finally { if (key != null) pending.remove(key) }
            }
            if (key != null) pending[key] = task
            workers.execute(task)
        }
    }

    private fun request(): HttpRequest.Builder = HttpRequest.newBuilder(endpoint)
        .timeout(Duration.ofMinutes(10))
        .header("Accept", "application/json, text/event-stream")
        .apply {
            session?.let { header("Mcp-Session-Id", it) }
            protocol?.let { header("Mcp-Protocol-Version", it) }
        }

    /**
     * The client may start before Burp (or while Burp is still loading the project), when nothing
     * listens on the port yet. Retry only connection failures, never HTTP errors, until the deadline.
     */
    private fun initializeWhenBurpIsUp(message: JsonObject) {
        val deadline = System.nanoTime() + startupWait.toNanos()
        var announced = false
        while (true) {
            try {
                exchange(message, initializing = true)
                if (announced) System.err.println("Burp MCP bridge: Burp is now reachable.")
                return
            } catch (e: IOException) {
                if (System.nanoTime() >= deadline) throw e
                if (!announced) {
                    System.err.println("Burp MCP bridge: Burp is not reachable yet; waiting up to ${startupWait.seconds}s for it to start.")
                    announced = true
                }
                Thread.sleep(1000)
            }
        }
    }

    /**
     * Burp restarted or the extension was reloaded: the server forgot our session and answers 404
     * (MCP Streamable HTTP). A 404 for an unknown session means the request was not processed, so
     * re-run the client's original initialize silently and resend this request once.
     */
    private fun renewSession(stale: String) = synchronized(sessionLock) {
        if (session != stale) return@synchronized // another request already renewed it
        val original = initializeMessage ?: throw IllegalStateException("No initialize to replay")
        System.err.println("Burp MCP bridge: Burp no longer knows this session (server restarted or extension reloaded); reconnecting.")
        session = null
        protocol = null
        val replay = JsonObject(original + ("id" to JsonPrimitive("burp-bridge-reinit-${++reinitCount}")))
        exchange(replay, initializing = true, silent = true, retryOnStaleSession = false)
        if (protocol.isNullOrBlank()) throw IllegalStateException("Reconnection failed")
        exchange(buildJsonObject { put("jsonrpc", "2.0"); put("method", "notifications/initialized") },
            silent = true, retryOnStaleSession = false)
        System.err.println("Burp MCP bridge: reconnected to Burp with a new session.")
    }

    private fun exchange(message: JsonObject, initializing: Boolean = false, silent: Boolean = false, retryOnStaleSession: Boolean = true) {
        val sentSession = session
        val response = http.send(request().header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(message.toString(), UTF_8)).build(), HttpResponse.BodyHandlers.ofInputStream())
        if (response.statusCode() == 404 && !initializing && sentSession != null && retryOnStaleSession) {
            response.body().close()
            renewSession(sentSession)
            return exchange(message, silent = silent, retryOnStaleSession = false)
        }
        response.body().use { body ->
            if (response.statusCode() !in 200..299) {
                val id = message["id"]
                System.err.println("Burp MCP bridge: HTTP ${response.statusCode()} from the local MCP endpoint.")
                if (initializing) throw IllegalStateException("Initialization rejected")
                if (silent) throw IllegalStateException("Reconnection rejected")
                if (id != null) error(id, -32000, "Burp MCP HTTP ${response.statusCode()}; check the local connection and reconnect. No request was retried.")
                return
            }
            if (initializing) session = response.headers().firstValue("Mcp-Session-Id").orElse(null)
            if (response.statusCode() == 202 || response.statusCode() == 204) return
            val type = response.headers().firstValue("Content-Type").orElse("").lowercase()
            var sawResponse = false
            fun relay(value: JsonObject) {
                if (value["id"] != null && value["id"] == message["id"]) {
                    sawResponse = true
                    if (initializing && value["result"] != null) {
                        val result = value.getValue("result").jsonObject
                        protocol = result["protocolVersion"]?.jsonPrimitive?.content
                        require(!protocol.isNullOrBlank()) { "Missing protocol version" }
                        if (!silent) {
                            initialized = true
                            System.err.println("Burp MCP bridge: connected to the local Burp server over Streamable HTTP.")
                        }
                    }
                    if (message["method"]?.jsonPrimitive?.contentOrNull == "tools/list" && value["result"] != null) {
                        val tools = value.getValue("result").jsonObject["tools"]?.jsonArray
                        val continuation = message["params"]?.jsonObject?.get("cursor") != null
                        if (tools == null || (tools.isEmpty() && !continuation)) {
                            error(message["id"] ?: JsonNull, -32000, "Burp returned an empty tool catalog. Reconnect after checking the extension; the bridge is not ready.")
                            return
                        }
                        System.err.println("Burp MCP bridge: forwarded ${tools.size} tools from Burp.")
                    }
                }
                if (!silent) emit(value)
            }
            when {
                type.startsWith("application/json") -> relay(Json.parseToJsonElement(body.reader(UTF_8).readText()).jsonObject)
                type.startsWith("text/event-stream") -> readEvents(body, ::relay)
                else -> throw IllegalStateException("Unsupported MCP response type")
            }
            if (message["id"] != null && !sawResponse) throw IllegalStateException("Missing JSON-RPC response")
        }
    }

    private fun readEvents(body: InputStream, relay: (JsonObject) -> Unit) {
        val data = StringBuilder()
        fun flush() {
            if (data.isNotEmpty()) {
                relay(Json.parseToJsonElement(data.toString()).jsonObject)
                data.setLength(0)
            }
        }
        body.bufferedReader(UTF_8).forEachLine { line ->
            when {
                line.isEmpty() -> flush()
                line.startsWith("data:") -> {
                    val value = line.substring(5).removePrefix(" ")
                    if (value.isNotEmpty() || data.isNotEmpty()) {
                        if (data.isNotEmpty()) data.append('\n')
                        data.append(value)
                    }
                }
            }
        }
        flush()
    }

    @Synchronized private fun emit(value: JsonObject) {
        output.write(value.toString())
        output.newLine()
        output.flush()
    }

    private fun error(id: JsonElement, code: Int, message: String) = emit(buildJsonObject {
        put("jsonrpc", "2.0")
        put("id", id)
        putJsonObject("error") { put("code", code); put("message", message) }
    })

    override fun close() {
        workers.shutdownNow()
        if (session != null) try {
            http.send(request().timeout(Duration.ofSeconds(2)).DELETE().build(), HttpResponse.BodyHandlers.discarding())
        } catch (_: Exception) { /* No retry of session termination. */ }
        http.shutdownNow()
    }
}

private fun validateEndpoint(endpoint: URI): URI {
    require(endpoint.scheme == "http" && endpoint.host in setOf("127.0.0.1", "localhost") &&
        endpoint.userInfo == null && endpoint.rawQuery == null && endpoint.rawFragment == null &&
        endpoint.path == "/mcp") { "Use the local Burp Streamable HTTP endpoint, http://127.0.0.1:<port>/mcp." }
    return endpoint
}

/**
 * On Windows the JDK HttpClient selector wakes itself through an AF_UNIX pipe created in
 * jdk.net.unixdomain.tmpdir (default %TEMP%). Some hosts reject AF_UNIX connect under the
 * user profile ("Invalid argument: connect"), so default to a dedicated %ProgramData% directory.
 * Must run before any NIO class reads the property. Override: BURP_MCP_IPC_DIR or the property.
 */
internal fun configureWindowsIpcDir(
    osName: String = System.getProperty("os.name", ""),
    env: Map<String, String> = System.getenv(),
): String? {
    if (!osName.startsWith("Windows") || System.getProperty("jdk.net.unixdomain.tmpdir") != null) return null
    val dir = env["BURP_MCP_IPC_DIR"]?.takeIf { it.isNotBlank() }
        ?: java.io.File(env["ProgramData"] ?: "C:\\ProgramData", "BurpMcpBridge\\ipc").path
    if (!java.io.File(dir).let { it.isDirectory || it.mkdirs() }) return null
    System.setProperty("jdk.net.unixdomain.tmpdir", dir)
    return dir
}

/** BURP_MCP_STARTUP_WAIT_SECONDS (0..600) overrides the default wait for Burp at client startup. */
internal fun startupWaitFromEnv(env: Map<String, String> = System.getenv()): Duration =
    Duration.ofSeconds(env["BURP_MCP_STARTUP_WAIT_SECONDS"]?.trim()?.toLongOrNull()?.coerceIn(0, 600) ?: 45)

internal fun describeCauses(e: Throwable): String =
    generateSequence(e) { it.cause?.takeIf { c -> c !== it } }.take(6)
        .joinToString(" <- ") { t -> t.javaClass.simpleName + (t.message?.let { ": $it" } ?: "") }

fun main(args: Array<String>) {
    val endpoint = try {
        require(args.size == 2 && args[0] in setOf("--http-url", "--sse-url")) { "Use --http-url http://127.0.0.1:<port>/mcp" }
        val uri = URI(args[1])
        validateEndpoint(if (args[0] == "--sse-url" && uri.path in setOf("", "/")) uri.resolve("/mcp") else uri)
    } catch (_: Exception) {
        System.err.println("Burp MCP bridge: use --http-url http://127.0.0.1:<port>/mcp")
        exitProcess(2)
    }
    configureWindowsIpcDir()
    val bridge = try { HttpStdioBridge(endpoint) } catch (e: Exception) {
        System.err.println("Burp MCP bridge: local runtime startup failed (${describeCauses(e)}); stdin and Burp have not been contacted.")
        exitProcess(1)
    }
    val code = try { bridge.use { it.run() } } catch (e: Exception) {
        System.err.println("Burp MCP bridge: stdio relay or shutdown failed (${e.javaClass.simpleName}); no operation was retried.")
        1
    }
    exitProcess(code)
}
