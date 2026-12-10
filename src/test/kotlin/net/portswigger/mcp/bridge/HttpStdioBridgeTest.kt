package net.portswigger.mcp.bridge

import com.sun.net.httpserver.HttpServer
import kotlinx.serialization.json.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.net.InetSocketAddress
import java.net.URI
import java.net.ServerSocket
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.PrintStream
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

@Timeout(30)
class HttpStdioBridgeTest {
    private class Bridge(port: Int, startupWaitSeconds: Int = 0) : AutoCloseable {
        val process = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-jar", System.getProperty("burp.mcp.proxyJar"), "--http-url", "http://127.0.0.1:$port/mcp")
            .apply { environment()["BURP_MCP_STARTUP_WAIT_SECONDS"] = startupWaitSeconds.toString() }.start()
        private val input = process.outputStream.bufferedWriter(UTF_8)
        private val output = process.inputStream.bufferedReader(UTF_8)
        private val reads = Executors.newSingleThreadExecutor()

        fun send(value: String) { input.write(value); input.newLine(); input.flush() }
        fun read(seconds: Long = 10): JsonObject = reads.submit<JsonObject> {
            Json.parseToJsonElement(output.readLine() ?: error("Bridge closed stdout")).jsonObject
        }.get(seconds, TimeUnit.SECONDS)

        override fun close() {
            try { input.close() } catch (_: Exception) { }
            if (!process.waitFor(3, TimeUnit.SECONDS)) process.destroyForcibly()
            reads.shutdownNow()
        }
    }

    private val initialize = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"bridge-test","version":"1"}}}"""

    @Test fun `broken stdin is diagnosed without exposing exception contents`() {
        val stderr = ByteArrayOutputStream()
        val previous = System.err
        val unusedPort = ServerSocket(0).use { it.localPort }
        try {
            System.setErr(PrintStream(stderr, true, UTF_8))
            HttpStdioBridge(URI("http://127.0.0.1:$unusedPort/mcp")).use { bridge ->
                val broken = object : InputStream() {
                    override fun read(): Int = throw IOException("sensitive-value-for-test")
                }
                assertEquals(1, bridge.run(broken))
            }
        } finally { System.setErr(previous) }
        val diagnostic = stderr.toString(UTF_8)
        assertTrue(diagnostic.contains("cannot read client stdin (IOException)"))
        assertFalse(diagnostic.contains("sensitive-value-for-test"))
        assertFalse(diagnostic.contains("cannot initialize the local Burp connection"))
    }

    @Test fun `invalid endpoint fails before client stdin or a network connection is used`() {
        val process = ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-jar", System.getProperty("burp.mcp.proxyJar"), "--http-url", "http://127.0.0.1:9876/wrong").start()
        try {
            assertTrue(process.waitFor(8, TimeUnit.SECONDS))
            assertEquals(2, process.exitValue())
            val diagnostic = process.errorStream.reader(UTF_8).readText()
            assertTrue(diagnostic.contains("use --http-url"))
            assertFalse(diagnostic.contains("invalid configuration or local transport failure"))
            assertEquals("", process.inputStream.reader(UTF_8).readText())
        } finally { process.destroyForcibly() }
    }

    @Test fun `unavailable Burp fails initialization and exits without a fabricated server identity`() {
        val unusedPort = ServerSocket(0).use { it.localPort }
        Bridge(unusedPort).use { bridge ->
            bridge.send(initialize)
            val response = bridge.read()
            assertEquals(JsonPrimitive(1), response["id"])
            assertTrue(response.containsKey("error"))
            assertFalse(response.containsKey("result"))
            assertTrue(bridge.process.waitFor(8, TimeUnit.SECONDS))
            assertNotEquals(0, bridge.process.exitValue())
        }
    }

    @Test fun `HTTP sessions SSE responses and changing catalogs pass through without caching`() {
        val changed = AtomicBoolean(false)
        val headers = CopyOnWriteArrayList<Pair<String?, String?>>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/mcp") { exchange ->
            try {
                if (exchange.requestMethod == "DELETE") { exchange.sendResponseHeaders(204, -1); return@createContext }
                val request = Json.parseToJsonElement(exchange.requestBody.reader(UTF_8).readText()).jsonObject
                val method = request["method"]?.jsonPrimitive?.content
                if (method == "notifications/initialized") { exchange.sendResponseHeaders(202, -1); return@createContext }
                val id = request.getValue("id")
                val result = if (method == "initialize") {
                    exchange.responseHeaders.add("Mcp-Session-Id", "session-test")
                    Json.parseToJsonElement("""{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"burp-suite","version":"1.5.0-privacy.10"}}""")
                } else {
                    headers.add(exchange.requestHeaders.getFirst("Mcp-Session-Id") to exchange.requestHeaders.getFirst("Mcp-Protocol-Version"))
                    val names = if (changed.get()) listOf("privacy_status", "privacy_read_document") else listOf("privacy_status")
                    buildJsonObject { putJsonArray("tools") { names.forEach { name -> add(buildJsonObject {
                        put("name", name); put("description", "Caffè 🔒")
                        putJsonObject("inputSchema") { put("type", "object"); putJsonObject("properties") {} }
                    }) } } }
                }
                val response = buildJsonObject { put("jsonrpc", "2.0"); put("id", id); put("result", result) }
                val sse = method != "initialize"
                val bytes = (if (sse) "event: message\ndata: $response\n\n" else response.toString()).toByteArray(UTF_8)
                exchange.responseHeaders.add("Content-Type", if (sse) "text/event-stream" else "application/json")
                exchange.sendResponseHeaders(200, bytes.size.toLong()); exchange.responseBody.write(bytes)
            } finally { exchange.close() }
        }
        server.start()
        try {
            Bridge(server.address.port).use { bridge ->
                bridge.send("""{"jsonrpc":"2.0","id":"probe","method":"server/discover"}""")
                assertTrue(bridge.read().containsKey("error"))
                bridge.send(initialize)
                assertEquals("1.5.0-privacy.10", bridge.read().getValue("result").jsonObject.getValue("serverInfo").jsonObject.getValue("version").jsonPrimitive.content)
                bridge.send("""{"jsonrpc":"2.0","method":"notifications/initialized"}""")
                bridge.send("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""")
                val first = bridge.read().getValue("result").jsonObject.getValue("tools").jsonArray
                assertEquals(1, first.size)
                assertEquals("Caffè 🔒", first.first().jsonObject.getValue("description").jsonPrimitive.content)
                changed.set(true)
                bridge.send("""{"jsonrpc":"2.0","id":3,"method":"tools/list"}""")
                assertEquals(2, bridge.read().getValue("result").jsonObject.getValue("tools").jsonArray.size)
                assertEquals(listOf("session-test" to "2025-11-25", "session-test" to "2025-11-25"), headers.toList())
            }
        } finally { server.stop(0) }
    }

    @Test fun `empty initial catalog is an explicit RPC error rather than a successful empty list`() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/mcp") { exchange ->
            try {
                if (exchange.requestMethod == "DELETE") { exchange.sendResponseHeaders(204, -1); return@createContext }
                val request = Json.parseToJsonElement(exchange.requestBody.reader(UTF_8).readText()).jsonObject
                if (request["id"] == null) { exchange.sendResponseHeaders(202, -1); return@createContext }
                val result = if (request["method"]?.jsonPrimitive?.content == "initialize")
                    Json.parseToJsonElement("""{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"burp-suite","version":"test"}}""")
                else Json.parseToJsonElement("""{"tools":[]}""")
                val body = buildJsonObject { put("jsonrpc", "2.0"); put("id", request.getValue("id")); put("result", result) }.toString().toByteArray(UTF_8)
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong()); exchange.responseBody.write(body)
            } finally { exchange.close() }
        }
        server.start()
        try {
            Bridge(server.address.port).use { bridge ->
                bridge.send(initialize); assertTrue(bridge.read().containsKey("result"))
                bridge.send("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""")
                val result = bridge.read()
                assertTrue(result.containsKey("error")); assertFalse(result.containsKey("result"))
            }
        } finally { server.stop(0) }
    }

    @Test fun `windows ipc dir is left alone on other platforms`() {
        assertNull(configureWindowsIpcDir("Linux", mapOf("BURP_MCP_IPC_DIR" to "/nope")))
    }

    @Test fun `windows ipc dir honours override and sets the jdk property`() {
        val prev = System.getProperty("jdk.net.unixdomain.tmpdir")
        System.clearProperty("jdk.net.unixdomain.tmpdir")
        val dir = java.nio.file.Files.createTempDirectory("ipc").toString()
        try {
            assertEquals(dir, configureWindowsIpcDir("Windows 11", mapOf("BURP_MCP_IPC_DIR" to dir)))
            assertEquals(dir, System.getProperty("jdk.net.unixdomain.tmpdir"))
            assertNull(configureWindowsIpcDir("Windows 11", mapOf("BURP_MCP_IPC_DIR" to "/other")))
        } finally {
            if (prev == null) System.clearProperty("jdk.net.unixdomain.tmpdir") else System.setProperty("jdk.net.unixdomain.tmpdir", prev)
        }
    }

    @Test fun `startup failure names the nested cause`() {
        val e = java.io.UncheckedIOException(java.io.IOException("loop", java.net.SocketException("Invalid argument: connect")))
        assertTrue(describeCauses(e).contains("SocketException: Invalid argument: connect"))
    }

    @Test fun `extension reload with a forgotten session reconnects silently and resends the request once`() {
        val valid = java.util.concurrent.atomic.AtomicReference<String?>(null)
        val sessions = java.util.concurrent.atomic.AtomicInteger()
        val executed = CopyOnWriteArrayList<Pair<String, String?>>()
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/mcp") { exchange ->
            try {
                if (exchange.requestMethod == "DELETE") { exchange.sendResponseHeaders(204, -1); return@createContext }
                val request = Json.parseToJsonElement(exchange.requestBody.reader(UTF_8).readText()).jsonObject
                val method = request["method"]?.jsonPrimitive?.content
                val sent = exchange.requestHeaders.getFirst("Mcp-Session-Id")
                if (method == "initialize") {
                    val id = "session-${sessions.incrementAndGet()}"
                    valid.set(id)
                    exchange.responseHeaders.add("Mcp-Session-Id", id)
                } else if (sent != valid.get()) { exchange.sendResponseHeaders(404, -1); return@createContext }
                if (request["id"] == null) { exchange.sendResponseHeaders(202, -1); return@createContext }
                val result = if (method == "initialize")
                    Json.parseToJsonElement("""{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"burp-suite","version":"test"}}""")
                else { executed.add(method!! to sent); Json.parseToJsonElement("""{"content":[{"type":"text","text":"ok"}],"isError":false}""") }
                val bytes = buildJsonObject { put("jsonrpc", "2.0"); put("id", request.getValue("id")); put("result", result) }.toString().toByteArray(UTF_8)
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, bytes.size.toLong()); exchange.responseBody.write(bytes)
            } finally { exchange.close() }
        }
        server.start()
        try {
            Bridge(server.address.port).use { bridge ->
                bridge.send(initialize)
                bridge.read()
                bridge.send("""{"jsonrpc":"2.0","method":"notifications/initialized"}""")
                bridge.send("""{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"privacy_status","arguments":{}}}""")
                assertEquals(JsonPrimitive(2), bridge.read()["id"])
                valid.set("forgotten-by-reload")
                bridge.send("""{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"privacy_status","arguments":{}}}""")
                val answer = bridge.read()
                assertEquals(JsonPrimitive(3), answer["id"], answer.toString())
                assertNotNull(answer["result"], answer.toString())
                bridge.send("""{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"privacy_status","arguments":{}}}""")
                assertEquals(JsonPrimitive(4), bridge.read()["id"])
                assertEquals(2, sessions.get())
                assertEquals(listOf("tools/call" to "session-1", "tools/call" to "session-2", "tools/call" to "session-2"), executed.toList())
            }
        } finally { server.stop(0) }
    }

    @Test fun `forgotten session with Burp unavailable reports an error instead of hanging`() {
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val down = AtomicBoolean(false)
        server.createContext("/mcp") { exchange ->
            try {
                if (exchange.requestMethod == "DELETE") { exchange.sendResponseHeaders(204, -1); return@createContext }
                val request = Json.parseToJsonElement(exchange.requestBody.reader(UTF_8).readText()).jsonObject
                if (down.get()) { exchange.sendResponseHeaders(404, -1); return@createContext }
                if (request["id"] == null) { exchange.sendResponseHeaders(202, -1); return@createContext }
                exchange.responseHeaders.add("Mcp-Session-Id", "only")
                val bytes = buildJsonObject { put("jsonrpc", "2.0"); put("id", request.getValue("id"))
                    put("result", Json.parseToJsonElement("""{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"burp-suite","version":"test"}}""")) }
                    .toString().toByteArray(UTF_8)
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, bytes.size.toLong()); exchange.responseBody.write(bytes)
            } finally { exchange.close() }
        }
        server.start()
        try {
            Bridge(server.address.port).use { bridge ->
                bridge.send(initialize)
                bridge.read()
                down.set(true)
                bridge.send("""{"jsonrpc":"2.0","id":7,"method":"tools/list"}""")
                val answer = bridge.read()
                assertEquals(JsonPrimitive(7), answer["id"])
                assertNotNull(answer["error"], answer.toString())
            }
        } finally { server.stop(0) }
    }

    @Test fun `Burp starting after the client is awaited during initialization`() {
        val port = ServerSocket(0).use { it.localPort }
        val server = HttpServer.create()
        server.createContext("/mcp") { exchange ->
            try {
                if (exchange.requestMethod == "DELETE") { exchange.sendResponseHeaders(204, -1); return@createContext }
                val request = Json.parseToJsonElement(exchange.requestBody.reader(UTF_8).readText()).jsonObject
                if (request["id"] == null) { exchange.sendResponseHeaders(202, -1); return@createContext }
                val bytes = buildJsonObject { put("jsonrpc", "2.0"); put("id", request.getValue("id"))
                    put("result", Json.parseToJsonElement("""{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"burp-suite","version":"late"}}""")) }
                    .toString().toByteArray(UTF_8)
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, bytes.size.toLong()); exchange.responseBody.write(bytes)
            } finally { exchange.close() }
        }
        Bridge(port, startupWaitSeconds = 20).use { bridge ->
            bridge.send(initialize)
            Thread.sleep(2500)
            server.bind(InetSocketAddress("127.0.0.1", port), 0)
            server.start()
            try {
                val response = bridge.read(15)
                assertEquals("late", response.getValue("result").jsonObject.getValue("serverInfo").jsonObject.getValue("version").jsonPrimitive.content)
            } finally { server.stop(0) }
        }
    }

    @Test fun `startup wait expires with an explicit error`() {
        val unusedPort = ServerSocket(0).use { it.localPort }
        Bridge(unusedPort, startupWaitSeconds = 2).use { bridge ->
            val started = System.nanoTime()
            bridge.send(initialize)
            val response = bridge.read(15)
            assertTrue(response.containsKey("error"))
            assertTrue(System.nanoTime() - started >= 1_500_000_000L)
        }
    }

    @Test fun `startup wait defaults and clamps the environment value`() {
        assertEquals(45, startupWaitFromEnv(emptyMap()).seconds)
        assertEquals(0, startupWaitFromEnv(mapOf("BURP_MCP_STARTUP_WAIT_SECONDS" to "-5")).seconds)
        assertEquals(600, startupWaitFromEnv(mapOf("BURP_MCP_STARTUP_WAIT_SECONDS" to "9999")).seconds)
        assertEquals(45, startupWaitFromEnv(mapOf("BURP_MCP_STARTUP_WAIT_SECONDS" to "abc")).seconds)
    }
}
