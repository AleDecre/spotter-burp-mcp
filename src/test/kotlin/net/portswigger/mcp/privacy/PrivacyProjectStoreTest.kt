package net.portswigger.mcp.privacy

import burp.api.montoya.core.ByteArray as BurpBytes
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.*
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

class PrivacyProjectStoreTest {
    private val requestText = "POST /profile HTTP/1.1\r\nHost: customer.example\r\nContent-Type: application/json\r\n\r\n{\"sub\":\"private-sub-canary\",\"memo\":\"hello\"}"
    private val responseText = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"jti\":\"private-jti-canary\"}"
    private fun bytes(raw: kotlin.ByteArray): BurpBytes = mockk<BurpBytes>().also { obj ->
        every { obj.bytes } returns raw; every { obj.length() } returns raw.size
    }
    private fun service(host: String, port: Int, secure: Boolean): HttpService = mockk<HttpService>().also { obj ->
        every { obj.host() } returns host; every { obj.port() } returns port; every { obj.secure() } returns secure
    }
    private fun request(raw: String, svc: HttpService): HttpRequest = mockk<HttpRequest>().also { obj ->
        every { obj.httpService() } returns svc; every { obj.toString() } returns raw
        every { obj.toByteArray() } returns bytes(raw.toByteArray())
        every { obj.url() } returns "https://${svc.host()}/profile"
        every { obj.method() } returns "POST"
    }
    private fun response(raw: String): HttpResponse = mockk<HttpResponse>().also { obj ->
        every { obj.toString() } returns raw; every { obj.toByteArray() } returns bytes(raw.toByteArray())
        every { obj.statusCode() } returns 200
    }
    @BeforeEach fun factories() {
        mockkStatic(HttpService::class); mockkStatic(HttpRequest::class); mockkStatic(HttpResponse::class); mockkStatic(BurpBytes::class)
        every { HttpService.httpService(any<String>(), any<Int>(), any<Boolean>()) } answers { service(firstArg(), secondArg(), thirdArg()) }
        every { BurpBytes.byteArray(*anyByteVararg()) } answers { bytes(firstArg()) }
        every { HttpRequest.httpRequest(any<HttpService>(), any<BurpBytes>()) } answers { request(secondArg<BurpBytes>().bytes.toString(Charsets.UTF_8), firstArg()) }
        every { HttpResponse.httpResponse(any<BurpBytes>()) } answers { response(firstArg<BurpBytes>().bytes.toString(Charsets.UTF_8)) }
    }
    @AfterEach fun cleanFactories() { unmockkStatic(HttpService::class); unmockkStatic(HttpRequest::class); unmockkStatic(HttpResponse::class); unmockkStatic(BurpBytes::class) }
    private fun config(data: MutableMap<String, Any>, failWrites: Boolean = false): McpConfig {
        val storage = mockk<PersistedObject>()
        every { storage.getString(any()) } answers { data[firstArg()] as? String }
        every { storage.getBoolean(any()) } answers { data[firstArg()] as? Boolean }
        every { storage.getInteger(any()) } answers { data[firstArg()] as? Int }
        every { storage.setString(any(), any()) } answers { if(failWrites) error("private-storage-error");data[firstArg()] = secondArg<String>() }
        every { storage.setBoolean(any(), any()) } answers { data[firstArg()] = secondArg<Boolean>() }
        return McpConfig(storage, mockk<Logging>(relaxed = true)).also { it.enableProjectPersistence(automatic = false) }
    }
    @Test fun `project reopen preserves copied references aliases evidence and trace but not cached documents`() {
        val project = mutableMapOf<String, Any>()
        val first = config(project)
        val req = request(requestText, service("customer.example",443,true)); val res = response(responseText)
        val exported = SharedCopy(PrivateSharing.create(first,req,res))
        val ref = exported.reference
        val masked = exported.request!!
        val generation = first.privacySession.generation()
        val document = first.privacySession.snapshot().documents.keys.first()
        val page = first.privacySession.read(document,0,16000)
        first.activity.begin("privacy_read_document", "fixture") // Simulated interrupted call.
        first.flushPrivacyState(); first.cleanup()
        assertTrue(project.containsKey(PrivacyProjectStore.KEY))
        val reopened = config(project)
        try {
            assertEquals(generation,reopened.privacySession.generation())
            assertEquals(requestText,reopened.privacySession.restore(masked,"https://customer.example:443",generation))
            // Masked documents and the local preview are caches: not written to the project (every write grows the .burp file).
            assertTrue(page.content.isNotEmpty())
            assertThrows(PrivacyException::class.java) { reopened.privacySession.read(document,0,16000) }
            assertTrue(project.containsKey(PrivacyProjectStore.TRAFFIC_KEY))
            val restoredRef = reopened.privacySession.resolve(ref)
            assertEquals(requestText,reopened.privateTraffic.get(restoredRef.historyId)!!.request.toString())
            assertEquals(responseText,reopened.privateTraffic.get(restoredRef.historyId)!!.response.toString())
            assertEquals("INTERRUPTED",reopened.activity.snapshot().last().status)
            val again = SharedCopy(PrivateSharing.create(reopened,req,res))
            assertEquals(masked,again.request)
            assertNotEquals(ref,again.reference)
            val otherProject = config(mutableMapOf())
            try { assertThrows(PrivacyException::class.java) { otherProject.privacySession.resolve(ref) }; assertEquals(0,otherProject.privacySession.aliasCount()) }
            finally { otherProject.cleanup() }
            reopened.resetPrivacyState()
        } finally { reopened.cleanup() }
        val reset = config(project)
        try {
            assertEquals(0,reset.privacySession.aliasCount());assertTrue(reset.privateTraffic.list("captured").isEmpty());assertTrue(reset.activity.snapshot().isEmpty())
            assertThrows(PrivacyException::class.java) { reset.privacySession.resolve(ref) }
        } finally { reset.cleanup() }
    }
    @Test fun `unreadable project state is retained and blocks privacy use until explicit reset`() {
        val saved = "gzip:invalid-project-state"
        val project = mutableMapOf<String,Any>(PrivacyProjectStore.KEY to saved)
        val config = config(project)
        assertThrows(PrivacyException::class.java) { config.assertPrivacyStateReady() }
        config.cleanup()
        assertEquals(saved,project[PrivacyProjectStore.KEY])
        val reset = config(project)
        try { reset.resetPrivacyState(); reset.assertPrivacyStateReady(); assertNotEquals(saved,project[PrivacyProjectStore.KEY]) }
        finally { reset.cleanup() }
    }
    @Test fun `failed project save blocks reusable clipboard export instead of claiming persistence`() {
        val config = config(mutableMapOf(),failWrites = true)
        try {
            val req = request(requestText,service("customer.example",443,true))
            val error = assertThrows(PrivacyException::class.java) { PrivateSharing.create(config,req,response(responseText)) }
            assertEquals("Privacy state could not be saved in the Burp project",error.message)
            assertFalse(error.message!!.contains("private-storage-error"))
        } finally { config.cleanup() }
    }
    @Test fun `invalid captured state does not partially install a restored map`() {
        val project = mutableMapOf<String,Any>()
        val first = config(project)
        val req = request(requestText,service("customer.example",443,true))
        PrivateSharing.create(first,req,response(responseText))
        val state = PrivacyProjectState(session = first.privacySession.snapshot(), traffic = first.privateTraffic.snapshot(), activity = first.activity.persistentState())
        first.cleanup()
        val invalid = state.copy(traffic = state.traffic.copy(entries = state.traffic.entries.map { it.copy(port = 0) }))
        val storage = mockk<PersistedObject>()
        every { storage.setString(any(),any()) } answers { project[firstArg()] = secondArg<String>() }
        val writer = PrivacyProjectStore(storage,mockk<Logging>(relaxed=true)) { invalid }
        writer.changed();writer.flush()
        val encoded = project[PrivacyProjectStore.KEY]
        val reopened = config(project)
        try {
            assertThrows(PrivacyException::class.java) { reopened.assertPrivacyStateReady() }
            assertEquals(0,reopened.privacySession.aliasCount())
        } finally { reopened.cleanup() }
        assertEquals(encoded,project[PrivacyProjectStore.KEY])
    }
    @Test fun `late clipboard worker cannot overwrite saved state after extension unload`() {
        val project = mutableMapOf<String,Any>()
        val config = config(project)
        val req = request(requestText,service("customer.example",443,true))
        PrivateSharing.create(config,req,response(responseText))
        config.cleanup()
        val saved = project[PrivacyProjectStore.KEY]
        assertThrows(PrivacyException::class.java) { config.flushPrivacyState() }
        assertThrows(PrivacyException::class.java) { config.assertPrivacyStateReady() }
        assertEquals(saved,project[PrivacyProjectStore.KEY])
        val reopened = config(project)
        try { assertTrue(reopened.privacySession.aliasCount() > 0) } finally { reopened.cleanup() }
    }
    @Test fun `tampered mapping is rejected without assigning aliases to different originals`() {
        val masker = HttpMasker()
        masker.maskPair(requestText,responseText,"https://customer.example:443")
        val state = masker.snapshot()
        val corrupted = state.copy(values = state.values.mapIndexed { index, v -> if(index == 0) v.copy(token = v.token.replace("_${state.namespace.take(8)}_","_00000000_")) else v })
        assertThrows(IllegalArgumentException::class.java) { HttpMasker.fromState(corrupted) }
    }
}
