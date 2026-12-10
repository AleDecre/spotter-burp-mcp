package net.portswigger.mcp.privacy

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.logging.Logging
import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class PrivateSharingTest {
    private fun config(): McpConfig {
        val storage = mockk<PersistedObject>(relaxed = true)
        every { storage.getBoolean("_privacyEnabled") } returns true
        every { storage.getString("privacyTerms") } returns ""
        return McpConfig(storage, mockk<Logging>(relaxed = true))
    }
    @Test fun `complete clipboard copy hides claims and response-only secrets and links to evidence`() {
        val config = config()
        val request = mockk<HttpRequest>(); val response = mockk<HttpResponse>()
        val raw = "POST /api HTTP/1.1\r\nHost: tenant.example\r\nContent-Type: application/json\r\n\r\n{\"sub\":\"person-sub-canary\",\"jti\":\"token-jti-canary\",\"memo\":\"response-only-secret\",\"payload\":\"${"x".repeat(40000)}\"}"
        every { request.toString() } returns raw
        every { request.url() } returns "https://tenant.example/api"
        every { response.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"password\":\"response-only-secret\"}"
        val exported = PrivateSharing.create(config, request, response)
        for (secret in listOf("tenant.example", "person-sub-canary", "token-jti-canary", "response-only-secret")) assertFalse(exported.contains(secret))
        val copy = SharedCopy(exported)
        val ref = config.privacySession.resolve(copy.reference)
        assertEquals("selected", ref.source)
        assertSame(request, config.privateTraffic.get(ref.historyId)!!.request)
        // The copy is capped (the rest stays readable through MCP) and never JSON-escaped.
        val maskedRequest = copy.request!!
        assertTrue(maskedRequest.length <= PrivateSharing.COPY_LIMIT)
        assertNotNull(copy.field("truncated"))
        assertTrue(maskedRequest.contains("{\"sub\":\"__MCP_"), maskedRequest.take(300))
        assertFalse(exported.contains("\\\""))
        assertTrue(raw.startsWith(config.privacySession.restore(maskedRequest, ref.origin, ref.generation)))
        assertTrue(config.privacySession.localMappings().any { it.original == "person-sub-canary" })
        config.privacySession.reset()
        assertTrue(config.privacySession.localMappings().isEmpty())
        assertThrows(PrivacyException::class.java) { config.privacySession.resolve(copy.reference) }
    }
    @Test fun `truncated copy never cuts a placeholder in half`() {
        val config = config(); val req = mockk<HttpRequest>()
        every { req.url() } returns "https://tenant.example/api"
        // Many short secrets: wherever the limit falls, it is likely to land inside a placeholder.
        val body = (1..900).joinToString("&") { "password=secret-value-$it" }
        val raw = "POST /api HTTP/1.1\r\nHost: tenant.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n$body"
        every { req.toString() } returns raw
        val copy = SharedCopy(PrivateSharing.create(config, req, null, "request"))
        val masked = copy.request!!
        assertTrue(masked.length <= PrivateSharing.COPY_LIMIT)
        assertNotNull(copy.field("truncated"))
        val last = masked.lastIndexOf(HttpMasker.PREFIX)
        assertTrue(last >= 0 && Regex(HttpMasker.TOKEN_PATTERN).matchAt(masked, last) != null, masked.takeLast(80))
        assertTrue((1 until HttpMasker.PREFIX.length).none { masked.endsWith(HttpMasker.PREFIX.take(it)) }, masked.takeLast(80))
        val ref = config.privacySession.resolve(copy.reference)
        assertTrue(raw.startsWith(config.privacySession.restore(masked, ref.origin, ref.generation)))
        assertFalse(masked.contains("secret-value-"))
    }
    @Test fun `font response keeps filtered headers and full request while explicitly omitting its binary body`() {
        val config = config(); val req = mockk<HttpRequest>(); val res = mockk<HttpResponse>()
        val raw = "GET /assets/font.woff HTTP/2\r\nHost: customer.example\r\nAuthorization: Bearer private-token-canary\r\n\r\n"
        every { req.url() } returns "https://customer.example/assets/font.woff"
        every { req.toString() } returns raw
        every { res.toString() } returns "HTTP/2 200 OK\r\nContent-Type: font/woff\r\nContent-Length: 1024\r\nSet-Cookie: sid=private-cookie-canary; Secure\r\n\r\nbinary-body-canary\u0000"
        for (part in listOf("exchange","request","response")) {
            val exported = PrivateSharing.create(config,req,res,part)
            val copy = SharedCopy(exported)
            assertEquals("unsupported_content_type",copy.field("response-body-omitted"))
            for(secret in listOf("customer.example","private-token-canary","private-cookie-canary","binary-body-canary")) assertFalse(exported.contains(secret))
            if(part!="request") {
                val response = copy.response!!
                assertTrue(response.contains("Content-Type: font/woff"));assertTrue(response.contains("RESPONSE BODY OMITTED"));assertTrue(response.contains("Set-Cookie:"))
            }
            if(part!="response") {
                val ref = config.privacySession.resolve(copy.reference)
                assertEquals(raw,config.privacySession.restore(copy.request!!,ref.origin,ref.generation))
            }
        }
    }
    @Test fun `reference copy is one line and selection copy holds only the selected text, masked`() {
        val config = config(); val req = mockk<HttpRequest>(); val res = mockk<HttpResponse>()
        val raw = "GET /api/orders?token=secret-token-canary HTTP/1.1\r\nHost: tenant.example\r\n\r\n"
        val body = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"email\":\"person@tenant.example\",\"state\":\"shipped\",\"note\":\"plain text\"}"
        every { req.url() } returns "https://tenant.example/api/orders?token=secret-token-canary"
        every { req.toString() } returns raw; every { res.toString() } returns body
        val line = PrivateSharing.reference(config, req, res)
        assertFalse(line.contains('\n')); assertTrue(line.startsWith("MCP reference "), line)
        assertTrue(line.contains(": GET https://__MCP_") && line.contains("/api/orders?token=__MCP_"), line)
        for (secret in listOf("tenant.example", "secret-token-canary")) assertFalse(line.contains(secret), line)
        val ref = config.privacySession.resolve(line.removePrefix("MCP reference ").substringBefore(':'))
        assertEquals("selected", ref.source); assertSame(req, config.privateTraffic.get(ref.historyId)!!.request)
        // A selection that starts inside the e-mail takes its placeholder whole and stops where the user stopped.
        val copy = PrivateSharing.selection(config, req, res, true, body.indexOf("tenant.example\",\"state"), body.indexOf("\",\"note"))
        val (head, label, text) = copy.split("\n", limit = 3)
        assertTrue(head.startsWith("MCP reference ")); assertEquals("Selected in the response (masked):", label)
        assertTrue(text.startsWith("__MCP_") && text.endsWith("__\",\"state\":\"shipped"), text)
        assertFalse(copy.contains("tenant.example")); assertFalse(copy.contains("plain text"))
        val path = PrivateSharing.selection(config, req, res, false, raw.indexOf("/api"), raw.indexOf(" HTTP")).substringAfterLast('\n')
        assertTrue(path.startsWith("/api/orders?token=__MCP_") && !path.contains("canary"), path)
        assertThrows(PrivacyException::class.java) { PrivateSharing.selection(config, req, res, true, 5, 5) }
        assertThrows(PrivacyException::class.java) { PrivateSharing.selection(config, req, null, true, 0, 5) }
    }
    @Test fun `single-part copies still discover secrets in the entire pair and never include the other part`() {
        val config = config(); val req = mockk<HttpRequest>(); val res = mockk<HttpResponse>()
        every { req.url() } returns "https://company.test/api"
        every { req.toString() } returns "POST /api HTTP/1.1\r\nHost: company.test\r\nContent-Type: application/json\r\n\r\n{\"memo\":\"canary-shared\"}"
        every { res.toString() } returns "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"password\":\"canary-shared\"}"
        for (part in listOf("request", "response")) {
            val exported = PrivateSharing.create(config, req, res, part)
            val copy = SharedCopy(exported)
            assertFalse(exported.contains("canary-shared"))
            assertNotNull(copy.section(part.uppercase())); assertNull(copy.section(if (part == "request") "RESPONSE" else "REQUEST"))
        }
        every { res.toString() } returns "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\ncompressed"
        val exported = SharedCopy(PrivateSharing.create(config, req, res, "request"))
        assertNotNull(exported.field("response-body-omitted"))
        assertNull(exported.response)
    }
}
