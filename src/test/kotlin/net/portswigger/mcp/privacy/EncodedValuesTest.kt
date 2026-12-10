package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.util.Base64

class EncodedValuesTest {
    private val origin = "https://app.example:443"
    private val saml = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_a1b2c3d4e5f6\" Version=\"2.0\" " +
        "IssueInstant=\"2026-12-01T10:00:00Z\" Destination=\"https://app.customer-canary.example/suite/saml\">" +
        "<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">https://sts.windows.net/0f1e2d3c-tenant-canary/</saml:Issuer>" +
        "<saml:NameID>mario.rossi.canary</saml:NameID><saml:Attribute Name=\"http://schemas.microsoft.com/identity/claims/objectidentifier\">" +
        "<saml:AttributeValue>objectid-canary-77</saml:AttributeValue></saml:Attribute></samlp:Response>"
    private val canaries = listOf("mario.rossi.canary", "tenant-canary", "objectid-canary-77", "customer-canary", "_a1b2c3d4e5f6")
    private val placeholder = Regex(HttpMasker.TOKEN_PATTERN)
    private fun form(body: String) = "POST /suite/saml HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n$body"
    private fun html(body: String) = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n$body"

    @Test fun `a SAML response is masked whole and what it hides stays masked elsewhere`() {
        val masker = HttpMasker()
        val b64 = Base64.getEncoder().encodeToString(saml.toByteArray(UTF_8))
        val request = form("SAMLResponse=" + URLEncoder.encode(b64, UTF_8) + "&RelayState=abc")
        val response = html("<p>Welcome mario.rossi.canary</p><form><input type=\"hidden\" name=\"SAMLResponse\" value=\"$b64\"/></form>")
        val (maskedRequest, maskedResponse) = masker.maskPair(request, response, origin)
        assertFalse(maskedRequest.contains("PHNhbWxw"), maskedRequest); assertFalse(maskedResponse.contains("PHNhbWxw"), maskedResponse)
        assertTrue(maskedRequest.contains("_ENCODED_"), maskedRequest)
        canaries.forEach { assertFalse(maskedResponse.contains(it), maskedResponse) }
        assertEquals(request, masker.restore(maskedRequest, origin)); assertEquals(response, masker.restore(maskedResponse, origin))

        // Decoded view: structure readable, values masked, placeholders restore.
        val token = placeholder.findAll(maskedRequest).first { it.groupValues[3] == "ENCODED" }.value
        val (decoded, view) = masker.decodedView(origin, masker.restore(token, origin))!!
        assertEquals(listOf("url", "base64"), decoded.steps); assertEquals("xml", decoded.kind)
        listOf("<saml:NameID>", "urn:oasis:names:tc:SAML:2.0:protocol", "2026-12-01T10:00:00Z", "Version=\"2.0\"",
            "http://schemas.microsoft.com/identity/claims/objectidentifier").forEach { assertTrue(view.contains(it), view) }
        canaries.forEach { assertFalse(view.contains(it), view) }
        val restored = masker.restore(view, origin)
        assertEquals(saml, restored)

        // Re-encoding a modified copy gives the original encoding of the restored text.
        val edited = view.replace("Version=\"2.0\"", "Version=\"2.1\"")
        val sent = EncodedValues.encodeMacros("SAMLResponse=[MCP: ENCODE ${decoded.steps.reversed().joinToString(",")}]${masker.restore(edited, origin)}[/MCP]")
        assertEquals(saml.replace("Version=\"2.0\"", "Version=\"2.1\""), EncodedValues.decode(sent.removePrefix("SAMLResponse="))!!.text)
    }

    @Test fun `deflated redirect binding values and JWTs are decoded generically`() {
        val masker = HttpMasker()
        val value = EncodedValues.encodeMacros("[MCP: ENCODE deflate,base64,url]$saml[/MCP]")
        val request = "GET /saml?SAMLRequest=$value&x=1 HTTP/1.1\r\nHost: app.example\r\n\r\n"
        val (masked, _) = masker.maskPair(request, "", origin)
        assertFalse(masked.contains(value.take(20)), masked)
        val token = placeholder.findAll(masked).first { it.groupValues[3] == "ENCODED" }.value
        assertEquals(listOf("url", "base64", "deflate"), masker.decodedView(origin, masker.restore(token, origin))!!.first.steps)

        val enc = Base64.getUrlEncoder().withoutPadding()
        val jwt = enc.encodeToString("{\"alg\":\"RS256\",\"typ\":\"JWT\"}".toByteArray()) + "." +
            enc.encodeToString("{\"sub\":\"user-canary-1\",\"tid\":\"tenant-canary\",\"exp\":1700000000,\"roles\":[\"admin\"]}".toByteArray()) + ".c2lnbmF0dXJl"
        val (decoded, view) = masker.decodedView(origin, jwt)!!
        assertEquals("jwt", decoded.kind)
        assertTrue(view.contains("\"alg\":\"RS256\"") && view.contains("\"sub\":") && view.contains("\"admin\""), view)
        assertFalse(view.contains("user-canary-1") || view.contains("tenant-canary"), view)
        val rebuilt = EncodedValues.encodeMacros("[MCP: ENCODE jwt]" + masker.restore(view, origin) + "\nc2lnbmF0dXJl[/MCP]")
        assertEquals(jwt, rebuilt)
    }

    @Test fun `random tokens are masked but integrity hashes and data URIs stay readable`() {
        val masker = HttpMasker()
        val token = "k9Xm2Qz7Lp4Rt8Vw1Yb6Nc3Hd5Fg0JsAe"
        val sri = "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"
        val png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
        val response = html("<p>ref $token</p><script src=\"/a.js\" integrity=\"$sri\"></script><img src=\"data:image/png;base64,$png\">")
        val (_, masked) = masker.maskPair(form("a=1"), response, origin)
        assertFalse(masked.contains(token), masked)
        assertTrue(masked.contains(sri), masked); assertTrue(masked.contains(png), masked)
    }

    @Test fun `common words are not propagated into code, identifiers and parameter names stay readable`() {
        val masker = HttpMasker()
        val request = "GET /x?user=appian&appian_environment=prod&username=links HTTP/1.1\r\nHost: app.example\r\n\r\n"
        val script = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\nvar l=document.links;function f(){return getElementById('x')}"
        val (maskedRequest, maskedScript) = masker.maskPair(request, script, origin)
        assertFalse(maskedRequest.contains("user=appian&"), maskedRequest)
        assertTrue(maskedRequest.contains("&appian_environment=prod"), maskedRequest)
        assertTrue(maskedScript.contains("document.links;"), maskedScript)
        // In data (JSON text) the same value is still masked.
        val (_, json) = masker.maskPair(request, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"memo\":\"see links\"}", origin)
        assertFalse(json.contains("links"), json)
        assertTrue(HttpMasker.commonWord("getElementById")); assertFalse(HttpMasker.commonWord("Rose")); assertFalse(HttpMasker.commonWord("mrossi"))
    }

    @Test fun `very long encoded values are scanned linearly`() {
        val masker = HttpMasker()
        val big = Base64.getEncoder().encodeToString(ByteArray(1_500_000) { (it * 31 % 251).toByte() })
        val request = "POST /u HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\n\r\n{\"blob\":\"${big.replace("/", "\\/")}\"}"
        val (masked, _) = masker.maskPair(request, "", origin)
        assertEquals(request, masker.restore(masked, origin))
    }
}
