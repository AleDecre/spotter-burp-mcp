package net.portswigger.mcp.privacy

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

/**
 * Data written with HTML character references, JavaScript escapes or percent-encoding is masked like the same data in
 * clear, and typed personal data (tax codes, phone numbers, one-time codes) is recognised.
 */
class EscapedTextMaskingTest {
    private val origin = "https://shop.example:443"
    private val request = "GET /group/home HTTP/1.1\r\nHost: shop.example\r\n\r\n"
    private fun html(body: String) = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<html><head>$body</head><body></body></html>"
    private fun masked(body: String, masker: HttpMasker = HttpMasker()) = masker.maskPair(request, html(body), origin).second

    @Test fun `hosts written with html character references are masked`() {
        val masker = HttpMasker()
        val page = "<link rel=\"canonical\" href=\"https&#x3a;&#x2f;&#x2f;dev&#x2e;backoffice&#x2e;example&#x2f;web&#x2f;guest\">" +
            "<link href=\"https&#58;&#47;&#47;shop&#46;example&#47;o&#47;theme&#47;css&#47;main&#46;css\" rel=\"stylesheet\">"
        val out = masked(page, masker)
        assertFalse(out.contains("backoffice"), out)
        assertFalse(out.contains("shop&#46;example"), out)
        // The path stays readable and the placeholder restores to the original spelling.
        assertTrue(out.contains("&#x2f;web&#x2f;guest"), out)
        assertEquals(html(page), masker.restore(out, origin))
    }

    @Test fun `parameters inside javascript-escaped and percent-encoded urls are masked`() {
        val masker = HttpMasker()
        val page = "<script>Liferay.currentURL='\\x2fgroup\\x2fhome\\x3fp_p_id\\x3dcom_acme_portlet_login_LoginPortlet\\x26p_auth\\x3dQwErTyUi\\x26_login\\x3dmrossi77';" +
            "var refreshURL='\\x2fc\\x2fportal\\x2flogin\\x3fredirect\\x3d\\x252Fgroup\\x252Fhome\\x253FdoAsUserId\\x253DZx9Kq2Lm';</script>" +
            "<a href=\"/c/portal/logout?currentURL=%2Fgroup%2Fhome%3Fp_auth%3DQwErTyUi%26_com_acme_portlet_ticket%3DPlMnBvCx\">x</a>"
        val out = masked(page, masker)
        for (secret in listOf("QwErTyUi", "com_acme_portlet_login_LoginPortlet", "mrossi77", "Zx9Kq2Lm", "PlMnBvCx")) assertFalse(out.contains(secret), "$secret in $out")
        assertTrue(out.contains("\\x2fgroup\\x2fhome\\x3fp_p_id\\x3d"), out)
        assertEquals(html(page), masker.restore(out, origin))
    }

    @Test fun `a csrf parameter is masked in the request line and in the referer`() {
        val masker = HttpMasker()
        val req = "GET /c/portal/login?p_auth=QwErTyUi&p_p_state=normal HTTP/1.1\r\nHost: shop.example\r\nReferer: https://shop.example/home?p_auth=QwErTyUi\r\n\r\n"
        val (out, _) = masker.maskPair(req, html(""), origin)
        assertFalse(out.contains("QwErTyUi"), out); assertTrue(out.contains("p_p_state=normal"), out)
        assertEquals(req, masker.restore(out, origin))
    }

    @Test fun `text fields of a multipart body are masked by field name`() {
        val masker = HttpMasker()
        val req = "POST /verify HTTP/1.1\r\nHost: shop.example\r\nContent-Type: multipart/form-data; boundary=----b0\r\n\r\n" +
            "------b0\r\nContent-Disposition: form-data; name=\"otp\"\r\n\r\n482913\r\n" +
            "------b0\r\nContent-Disposition: form-data; name=\"codopt\"\r\n\r\n771204\r\n" +
            "------b0\r\nContent-Disposition: form-data; name=\"step\"\r\n\r\nverify\r\n------b0--\r\n"
        val (out, _) = masker.maskPair(req, html(""), origin)
        assertFalse(out.contains("482913"), out); assertFalse(out.contains("771204"), out)
        assertTrue(out.contains("name=\"otp\"") && out.contains("\r\n\r\nverify\r\n"), out)
        assertEquals(req, masker.restore(out, origin))
    }

    @Test fun `italian tax codes and phone numbers are masked wherever they appear`() {
        val masker = HttpMasker()
        val page = "<input type=\"hidden\" name=\"codicefiscale\" value=\"RSSMRA85T10A562S\"><script>var tdato = \"RSSMRA85T10A562S\";</script>" +
            "<p>Titolare RSSMRA85T10A562S, cellulare 333 1234567, alternativo +39 02 12345678.</p><p>Ordine 3000000001 del 2026</p>"
        val out = masked(page, masker)
        assertFalse(out.contains("RSSMRA85T10A562S"), out)
        assertFalse(out.contains("1234567"), out); assertFalse(out.contains("12345678"), out)
        assertTrue(out.contains("_TAXID_") && out.contains("_PHONE_"), out)
        // A string shaped like a tax code with a wrong check character is not one.
        assertTrue(masked("<p>RSSMRA85T10A562X</p>").contains("RSSMRA85T10A562X"))
        assertEquals(html(page), masker.restore(out, origin))
    }

    @Test fun `values returned by javascript getters are masked and then propagate to prose`() {
        val masker = HttpMasker()
        val page = "<title>Anna Bianchi - Area riservata</title><script>Liferay.ThemeDisplay={getCompanyId:function(){return\"90155\"}," +
            "getUserName: function() { return 'Anna\\x20Bianchi'; },getLanguageId:function(){return\"it_IT\"},isSignedIn:function(){return true}};</script>"
        val out = masked(page, masker)
        assertFalse(out.contains("90155"), out); assertFalse(out.contains("Bianchi"), out)
        assertTrue(out.contains("isSignedIn:function(){return true}"), out)
        assertEquals(html(page), masker.restore(out, origin))
    }

    @Test fun `field names are read by their last part, and markup vocabulary stays readable`() {
        val req = "TRACE /api?_com_acme_portlet_user=annab&form.code=Z9 HTTP/1.1\r\nHost: shop.example\r\nSec-Fetch-User: ?1\r\nSec-CH-UA-Mobile: ?0\r\n\r\n"
        val masker = HttpMasker()
        val (out, page) = masker.maskPair(req, html("<input placeholder=\"Cerca nel sito\" data-count=\"12\"><a href=\"/profile?telefono=0212345678&amp;lang=it\">x</a>"), origin)
        // An unusual method is still the request line: method and version stay, the data in the path is masked.
        assertTrue(out.startsWith("TRACE /api?_com_acme_portlet_user=__MCP_"), out)
        assertFalse(out.contains("annab") || out.contains("Z9"), out)
        assertTrue(out.contains("Sec-Fetch-User: ?1") && out.contains("Sec-CH-UA-Mobile: ?0"), out)
        assertTrue(page.contains("placeholder=\"Cerca nel sito\"") && page.contains("data-count=\"12\"") && page.contains("lang=it"), page)
        assertFalse(page.contains("0212345678"), page)
        assertEquals(req, masker.restore(out, origin))
    }

    @Test fun `a known value inside a parameter name is shown as its placeholder`() {
        val masker = HttpMasker()
        masker.maskPair("GET /web?p_p_id=com_acme_portlet_login_LoginPortlet HTTP/1.1\r\nHost: shop.example\r\n\r\n", html(""), origin)
        val names = masker.maskNames(origin, listOf("_com_acme_portlet_login_LoginPortlet_formDate", "p_p_lifecycle"))
        assertTrue(Regex("___MCP_[0-9a-f]{8}_VALUE_[0-9a-f]{12}___formDate").matches(names[0]), names[0])
        assertEquals("p_p_lifecycle", names[1])
    }

    @Test fun `a host written as a regular expression is masked whole`() {
        val masker = HttpMasker()
        val page = "<script>var allowed = /^https:\\/\\/portal\\.acme-bank\\.test\\//; var scope = '^https://portal\\.acme-bank.\\test/.*$';</script>" +
            "<p>The portal is up. See https:\\/\\/portal.acme-bank.test\\/api.</p>"
        val out = masked(page, masker)
        assertFalse(out.contains("acme-bank") || out.contains("\\test"), out)
        // The first label alone is not learned as a value: the word stays readable elsewhere.
        assertTrue(out.contains("The portal is up."), out)
        assertTrue(Regex("__MCP_[0-9a-f]{8}_HOST_").containsMatchIn(out), out)
        assertEquals(html(page), masker.restore(out, origin))
    }

    @Test fun `reserved example domains stay readable, also percent-encoded`() {
        val out = masked("<a href=\"/redirect?url=https%3A%2F%2Fexample.com%2Fx\">a</a><a href=\"https://www.example.org/y\">b</a>" +
            "<a href=\"/redirect?url=https%3A%2F%2Fpartner.acme.com%2Fx\">c</a>")
        assertTrue(out.contains("https%3A%2F%2Fexample.com%2Fx") && out.contains("https://www.example.org/y"), out)
        assertFalse(out.contains("acme"), out)
    }
}
