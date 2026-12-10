package net.portswigger.mcp.tools

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PrivacyAlternativeTest {
    @Test fun `blocked tools point to their privacy equivalent`() {
        for (name in listOf("send_http1_request", "send_http2_request", "create_repeater_tab", "create_repeater_tab_http2"))
            assertTrue(privacyAlternative(name).contains("privacy_send_http_request"), name)
        assertTrue(privacyAlternative("send_to_intruder").contains("destination=intruder"))
        assertTrue(privacyAlternative("get_proxy_http_history_regex").contains("privacy_list_http_history"))
        assertTrue(privacyAlternative("get_scanner_issues").contains("privacy_list_issues"))
    }
}
