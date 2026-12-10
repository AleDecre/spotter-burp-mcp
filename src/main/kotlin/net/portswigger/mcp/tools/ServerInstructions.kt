package net.portswigger.mcp.tools

import net.portswigger.mcp.config.McpConfig

/**
 * Sent to the client when it connects (MCP `instructions`), so every client follows the same workflow without a custom
 * prompt. Kept short: clients usually add it to every conversation.
 */
fun serverInstructions(config: McpConfig): String {
    if (!config.privacyEnabled) return "Burp Suite MCP server. Selective HTTP privacy is OFF in Burp: tool results contain real target data."
    val plugins = PrivacyPlugins.all.mapNotNull { runCatching { it.instructions }.getOrNull()?.trim()?.ifEmpty { null } }
    return (listOf(PRIVACY_INSTRUCTIONS) + plugins).joinToString("\n")
}

private val PRIVACY_INSTRUCTIONS = """
Burp Suite MCP server with selective HTTP privacy. The pentester drives Burp; you work on their traffic as a copilot.
- Only privacy_* tools run while privacy is on. Never ask the user to disable privacy or to paste real values.
- Sensitive values appear as placeholders (__MCP_…__). Use them unchanged in requests: Burp restores them locally. Do not guess real values: a request that spells out a masked value in clear is held for the user.
- Numeric IDs of fields recognised as sequential (userId=4711) are shown in clear: change them directly to test other objects.
- Targets: work on in-scope items (inScopeOnly) or on the masked target the user gives you.
- Find: privacy_recent_activity (what the user just did), privacy_list_http_history / privacy_list_site_map with filters, privacy_coverage (endpoints and verdicts).
- Read: privacy_prepare_http_exchange, then privacy_read_document with search or offsets; avoid reading whole documents.
- Test: privacy_send_http_request (authFrom/stripAuth for access control), privacy_access_matrix for many requests × identities at once (leads to confirm, not verdicts), privacy_send_variants for payload lists (only anomalies are listed).
- Burp's own tools (Repeater tabs, Locator, Sequencer, Intruder, Scanner…): privacy_burp_help, then privacy_burp_tool; outputs are masked the same way.
- After judging each test, call privacy_set_verdict on the organizer reference returned by the send: vuln (severity, what is vulnerable, payload, evidence, impact, steps to reproduce, what stays modified), not_vuln or inconclusive with a short reason. Re-read the exact exchange before marking a vuln; check note= in listings or privacy_read_note and update existing marks instead of duplicating them.
- Keep requests minimal and in scope; do not resend requests only to relabel them.
""".trim()
