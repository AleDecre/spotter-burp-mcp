# Changelog

## 1.0.0

First public version of Spotter, a fork based on PortSwigger's mcp-server 1.4.0 (commit 2910340).

### Added
- Selective, reversible HTTP masking with stable HMAC placeholders, sensitive terms, allowlist, recovery key and project persistence.
- `privacy_*` tools: history and site map search, exchange documents, send and variants (anomalies only), access-control helpers (`authFrom`, `stripAuth`), decode, compare, parameters, WebSocket history, Scanner audits and issues, Collaborator (Professional).
- Data written with HTML character references, JavaScript escapes or percent-encoding (also nested) is masked like the same data in clear; parameters inside quoted URLs, text fields of multipart bodies and values returned by JavaScript getters are masked by field name.
- Italian tax codes (check character verified) and phone numbers have their own categories, `TAXID` and `PHONE`.
- Any HTTP method can be listed and sent (TRACE, invented verbs for verb tampering), except CONNECT.
- Sequential numeric IDs are recognised from the target's responses and kept readable, so the agent can test other objects; can be switched off.
- A request that spells out in clear a value the agent only knows as a placeholder is held for the user (*Send anyway* / *Deny*).
- Context menu: **Copy masked target**, **Copy MCP reference** (one line) and **Copy masked selection + MCP reference**.
- `privacy_access_matrix`: captured requests replayed as other users and without credentials, compared with the stored response, returned as a Markdown table of leads.
- Optional use of Burp's built-in MCP server (Burp 2026.12+): Repeater tabs as evidence, `privacy_sequencer`, and Burp's own tools through `privacy_burp_tool`, all masked and approved locally; without it nothing changes.
- Burp's request engine for batches and the Ctrl+Alt+M hotkey where Burp offers them (Montoya 2026.7), with the previous behaviour on older Burp.
- Verdicts in Organizer (`privacy_set_verdict`, `privacy_read_note`), recent activity and coverage tools.
- Stdio bridge for Claude Desktop, named by content so updates keep the client configuration valid.
- One-click **Install in Claude Desktop** (backup, keeps other servers) and automatic update of an installed entry.
- Workflow instructions sent to clients on connect; client status and last call in the Spotter tab.
- Plugin API (`PrivacyPlugin`) for team-specific tools, with workflow lines for connecting clients and a state line in `privacy_status`.
- Spotter tab redesign: status header, Connect / Privacy / Review / Server & permissions tabs, confirmations before changes that lower protection, clearer approval dialogs.

### Changed
- The version comes from `gradle.properties` only.
- Release jars carry LICENSE, NOTICE and third-party notices under `META-INF/burp-mcp-privacy/`.

### Removed
- The PortSwigger-branded Codex plugin (`plugins/`, `.agents/`), which configured the official extension.
- The unused legacy proxy jar `libs/mcp-proxy-all.jar`.
