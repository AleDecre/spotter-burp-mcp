# Changelog

## Unreleased

First public version of Spotter, a fork based on PortSwigger's mcp-server 1.4.0 (commit 2910340).

### Added
- Selective, reversible HTTP masking with stable HMAC placeholders, sensitive terms, allowlist, recovery key and project persistence.
- `privacy_*` tools: history and site map search, exchange documents, send and variants (anomalies only), access-control helpers (`authFrom`, `stripAuth`), decode, compare, parameters, WebSocket history, Scanner audits and issues, Collaborator (Professional).
- Verdicts in Organizer (`privacy_set_verdict`, `privacy_read_note`), recent activity and coverage tools.
- Stdio bridge for Claude Desktop, named by content so updates keep the client configuration valid.
- One-click **Install in Claude Desktop** (backup, keeps other servers) and automatic update of an installed entry.
- Workflow instructions sent to clients on connect; client status and last call in the Spotter tab.
- Plugin API (`PrivacyPlugin`) for team-specific tools.
- Spotter tab redesign: status header, Connect / Privacy / Review / Server & permissions tabs, confirmations before changes that lower protection, clearer approval dialogs.

### Changed
- The version comes from `gradle.properties` only.
- Release jars carry LICENSE, NOTICE and third-party notices under `META-INF/burp-mcp-privacy/`.

### Removed
- The PortSwigger-branded Codex plugin (`plugins/`, `.agents/`), which configured the official extension.
- The unused legacy proxy jar `libs/mcp-proxy-all.jar`.
