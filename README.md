# Burp Suite MCP Server Extension

The current extension is **1.5.0-privacy.23**. Its native selective HTTP privacy control lives in the Burp MCP tab; while enabled, only `privacy_*` tools can execute. No VSIX or campaign runner is required. This heuristic detector preserves readable text; unknown sensitive data can remain and requires local review. The older bridge examples in [mcp/README.md](mcp/README.md) describe separate optional integrations.

## Overview

Integrate Burp Suite with AI Clients using the Model Context Protocol (MCP).

For more information about the protocol visit: [modelcontextprotocol.io](https://modelcontextprotocol.io/)

## Features

- Connect Burp Suite to AI clients through MCP
- Copyable connection commands for Claude Code, VS Code and Codex
- Serves both Streamable HTTP (`/mcp`) and legacy SSE (`/`) transports
- Comes with packaged Stdio MCP proxy server

## Usage

- Install the extension in Burp Suite
- Configure your Burp MCP server in the extension settings
- Configure your MCP client to use the Burp SSE MCP server or stdio proxy
- Interact with Burp through your client!

## Quick start: Claude Desktop and Burp on the same PC

Use this when Burp Suite and Claude Desktop run on the **same machine**, either both on Windows or both on Linux. You do not need WSL, VS Code or a terminal.

### 1. Load the extension in Burp

1. In Burp, open **Extensions > Installed**. If an older `burp-mcp-...-privacy` extension is listed, select it and click **Remove**.
2. Click **Add**, choose **Java** as the type and select `burp-mcp-privacy-1.5.0-p23.jar` (from the release folder, or `build/libs/burp-mcp-all.jar` if you built it yourself).
3. Open the **MCP** tab. Check that the server is enabled and listening on `http://127.0.0.1:9876/mcp`. Leave privacy masking enabled.

The bridge `mcp-privacy-proxy-1.5.0-p23.jar` is extracted when you press a configuration button in the MCP tab (for example **Config for Claude Desktop**), not when the extension loads. It goes to:

| OS | Bridge folder |
|---|---|
| Windows | `%APPDATA%\BurpSuite\mcp-proxy\` |
| Linux | `~/.BurpSuite/mcp-proxy/` |

### 2. Add the server to Claude Desktop

1. In Burp's **MCP** tab, under **Connect your agent**, click **Config for Claude Desktop**, then **Copy configuration**. The block already contains this computer's Java and bridge paths and the applied port.
2. In Claude Desktop, open **Settings > Developer > Edit Config**. This opens the configuration file the app actually uses; do not look for it by hand.
3. If the file has no `mcpServers`, paste the whole block. Otherwise add only the `burp-privacy` entry inside the existing `mcpServers`, keeping the other servers and settings. Save the file.

The **Command for Claude Code** button configures the Claude Code CLI, not the Desktop app.

If you cannot use the button, write the entry by hand:

**Windows** (use the Java runtime bundled with Burp; replace `<user>` with your user name):

```json
{
  "mcpServers": {
    "burp-privacy": {
      "command": "C:\\Users\\<user>\\AppData\\Local\\Programs\\BurpSuite\\jre\\bin\\java.exe",
      "args": [
        "-jar",
        "C:\\Users\\<user>\\AppData\\Roaming\\BurpSuite\\mcp-proxy\\mcp-privacy-proxy-1.5.0-p23.jar",
        "--http-url",
        "http://127.0.0.1:9876/mcp"
      ]
    }
  }
}
```

**Linux** (any Java 21 or newer works; Burp's bundled runtime is usually at `<Burp install folder>/jre/bin/java`):

```json
{
  "mcpServers": {
    "burp-privacy": {
      "command": "/home/<user>/BurpSuitePro/jre/bin/java",
      "args": [
        "-jar",
        "/home/<user>/.BurpSuite/mcp-proxy/mcp-privacy-proxy-1.5.0-p23.jar",
        "--http-url",
        "http://127.0.0.1:9876/mcp"
      ]
    }
  }
}
```

When writing it by hand, use absolute paths, because Desktop does not expand `~` or `%APPDATA%`. If you changed the port in Burp, change `9876` too.

### 3. Restart and check

1. Start Burp first, then quit Claude Desktop completely and reopen it. On Windows, also close it from the system tray icon.
2. In a new chat, ask: *"Run only privacy_status from burp-privacy."*
3. The reply should show `"enabled": true` and `"version": "1.5.0-privacy.23"`.

### Troubleshooting

The Desktop log for this server is `mcp-server-burp-privacy.log`. On Windows it is in `%LOCALAPPDATA%\Claude\logs\` (older installations use `%APPDATA%\Claude\logs\`). On Linux it is in `~/.config/Claude/logs/`.

| Message in the log | Cause | Fix |
|---|---|---|
| `local runtime startup failed (... Unable to establish loopback connection <- SocketException: Invalid argument: connect)` | Windows only. Java needs a local socket to start its HTTP client. On some company PCs, a security policy or endpoint protection blocks these sockets in the user's `%TEMP%`. | From p12 the bridge uses `%ProgramData%\BurpMcpBridge\ipc` instead. If that folder is blocked too, add `"env": { "BURP_MCP_IPC_DIR": "C:\\<allowed folder>" }` to the `burp-privacy` entry. |
| `cannot initialize the local Burp connection` | Burp was not reachable within the startup wait (45 s by default): it is not running, the extension is not loaded, or the port is different. | Start Burp, check the **MCP** tab, then restart Desktop. |
| `Burp returned an empty tool catalog` | The extension loaded only partly. | Remove and add the extension again in Burp, then restart Desktop. |
| `HTTP 404 from the local MCP endpoint` (bridge p12 or older) | Burp was restarted or the extension reloaded, so the old session is gone. | From p13 the bridge reconnects automatically. With an older bridge, fully quit and reopen Claude Desktop. |
| `Server transport closed unexpectedly` with no bridge message | The `java` or `.jar` path is wrong. | Check both paths in the configuration file. |

A bridge started by hand from a terminal is not a test of Desktop: Desktop starts it with its own environment. Always test with `privacy_status` from inside Desktop.

### Assisted setup with an agent

On some machines setup can be tedious: corporate antivirus/EDR (for example Trend Micro), VMs, WSL, Store installations of Claude Desktop or several copies of the config file can make the bridge fail without a clear message. You can let an agent with terminal access (Claude Code, Codex, or Claude Desktop with file access) on the **same machine** as Burp and the client do the work. Load the extension in Burp first, then paste this prompt:

```text
Configure the MCP server "burp-privacy" (Burp MCP Privacy extension 1.5.0-privacy.23) for this client: [Claude Desktop / Claude Code / Codex / VS Code].
Work only on this machine and follow these rules:
- Do not send requests to targets and do not use any Burp tool other than privacy_status. Do not disable privacy masking.
- Before changing a config file, show me the change and ask for confirmation; always keep a backup. Keep existing servers and preferences.
- Do not send paths, user names or config file contents to external services.

Steps:
1. Detect the OS and environment (Windows, Linux, WSL, VM) and where Burp and the client run. Burp listens on http://127.0.0.1:9876/mcp unless the MCP tab shows another port.
2. Find the bridge extracted by the extension (%APPDATA%\BurpSuite\mcp-proxy\mcp-privacy-proxy-1.5.0-p23.jar on Windows, ~/.BurpSuite/mcp-proxy/ on Linux) and Burp's Java (jre/bin/java or java.exe in Burp's install folder).
3. Find the config file the client really uses. For Claude Desktop it is the file opened by Settings > Developer > Edit Config; Store installations may use %LOCALAPPDATA%\Claude-Data\claude_<package>\claude_desktop_config.json and leave an inactive copy. If you find more than one, ask me which one Edit Config opens.
4. Configure the client:
   - Claude Desktop: stdio entry "burp-privacy" in mcpServers, command = Burp's Java (absolute path), args = ["-jar", "<absolute bridge path>", "--http-url", "http://127.0.0.1:<port>/mcp"].
   - Claude Code, Codex or VS Code on the same machine as Burp: direct HTTP connection to http://127.0.0.1:<port>/mcp named burp-privacy.
   - Client in WSL with Burp on Windows: run Burp's Windows java.exe through /mnt/<drive>/... with the Windows path of the bridge.
5. Tell me to fully quit the client (on Windows also from the tray) and reopen it, then check the client log (for Claude Desktop: mcp-server-burp-privacy.log in Claude's logs folder).
6. If the log shows "Unable to establish loopback connection" or "SocketException: Invalid argument: connect", antivirus or a policy probably blocks local sockets in %TEMP%: add "env": {"BURP_MCP_IPC_DIR": "<allowed local folder outside the user profile>"} to the entry, create the folder and have me restart the client.
7. Verify only with privacy_status from burp-privacy: enabled true and version 1.5.0-privacy.23. Starting the bridge by hand from a terminal does not prove the client works.
8. Summarize what you changed, where the backups are and how to undo the changes.
```

The agent can only set up the connection: without the source code it cannot change how the extension or the filter behave. Review the changes it proposes before confirming them.

## Working with privacy masking

### Keep some values readable (allowlist)

By default every field whose name ends in `id`, `uuid` or `name` (or is `id`, `sid`, `code`...) is masked, short or numeric IDs included. When you need the agent to see some of them, for example to check whether IDs are sequential, add rules in **MCP > HTTP privacy > Allowlist**, one per line, then click **Apply allowlist (no reset)**:

| Rule | Effect |
|---|---|
| `key:orderId` | The `orderId` field stays readable everywhere: JSON, query string, form body, `name: value` text, header or cookie name. Field names are compared like the masker does: case-insensitive, letters and digits only, so `order_id` and `order-id` match too. |
| `re:^[A-Z0-9]{6}$` | Values that match the regular expression **entirely** stay readable. |
| `ABC123` (or `value:ABC123`) | Only that exact value stays readable. Use `value:` when the value itself starts with `key:`, `re:`, `value:` or `#`. |
| `# comment` | Ignored. |

- **Sensitive terms always win.** A value containing one of the additional sensitive terms is masked even if a rule allows it.
- **Allowing a field does not disable the other detectors.** An e-mail, token, card number or host inside an allowed field is still masked.
- **No reset.** Applying the allowlist does not invalidate references, documents or placeholders already given to the agent. A placeholder the agent already has keeps restoring to the original value when it sends a request. Only new reads (`privacy_prepare_http_exchange`, masked copies) show the value in clear.
- **Broad rules are flagged.** Before applying, the tab warns about regexes that match generic secrets (for example `re:.*`), keys that look like credentials (`key:password`, `key:session`...) and very short values. You can still confirm.
- **From the mapping view.** In **Activity & evidence > Privacy mapping**, right-click a row and choose **Allow this value**: it adds that exact original value as a rule. The rule appears in the HTTP privacy tab, where you can edit or remove it.

### Tell the agent which target to work on

The agent never sees `pippo.com`, only placeholders such as `__MCP_1a2b3c4d_HOST_9f8e7d6c5b4a__`. Two ways to point it at a target without revealing the name:

1. **Burp scope.** Put the target in scope and ask the agent to *work only on in-scope items*. `privacy_list_http_history` and `privacy_list_issues` accept `inScopeOnly: true`.
2. **Masked target.** In any Burp table or editor, right-click a request and choose **Copy masked target for MCP prompt**. The clipboard gets `https://__MCP_1a2b3c4d_HOST_9f8e7d6c5b4a__/`; paste it in the chat (*"the target is https://__MCP_1a2b3c4d_HOST_9f8e7d6c5b4a__/"*). With several requests selected, each distinct target is copied on its own line.

Every row returned by `privacy_list_http_history` (host column) and `privacy_list_issues` (`host` field) carries the same masked host placeholder that appears in that target's Host header and URLs. The agent can therefore filter or group rows by target. Placeholders belong to one origin (scheme, host and port): `http://` and `https://` of the same host get different placeholders. When the agent sends a request, Burp restores the real host locally.

### Stable placeholders and the recovery key

Placeholders are derived from a secret **placeholder key** (HMAC): the same value on the same origin always gets the same placeholder while the key is unchanged, across new privacy sessions, extension reloads and Burp restarts. The key ID appears in every placeholder and in `privacy_status` (`placeholderKeyId`).

- **New privacy session** clears references and documents but keeps the key, so values keep their placeholders. The agent only needs to list evidence again.
- **Lost project state.** The key is also remembered in Burp user preferences (keys only, no values). If the same Burp project loses its saved privacy state, the key is reused automatically.
- **New project or another machine.** Use **Show recovery key** and save the `bmpk1-…` code in your password manager. In the new project use **Restore key…**: pick a key used on this machine or paste the code. Values then get back the placeholders the agent already knows.
- **Rotate key** gives every value a new placeholder. Use it between engagements.
- A project saved by p15 keeps its old counter placeholders. New values get stable ones.
- Keep the recovery key as confidential as the engagement data: with it, masked values can be checked against guesses.

### Map limits

The local map (value ↔ placeholder) holds up to 100,000 entries or 32 million characters. URL and Base64 variants of known values are masked on the fly and stored only when they occur. When the map is full, the least recently used entries are evicted instead of blocking the work. An evicted value gets the same placeholder when it is read again. Until then, restoring its placeholder fails as unknown and the agent prepares an exchange that contains it again. A single exchange that alone exceeds the limit is still refused.

### File uploads and binary request bodies

Requests are no longer refused because of a file upload. In `multipart/form-data` bodies, text fields stay readable (and masked), while each binary or non-text part is replaced by `[MCP: PART BODY OMITTED #n; image/jpeg; N bytes; …]`. Other binary or compressed request bodies become `[MCP: REQUEST BODY OMITTED #1; …]`. The omissions are listed in `requestOmissions`.

When the agent sends a modified request, each marker works as follows:

- **Marker kept unchanged:** Burp puts the original bytes back.
- **Marker replaced with text:** that text is sent instead.
- **`[MCP: FILE BASE64 <base64>]`:** sends bytes the agent supplies, up to about 10 MB, for example a polyglot file. The agent cannot read local files.

### What is never masked

- **HTTP syntax:** the request method and version, the status line, header names, multipart boundaries and part headers stay readable. A part's `filename` is still masked, with category `FILE`. Sensitive terms are still masked everywhere.
- **Common vocabulary:** HTTP/HTML/JSON words such as `Content`, `Type`, `Length`, `title` and `name` are neither masked as values nor propagated. In HTML, element `name`/`id` attributes are treated as markup.
- **Standard namespaces:** hosts such as `www.w3.org` (for example `xmlns="http://www.w3.org/2000/svg"`) are not masked.
- **Whole words:** words without digits propagate only as whole words. `Mario` is masked in `Mario Rossi`, not inside `Marione`.
- **The agent's own values:** values the agent wrote in clear in a request it sent stay in clear in the returned exchange.

Before p17, a value registered from a JSON field such as `"name":"Content"` was propagated into header names (`Content-Length` became `__MCP_PRIVATE_…_VALUE_…-Length`). Such existing map entries are no longer propagated.

### Token economy (p18)

Large responses can cost a lot of tokens. p18 reduces this without unmasking anything that was sensitive:

- **Shorter placeholders:** `__MCP_1a2b3c4d_EMAIL_9f8e7d6c5b4a__` (8 hex key ID, 12 hex HMAC) instead of the p16/p17 `__MCP_PRIVATE_<32 hex>_EMAIL_<16 hex>__`. The old long and p15 forms still restore, so older chats and notes keep working.
- **Code identifiers stay code:** a value that looks like a camelCase identifier (`auditLog`) is still masked as a value, but no longer replaced inside JSON keys. Sensitive terms and non-identifier values (e-mails, hosts, IDs with digits) are still masked inside keys.
- **Scripts and stylesheets:** in JavaScript/CSS bodies only credential-like keys (`password`, `token`, `secret`, `apiKey`, `session`, …) register new values; `name=contents` in a bundle is code, not data.
- **Browser versions:** `Chrome/158.0.0.0` is no longer taken for an IP address; real IPv4 addresses (valid octets) are still masked.
- **No JSON escaping of HTTP text:** `privacy_read_document` returns one header line plus the raw masked text, and the clipboard copy is plain text with BEGIN/END sections, so quotes and line breaks are not escaped (`\"`, `\r\n`).
- **Search instead of paging:** `privacy_read_document` with `search` returns offsets with short context; the agent reads only those parts.
- **Bounded copy:** *Copy masked exchange* includes at most 12000 characters per message and says where the rest is.
- **Paths in lists:** history and Site map rows carry the masked path and query, so the agent picks endpoints without preparing every exchange; `pathContains` filters them.

**After upgrading, press Reset with the same key** (Burp MCP tab, keep the current key) if the map was filled with code identifiers by earlier versions: thanks to the deterministic placeholders, real values come back with the same placeholders, and the polluted entries disappear. Only p15 counter placeholders are not recreated.

### Sending requests in privacy mode (Repeater equivalent)

Direct tools (`send_http1_request`, `create_repeater_tab`, …) are blocked while privacy is on, but nothing needs to be disabled:

- **`privacy_send_http_request`** is the Repeater equivalent. Pass any reference of the target origin and a full modified masked request: method, path, headers and body may change. Burp restores the placeholders, sends the request, saves it to Organizer and returns the masked request and response.
  - **Line endings:** LF is accepted. In multipart bodies it is converted to CRLF before the original bytes are put back.
  - **`Content-Length`:** always recalculated on the final bytes. It is added if missing for POST/PUT/PATCH or for a non-empty body.
- **`privacy_send_to_tool destination=repeater`** opens the request in a Repeater tab for you; `name` sets the tab title.
- **Labels:** the agent puts a short test label in `note` (Organizer note) or `name` (tab title), never in a marker header or parameter such as `X-PT-Test`, which would change what the target receives.
- **Site map:** `privacy_list_site_map` lists every URL Burp knows for a target as masked rows; do not export URLs from Burp to the chat, that would bypass masking.

### Searching history and site map (p19)

Rows are compact text: a header line (`[proxy: N rows; items A-B of T; next offset=B]` or `end`), a column line, then `reference method status type host path` per exchange (masked host and path exactly as in the documents; `type` is the response content category: json, html, script, css, xml, image, font, form, text, other, none). Optional filters, combined with AND: `method` (`POST`, `GET,PUT`), `status` (`200`, `4xx`, `500-599`, `none`), `type`, `inScopeOnly`, `pathContains` or `pathRegex` (Java regex) on the masked path and query, and `contentContains` (2–200 characters) on the masked request and response, which adds a `match` line with short context. Filters only see masked text or metadata, so searching for an original value finds nothing. `offset` is a position in the source: continue with the `next offset` from the header. Path filters mask at most 400 and content search at most 100 exchanges per call (`scan limit reached`).

Example: *"list POST requests with status 5xx whose response mentions `exception`"* becomes `privacy_list_http_history method=POST status=5xx contentContains=exception`.
- **Requests you send from Repeater** are readable with `privacy_list_http_history source=repeater`.

The error returned by a blocked tool now names its privacy equivalent.

### Encoded values and tester tools (p20)

- **Encoded values are masked whole, generically.** Any value of 32+ base64/base64url/hex characters (also URL-encoded, JSON-escaped or HTML-entity-encoded) that decodes to text, possibly through deflate/zlib/gzip and nested encodings, becomes one `ENCODED` placeholder: SAML messages, serialized state, encoded cookies, `RelayState`… Everything inside (XML text and attribute values, JSON strings, form values) is registered too, so it stays masked where it appears in clear (a NameID, a tenant ID, an internal host). Long random-looking tokens become `TOKEN`. Data URIs and subresource-integrity hashes stay readable.
- **`privacy_decode`** opens an `ENCODED` placeholder (or a JWT): decoding steps plus the masked content, with element, attribute and claim names readable. To send a modified copy, write `[MCP: ENCODE <steps>]content[/MCP]` in the request: placeholders are restored, then the steps are applied (for example `deflate,base64,url` for a SAML redirect).
- **Less noise.** Registered values that are dictionary words or identifiers built from them (`function`, `links`, `getElementById`) are no longer propagated into scripts, stylesheets and HTML tags. Parameter names and JSON keys are not split by a masked word (`appian_environment` stays readable).
- **Access-control tests:** `authFrom` on `privacy_send_http_request` takes the session headers (Cookie, Authorization, CSRF/token headers) of another reference of the same origin, or `"latest"` = the browser's current session from Proxy (works after a token expires). `stripAuth` removes them. `privacy_compare_documents` diffs two masked documents.
- **`privacy_send_variants`**: up to 50 variants of a request with `[MCP: PAYLOAD]`, one line per result (status, bytes, ms, reference, optional `contains`).
- **`privacy_list_parameters`**: parameter inventory of an origin with usage and reflection counts.
- **`privacy_list_websocket_history`**: masked WebSocket messages, readable with `privacy_prepare_http_exchange`.
- **Professional:** `privacy_collaborator_payload` / `privacy_collaborator_interactions` (masked out-of-band hits) and `privacy_report_finding` (records a confirmed issue in Burp, with real values restored locally).
- **Smaller Burp projects.** Earlier versions rewrote the whole privacy state (including up to 32M characters of captured tool traffic) into the project every 5 seconds after any change, and Burp keeps superseded copies in the project file. Now: checkpoints every 10 minutes and on unload, no masked documents/preview, no large or derived map values, only Repeater and explicitly shared exchanges (last 100, 8M characters) in a separate value, and nothing identical is rewritten. Space already used is not given back by the extension: save a copy of the project from Burp (**Save copy**) or start a new project to get a compact file.

### Test verdicts in Organizer (p21)

`privacy_send_http_request` returns `organizer`, the reference of the Organizer item it saved. After judging the response, the agent calls `privacy_set_verdict` with it: the row turns red (`[VULN ALTA|MEDIA|BASSA|INFO] label — detail` with what is vulnerable, payload, evidence and impact), green (`[NON VULN] label — reason`) or yellow (`[DUBBIO] label — reason`). Placeholders in the note are restored locally. With any other reference (for example a `privacy_send_variants` result) a new marked Organizer item is created; the same happens if Burp does not apply the change to the existing item.

From p22 the agent can read notes back with `privacy_read_note` (Organizer and Proxy items): a note written through MCP and unchanged in Burp is returned exactly as written, with placeholders; a note edited or written in Burp is masked locally, including short and numeric values already known. Listing rows with a note end with `note=vuln-alta|vuln-media|vuln-bassa|vuln-info|non-vuln|dubbio|mcp|user`. `privacy_set_verdict` can be called again on the same item to update it.

### Copilot tools and the final report (p23)

The extension is a copilot: the tester browses and decides, the agent works on that traffic.

- `privacy_send_variants` lists only the variants that differ from the batch baseline (most common status, median size and time), with flags `status`, `size`, `slow`, `noresp`, `error` (stack trace, SQL or engine error text), `reflect` (payload echoed) and `contains`; the others are given as number ranges. `onlyAnomalies=false` lists all.
- `privacy_recent_activity`: what the user did since the previous call (MCP cannot push, so call it periodically, for example from a scheduled task). Endpoints of interest first, grouped, with flags `new`, `new-params:N`, `repeater`, `5xx`, `denied`, `error`, `reflect`, `upload`; routine traffic is only counted; new Organizer items follow with their note state. Without `since` it continues from the previous automatic call; with `since` it reads from that cursor without moving it.
- `privacy_coverage`: per endpoint of one origin (identifier segments grouped as `{id}`), Proxy requests, Organizer tests and their verdicts; `untestedOnly=true` lists what has no verdict yet.

### Privacy plugins

Team-specific tools (for example an internal report format) can be added without changing the core: implement `net.portswigger.mcp.tools.PrivacyPlugin`, list the class in `src/main/resources/META-INF/services/net.portswigger.mcp.tools.PrivacyPlugin` and rebuild. A plugin gets the privacy session and reference resolution, stores its masked data in the project with `putPluginData` (dropped when the placeholder key changes), keeps its settings with `McpConfig.pluginSetting` and can add a settings panel to the MCP tab. Its tools must be named `privacy_*` and must only return masked text.

## Installation

### Prerequisites

Ensure that the following prerequisites are met before building and installing the extension:

1. **Java**: Java must be installed and available in your system's PATH. You can verify this by running `java --version` in your terminal.
2. **jar Command**: The `jar` command must be executable and available in your system's PATH. You can verify this by running `jar --version` in your terminal. This is required for building and installing the extension.

### Building the Extension

1. **Clone the Repository**: Obtain the source code for the MCP Server Extension.
   ```
   git clone https://github.com/PortSwigger/mcp-server.git
   ```

2. **Navigate to the Project Directory**: Move into the project's root directory.
   ```
   cd mcp-server
   ```

3. **Build the JAR File**: Use Gradle to build the extension.
   ```
   ./gradlew embedProxyJar
   ```

   This command compiles the source code and packages it into a JAR file located in `build/libs/burp-mcp-all.jar`.

### Loading the Extension into Burp Suite

1. **Open Burp Suite**: Launch your Burp Suite application.
2. **Access the Extensions Tab**: Navigate to the `Extensions` tab.
3. **Add the Extension**:
    - Click on `Add`.
    - Set `Extension Type` to `Java`.
    - Click `Select file ...` and choose the JAR file built in the previous step.
    - Click `Next` to load the extension.

Upon successful loading, the MCP Server Extension will be active within Burp Suite.

## Configuration

### Configuring the Extension
Configuration for the extension is done through the Burp Suite UI in the `MCP` tab.
- **Toggle the MCP Server**: The `Enabled` checkbox controls whether the MCP server is active.
- **Enable config editing**: The `Enable tools that can edit your config` checkbox allows the MCP server to expose tools which can edit Burp configuration files.
- **Advanced options**: You can configure the port and host for the MCP server. By default, it listens on `http://127.0.0.1:9876`.

### Connect Claude Code, VS Code or Codex

The MCP tab now has three command buttons: **Command for Claude Code**, **Command for VS Code**, and **Command for Codex**. Automatic installers, JSON export, proxy extraction buttons and the generic manual-install link have been removed from this panel.

1. Start Burp's MCP server and keep selective HTTP privacy enabled.
2. Choose where you will paste the command: **Windows - PowerShell**, **WSL - Bash (Burp on Windows)**, or **Linux / macOS - Bash** as available on the machine running Burp.
3. Click the client button. Read the destination instructions, then click **Copy command**.
4. Paste into the selected terminal with the relevant client CLI installed. Burp only generates the command; it does not run it or edit client settings.
5. Reconnect the client and ask it to run only privacy_status. Check the expected version and enabled: true.

Native commands use Streamable HTTP at http://127.0.0.1:9876/mcp (or the applied local server port). WSL commands for Claude Code and Codex launch the Windows Java executable with the bundled stdio-to-Streamable-HTTP bridge. It is extracted automatically to a versioned filename and connects to the Windows loopback /mcp endpoint. It forwards JSON-RPC responses and tool catalogs directly, without the legacy proxy’s fallback server identity or startup catalog cache. Initialization failures and empty initial catalogs produce explicit errors. WSL interoperability and standard /mnt drive mounts are required. Spaces, quotes and shell metacharacters in paths are quoted.

The VS Code button registers an HTTP server in the editor user profile. From WSL it invokes Windows PowerShell to register the Windows VS Code profile. It does not configure the separate Codex or Claude Code clients; check tool availability in the actual editor/harness session.

**Claude means Claude Code**, including its CLI/Code sessions. This command does not configure the normal Claude Desktop chat. It requires the claude CLI in the chosen terminal. Codex requires codex; VS Code requires code (available to Windows PowerShell for the Windows/WSL modes).

New commands register the server as burp-privacy to avoid collisions with a previously cached burp connection. Ask for privacy_status from burp-privacy. If that new server name already exists, update it in the client before registering it again. Generate new commands after changing the applied host or port. Keep the MCP server on loopback; no firewall or mirrored-network changes are required for the Windows-proxy WSL path.

### Claude Desktop profile and bridge diagnostics

For normal Desktop chat, open **Settings > Developer > Edit Config** in the running app and merge the stdio bridge entry into that file. Windows Store installations can relocate the active profile to `%LOCALAPPDATA%/Claude-Data/claude_<package>/claude_desktop_config.json`, leaving an obsolete copy under the Store package's `LocalCache/Roaming/Claude`. Editing that obsolete copy has no effect. Desktop's local MCP configuration and the WSL Claude Code CLI's user configuration are separate; a successful CLI check does not verify the Desktop UI session.

The bridge reports runtime startup, stdin-read, HTTP initialization and relay/shutdown failures separately on stderr. Startup failures include the nested exception chain (class names and JDK messages, which can contain local paths); HTTP bodies are never logged. If the client starts before Burp, or while Burp is still loading the project, the bridge waits up to 45 seconds for Burp's port to open before failing (set `BURP_MCP_STARTUP_WAIT_SECONDS`, 0-600, in the entry's `env` to change it; keep it below the client's own startup timeout). If Burp restarts or the extension is reloaded, Burp forgets the MCP session and answers HTTP 404. The bridge then repeats the client's original initialization in the background and resends that one request once; Burp did not process it, so nothing runs twice. Other failed requests are never retried, and the client does not need to restart. Starting a stdio bridge by hand without an MCP client is not a server health check. If stdin closes before initialization, the bridge exits without contacting Burp. Use a real MCP connection to list tools and call only `privacy_status` for the initial integration check.

### Creating / modifying tools

Tools are defined in `src/main/kotlin/net/portswigger/mcp/tools/Tools.kt`. To define new tools, create a new serializable
data class with the required parameters which will come from the LLM.

The tool name is auto-derived from its parameters data class. A description is also needed for the LLM. You can return
a string or a `List<ContentBlock>` to provide data back to the LLM.

Extend the Paginated interface to add auto-pagination support.
