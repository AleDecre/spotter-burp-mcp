# Security and privacy model

## What the privacy layer protects

The goal is to let an MCP client (and the model behind it) work on Burp traffic without receiving the sensitive values in it.

- **Masking happens inside Burp.** While privacy is on, every `privacy_*` tool returns text in which detected values are replaced by placeholders such as `__MCP_1a2b3c4d_EMAIL_9f8e7d6c5b4a__`: hosts, IP addresses, cookies, tokens and JWTs, e-mails, card numbers, identifiers, long encoded values (SAML, serialized state, base64/hex/gzip) and the user's own sensitive terms.
- **Unfiltered tools are blocked.** Tools inherited from the upstream extension that would return raw target data refuse to run while privacy is on, whatever the client asks.
- **Placeholders are restored only locally.** When the agent sends a request, Burp puts the real values back before it leaves for the target; the response is masked again before it is returned.
- **Placeholders are stable but not reversible without the key.** They are HMACs keyed by a per-project secret; the same value always gets the same placeholder while the key is unchanged.
- **Local-only server.** The MCP server listens on loopback, rejects browser-originated and DNS-rebinding requests, and by default asks before sending requests or reading project data.
- **Exports stay local.** Content a plugin writes with real values (for example a report file) is written to a folder chosen in Burp and is never returned to the client.

## What it does not guarantee

- **Detection is heuristic.** Sensitive data in a form the detectors do not recognise (free-text names, unusual encodings, data inside images or binary bodies that are not omitted) can reach the client. Add client and project names as sensitive terms and check the **Review** tab.
- **Structure is visible.** HTTP methods, status codes, header names, parameter names, path structure, body sizes and timings are not masked: they are what the agent needs to test.
- **The agent acts on the real target.** Requests it sends reach the real application. Keep request approval on, work in scope, and treat the agent's requests as your own.
- **Allowlist rules weaken masking.** Values you allow are shown in clear.
- **The recovery key is sensitive.** With it, a guessed value can be checked against its placeholder. Store it like engagement data.
- **The Burp project holds the local map** (values and placeholders). Protect the project file as you protect the traffic it contains.
- **The client's own data handling is out of scope.** Masked text, placeholders and the structure above are sent to the client and its model provider under their terms.

## Reporting a vulnerability

Please report security issues privately through GitHub's **Security > Report a vulnerability** on this repository, not in public issues. Include the version shown in Burp's Spotter tab and the steps to reproduce, without real client data.
