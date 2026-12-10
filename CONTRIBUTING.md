# Contributing

## Build and test

```
./gradlew test embedProxyJar
```

Java 21 is required. The extension jar is `build/libs/spotter-burp-mcp-all.jar`; it embeds the bridge `build/libs/mcp-privacy-proxy.jar`.

## Rules

- **Privacy first.** A tool that can return target data must be a `privacy_*` tool and return only masked text. Never weaken masking for convenience; add a test that proves values stay masked.
- **Keep output small.** Tool results are read by a model: prefer compact rows, filters and search over full documents.
- **No real data.** Tests, fixtures, examples and issues must use synthetic hosts, tokens and names.
- **Stay mergeable with upstream.** Put new code in new files; keep changes to files inherited from PortSwigger's project small. A changed upstream file keeps the one-line modification notice at its top (GPL-3.0 section 5a).
- **Team-specific features go in plugins.** Implement `net.portswigger.mcp.tools.PrivacyPlugin` and register it in `META-INF/services` instead of changing the core.
- **Versions** are set only in `gradle.properties`.

## Pull requests

Describe what changes for the user, how privacy is affected, and how it was tested. Update `CHANGELOG.md` under *Unreleased*.
