# Third-party components

The release jars bundle the following libraries (runtime classpath; Burp's Montoya API is provided by Burp and not bundled).
The Apache License 2.0 text is in [licenses/Apache-2.0.txt](licenses/Apache-2.0.txt).

| Component | Version | License |
|---|---|---|
| Kotlin standard library and kotlin-reflect (JetBrains) | 2.4.x / 2.3.x | Apache-2.0 |
| kotlinx.coroutines, kotlinx.serialization, kotlinx-io, kotlinx-collections-immutable (JetBrains) | 1.11.0 / 0.9.1 / 0.5.2 | Apache-2.0 |
| JetBrains annotations | 23.0.0 | Apache-2.0 |
| Ktor client, server, Netty engine, CORS, SSE, WebSockets, serialization (JetBrains) | 3.3.1 / 3.5.2 | Apache-2.0 |
| Netty (The Netty Project) | 4.2.6.Final | Apache-2.0 |
| Typesafe Config (Lightbend) | 1.4.9 | Apache-2.0 |
| kotlin-logging (oshai) | 8.0.4 | Apache-2.0 |
| Jetty ALPN API (Eclipse) | 1.1.3.v20160715 | Apache-2.0 or EPL-1.0 (used under Apache-2.0) |
| MCP Kotlin SDK (Model Context Protocol) | 0.16.0 | MIT and Apache-2.0 (the project is moving from MIT to Apache-2.0) — [licenses/mcp-kotlin-sdk-LICENSE.txt](licenses/mcp-kotlin-sdk-LICENSE.txt), the project's LICENSE file at tag 0.16.0 |
| SLF4J API (QOS.ch) | 2.0.18 | MIT — [licenses/slf4j-MIT.txt](licenses/slf4j-MIT.txt) |

The bridge jar (`mcp-privacy-proxy`) bundles only the Kotlin standard library and kotlinx.serialization.

To regenerate this list after a dependency change, run `./gradlew dependencies --configuration runtimeClasspath`
and check each component's POM license.
