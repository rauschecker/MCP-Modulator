# MCP Modulator

"MCP Modulator" is the missing module inside Burp that allows BurpSuite to understand
MCP servers. The tool allows connecting to a remote server and performing enumeration
as well as targeted attacks on them, just like in a regular Burp Proxy tab.

It is a Java 21 extension using the Montoya API (Burp 2025.2 or newer).
MCP Modulator turns MCP operations
into native HTTP requests that Burp can edit, replay, and scan.

![MCP Modulator in Burp Suite showing the MCP interface tree, request editor, and testing actions](./mcp-modulator.png)

## MCP Interfaces and Testing

MCP servers expose interfaces that the extension enumerates in the
**MCP Interfaces** tree:

| Interface | What it exposes | How to test it |
|---|---|---|
| Tool | A callable operation with an argument schema. | Generate a `tools/call` request, edit its arguments, and replay or scan selected values. |
| Resource | Content identified by a URI. | Generate a `resources/read` request and test its URI and other request fields. |
| Resource template | A parameterized URI describing available resources. | Replace URI placeholders with concrete values, then replay or scan the resulting resource-read request. |

Select an interface to inspect its definition and edit its generated request.
Send individual entries, multiple selections, or entire nonempty branches to
Repeater, Intruder, or Active Scan. Scan the whole request or mark specific bytes
as an insertion point. Readable MCP responses and paired Scanner evidence help
inspect results and reproduce findings.

## Connect and Discover

1. In **MCP Modulator > Connect**, enter an HTTP(S) URL.
2. Set authentication before discovery or connection:
   - Bearer token (including a manually obtained OAuth access token);
   - Basic username/password;
   - extra headers, one `Name: value` per line, for API keys, cookies, or custom auth;
   - query-string credentials in the supplied URL if the server requires them.
3. **Discover URL** negotiates MCP at the exact URL and common same-origin paths
   `/mcp`, `/sse`, `/api/mcp`, `/api/sse`. It tries Streamable HTTP and legacy SSE,
   displays negotiated version, server info, and capabilities, and selects the
   discovered endpoint/transport. It is not an exhaustive crawler. Probe failures
   are reported in extension output. Query credentials are retained only for the
   exact URL, not copied to guessed paths.
4. **Connect & list** initializes a session, sends `notifications/initialized`,
   and paginates tools, resources, and resource templates. Only advertised
   capabilities are listed. No tool is automatically executed.

### Transports

| Transport | Behavior |
|---|---|
| Streamable HTTP | Native Burp POST requests; captures `Mcp-Session-Id`, sends negotiated `MCP-Protocol-Version`, accepts JSON or finite SSE responses. |
| Streamable HTTP (streaming bridge) | Uses Java HTTP for upstream POSTs and a loopback bridge for Burp. Reads an SSE response as soon as its matching JSON-RPC result arrives, even if the stream remains open. |
| Legacy SSE | Maintains a Java HTTP SSE connection, consumes the server-advertised same-origin message endpoint, and correlates asynchronous responses. |
| stdio | Launches a local command without a shell; exchanges UTF-8 newline-delimited JSON. stderr is sent to extension output. |

For stdio enter a **JSON array of executable and arguments**, for example:

```json
["C:\\path\\to\\node.exe", "C:\\path\\to\\server.js", "--option", "value"]
```

The streaming HTTP bridge, legacy SSE and stdio use a random-path, IPv4-loopback-only HTTP bridge so Burp
can send ordinary JSON requests through Repeater and Scanner. Responses are
returned on the exact initiating HTTP exchange. Original JSON-RPC IDs are retained;
different IDs can be concurrent. For legacy SSE and stdio, repeated in-flight IDs
are queued to avoid cross-associating scan payloads and responses. Their response
timeouts poison the channel, requiring reconnection, rather than risk associating a
late response with another request. Bridge failures are explicit HTTP 502 responses.

For timing-sensitive scans over legacy SSE or stdio bridges, set Burp's scan resource pool to
**one concurrent request**: queueing repeated IDs can otherwise distort timings.
Keep bridge connections loaded until scans and evidence replay are finished.
Transport-level streaming HTTP/SSE/stdio traffic is Java/process I/O rather than native Burp
HTTP and does not use Burp's upstream proxy or TLS settings; the loopback exchange is
the Scanner evidence and contains the JSON payload
and correlated result, not a byte-for-byte capture of the underlying SSE frames.
Bridge paths are local capabilities, not protection against other local processes.

If Burp reports `Streaming response received` during connection in native
Streamable HTTP mode, the extension reconnects using the streaming HTTP bridge
and shows the selected mode. This starts a new session and repeats initialization
and catalog listing; no tool is executed automatically. You can also select
**Streamable HTTP (streaming bridge)** directly. The bridge closes
each upstream SSE response after receiving the matching result; it does not support
server-to-client requests on that stream. Native Streamable HTTP SSE responses must
finish for Burp to deliver them; a server that keeps a POST event stream open
indefinitely can hit the 65-second HTTP timeout.
Legacy SSE maintains its event stream separately. There is no automatic session
reinitialization, reconnect/resume, server-side session DELETE, or server-to-client
sampling/elicitation support. Legacy SSE and stdio respond to unsupported server
requests with method-not-found.

## Vulnerable Demo MCP Server

After building, start the demo in a separate terminal. Despite its explicit
filename, the SQL injection lab remains disabled unless `-Vulnerable` is supplied:

```powershell
.\vulnerable-demo-mcp-server.ps1
```

Connect to `http://127.0.0.1:8765/mcp` using Streamable HTTP (no auth).
Discover it, list the `echo` tool and `demo://hello` resource, send either to
Repeater, click Send, and inspect **MCP readable**. The resource contains multiline
text for checking formatting. You can scan the local demo, but it intentionally
has no SQL injection vulnerability and should not produce an SQL injection finding.
Stop it with Ctrl+C. `.\vulnerable-demo-mcp-server.ps1 -Port 9876` selects another loopback port.

### Intentional SQL Injection Lab

The SQL injection lab is **disabled by default**. To enable it explicitly:

```powershell
.\vulnerable-demo-mcp-server.ps1 -Vulnerable
```

Burp Professional's Scanner performs detection; MCP Modulator does not contain
its own SQL injection detector. Error-based and boolean-based checks have a real
signal here, but detection still depends on Burp's enabled checks, insertion-point
handling, and scan configuration. No finding is fabricated or guaranteed. This
fixture is not designed for time-based SQL injection tests.

The initial development acceptance check was run with Burp Professional 2026.10.1.

## Author and License

Copyright (c) 2026 Andres Rauschecker. Licensed under the [MIT License](./LICENSE).
Copies or substantial portions of this software, including redistributed modified
versions, must retain the copyright and permission notice. Modified versions may
remain closed-source. Third-party dependencies retain their respective licenses.

## Build

With a Java 21 JDK installed, run from PowerShell in the repository directory:

```powershell
.\build.ps1
```

The main extension JAR is **`build\mcp-modulator.jar`**. In Burp, open
**Extensions > Installed > Add**, choose **Java**, and select that JAR.
The loader JAR is optional and is only needed for the development workflow below.

The script downloads pinned Montoya/Gson and test-only H2 dependencies from Maven
Central, verifies their SHA-256 hashes, compiles Java, runs local integration tests,
and packages the extension. It also builds the hot-reload loader if absent and
tests isolated implementation loading and reload cleanup. No Maven installation
is needed. Failed tests prevent publication of the implementation JAR.

A conventional Maven build is also available via `mvn package`, producing the
standalone extension at `target\mcp-modulator-0.1.0.jar`. Use the PowerShell build
to run the integration test harness and prepare the local demo server.

## Development with Hot Reload

If you want to develop the extension further, use the hot reload feature so you
do not need to manually reattach the extension after every build.

After running `.\build.ps1`, unload the standalone extension if it is installed.
In **Extensions > Installed > Add**, choose **Java** and attach
`build\mcp-modulator-loader.jar` **once**. Keep `build\mcp-modulator.jar` next to it.
Do not attach both JARs.

Subsequent successful `.\build.ps1` runs publish the implementation JAR and the
loader reloads it automatically within about a second. It loads a temporary copy,
so the implementation JAR is not locked on Windows. The loader tab provides a
manual reload button and error status.

**Reload closes MCP sessions, stdio processes, and bridges.**

The loader JAR is not replaced on normal builds, since Burp may lock it.
If changing the loader itself, unload it first, run
`.\build.ps1 -RebuildLoader`, then attach it again.
`-SkipTests` is available for explicitly unverified development builds.
