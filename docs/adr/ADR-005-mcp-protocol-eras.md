# ADR-005: MCP protocol eras: same-era relay, one session key, no translation

- **Status:** Proposed
- **Date:** 2026-12-21
- **Spec:** "System architecture", "Functional requirements" (FR-01), "Non-functional requirements and SLOs" (compatibility), "Threat model" (spoofing, tampering, denial of service); FR-02, FR-04 to FR-07, FR-09
- **Supersedes:** - (amends [ADR-004](ADR-004-interceptor-pipeline.md), see [Amendments to ADR-004](#amendments-to-adr-004))

## Context

The spec asks for MCP "2025-06-18 and later". That range covers two different protocols, which the MCP documentation calls eras:

| | Legacy | Modern |
| --- | --- | --- |
| Revisions AgentGate supports | 2025-06-18, 2025-11-25 | 2026-07-28 |
| Version agreement | `initialize` handshake, once per connection | `_meta["io.modelcontextprotocol/protocolVersion"]` in every request |
| Client capabilities | In `initialize` | In `_meta` of every request, required |
| Sessions | Optional `Mcp-Session-Id` header on HTTP; the process on stdio | None. "A server must not treat connection or process identity as a proxy for conversation or session continuity" |
| Server asks the client for something | Its own JSON-RPC request | An `input_required` result; the client repeats its request with `inputResponses` |
| HTTP headers that repeat the body | `MCP-Protocol-Version` | `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*` |
| Capability discovery | `initialize` result | `server/discover` |

Facts from the MCP pages listed under [Sources](#sources) that shape the decision:

- A modern client and a legacy server **do not work together** even without a gateway, and neither do a legacy client and a modern server. A dual-era client works with every server.
- A dual-era client finds out the era of a server by sending a modern request first. If the answer is a *recognised modern error* (for example -32022), it stays modern and retries. If it is any other error, it falls back to `initialize`. A gateway that sends the wrong error therefore blocks a client that would have worked.
- Servers that read the body must reject a request whose headers disagree with it. The body is the source of truth.

The gateway is a server towards the agent and a client towards the MCP server, so it has to decide what it does when the two sides differ. The threats are the usual ones for a proxy that two parties understand differently: a message that is inspected under the rules of one era and executed under those of the other, a header that says something else than the body, and a session identifier that the caller can choose.

## Decision

### 1. The gateway relays within one era and never translates

The gateway is dual-era, and it speaks to the MCP server in the era the client used. It does not turn `initialize` traffic into modern requests or the other way round. If the server does not speak the client's era, the gateway refuses the message with a clear error and forwards nothing.

| Client | MCP server | Result through AgentGate | Without a gateway |
| --- | --- | --- | --- |
| Legacy | Legacy or dual-era | Works | Works |
| Modern | Modern or dual-era | Works | Works |
| Dual-era | Any | Works, in an era the server speaks | Works |
| Legacy only | Modern only | Refused | Fails |
| Modern only | Legacy only | Refused | Fails |

**What users lose:** nothing compared with a direct connection. AgentGate does not bridge a legacy-only client to a modern-only server, or the reverse; one of the two has to be updated.

### 2. How the era of a message is fixed

`mcp.ResolveProtocolVersion` returns the version and the era of a message, and `mcp.AcceptsVersion(version, era)` is the only version check.

- **Modern: per request.** Every request must carry its version and client capabilities in `_meta`. Nothing is remembered from earlier requests.
- **Legacy: per connection.** A successful `initialize` fixes the negotiated version for the stdio process or the HTTP session. A second `initialize` on it is refused.
- **Ambiguous: refused.** A request that has no `_meta` version and arrives on a connection without a negotiated version is answered with -32600 and never forwarded. Some servers would run such a request under legacy rules.
- **One era per stdio connection.** MCP lets a server serve both eras at once in one process. AgentGate is stricter: after a successful `initialize`, modern requests are refused with -32600; after the first accepted modern request other than `server/discover`, `initialize` is refused. `server/discover` fixes nothing, because clients use it as a probe before they fall back. `notifications/cancelled` needs no `_meta` version and belongs to the era of its connection.
- **HTTP.** A modern request is complete in itself, and an `Mcp-Session-Id` header on it is ignored. A legacy request other than `initialize` needs a session the gateway knows.

### 3. How the gateway learns the era of the MCP server

- For a legacy client, the server's answer to the relayed `initialize` is the test.
- Before the first modern request to a server, the gateway sends its own `server/discover`. A discover result or a recognised modern error (-32020, -32021, -32022) means modern. Any other error, or no answer within a short timeout, means legacy.
- The result is kept for the life of the server process (stdio) or of the gateway process (HTTP origin), and checked again after a modern request fails with a non-modern error.
- The probe comes from the gateway, not from an agent. It is written to the log, not to the audit trail as a call.

### 4. Version errors

| Situation | Answer to the client |
| --- | --- |
| Modern request, version not supported by the gateway or named in the wrong era | -32022 with `data.supported` and `data.requested` (HTTP 400) |
| Modern request, server is modern but refuses the version | -32022. `data.supported` is the server's list reduced to the versions AgentGate supports. It is written by the gateway; the server's text is not relayed |
| Modern request without client capabilities, or whose `MCP-Protocol-Version` header names 2026-07-28 while the body has no version | -32602 (HTTP 400) |
| Modern request, server is **legacy** | -32600 "this MCP server needs the initialize handshake" (HTTP 400). **Never -32022:** a dual-era client would read it as proof of a modern server and not fall back |
| `initialize` asks for a version AgentGate does not support in the legacy era | Relayed with the newest supported *legacy* version in its place (2025-11-25). The legacy revisions require a server to offer another version instead of failing |
| The server's `initialize` result names a version that is not a supported legacy one | -32602 with the supported legacy versions; the connection is closed |
| `initialize`, and the server refuses it | The server's error code with a gateway message that the server may support only 2026-07-28 or later |

`data.supported` must never offer a version that cannot work with this MCP server, and never the one just refused.

### 5. The session key comes from the gateway

Behavioural rules and audit events need a session. Its key is computed **by the pipeline, after stage 1**, as a hash over the authenticated user, the agent and a connection ID:

| Connection | Connection ID |
| --- | --- |
| stdio | Random, 128 bits, created when the gateway process starts |
| Legacy HTTP | Random, 128 bits, created by the gateway at `initialize` and sent to the client as `Mcp-Session-Id`. The MCP server's own session ID stays inside the gateway |
| Modern HTTP | Empty. The protocol has no session, and a TCP connection says nothing about who shares a conversation, so all calls of one identity share a session |

- **No value chosen by the client is ever part of the key:** not `Mcp-Session-Id`, not `_meta` (`clientInfo`, `baggage`, `traceparent`), not a header.
- A client presents a legacy `Mcp-Session-Id` only to look up a session the gateway created. The session is bound to the identity that opened it. If another identity uses it, the call is denied (`gateway.session_mismatch`) and answered like an unknown session (HTTP 404), so nobody learns that the ID exists.
- The MCP server name is not part of the key, so a rule can see "secret read from server A, then sent through server B".
- **Rate limits and budgets are keyed by identity, not by session.** Otherwise a client could reset them by reconnecting. For the same reason a security rule that looks back in time must also cover the identity's other recent sessions.

### 6. Requests from the MCP server to the client stay refused

ADR-004 and the architecture leave sampling, elicitation and roots out of v1. The modern form of these requests is the `input_required` result, so the same rule applies:

- On a **legacy** connection an `input_required` result is always refused. The revision does not define it, and a legacy client ignores `resultType` and could show its content to the model.
- On a **modern** connection it is refused in v1 too. A later ADR can allow it once its content is inspected and shown to the user safely.
- The gateway removes `sampling`, `elicitation`, `roots` and extensions from the client capabilities it forwards (in `initialize` or `_meta`). A conforming server then does not ask, or answers with -32021, which is relayed with the gateway's own data.
- `inputResponses`, `requestState` and `task` in a `tools/call` are refused with -32602.

**What users lose:** tools that ask the user or the model a question in the middle of a call do not work through AgentGate v1.

### 7. Headers and body must agree (Streamable HTTP, modern)

The gateway reads the body, so it validates like a server. The checks run in the transport, before the pipeline:

- `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `Mcp-Name` must each be present exactly once and equal the body value. Values are compared case-sensitively. `Mcp-Name` is decoded first when it has the `=?base64?...?=` form.
- `Mcp-Param-*` headers must equal the argument that the tool's `inputSchema` maps to them with `x-mcp-header`. An annotated argument without its header is a mismatch.
- A failed check is answered with HTTP 400 and -32020. Nothing is forwarded. The message names the header, not its value.
- **Only the body fills the `CallContext`.** No header value reaches policy, detectors or the audit event.
- The gateway ends the HTTP request and opens a new one. It copies none of these headers. It writes them again **from the inspected and possibly redacted body**, because a copied `Mcp-Param-*` would carry a secret that was masked in the body. An `Mcp-Param-*` header that the tool definition does not know is dropped.
- For legacy requests, `MCP-Protocol-Version` must equal the version of the session when it is present. The gateway ignores `Mcp-Method` and `Mcp-Name` there and never decides anything from them.

### 8. Methods per era

| Method | Era | Path |
| --- | --- | --- |
| `initialize` | Legacy | Stage 1, audit check, forward, **stage 6**, stage 7 |
| `server/discover` | Modern | Same |
| `tools/list`, `tools/call` as requests | Both | All stages |
| `tools/list`, `tools/call` as **notifications** | Both | Denied after stage 1, recorded, never forwarded |
| `ping`, `notifications/initialized` | Legacy | Stage 1, audit check, forward, stage 7 |
| `notifications/cancelled` | Both (modern: stdio only) | Same |
| `subscriptions/listen` and everything else | - | Denied (`gateway.method_not_allowed`, -32601; HTTP 404 for modern) |

- A tool call has a result, so MCP defines `tools/call` as a request. Sent as a notification, it could cause a side effect whose result nobody inspects.
- `instructions` in the results of `initialize` and `server/discover` reach the model. That is why these results go through stage 6.
- The gateway hides server capabilities it does not relay, and reduces `supportedVersions` in a discover result to what it supports.
- It sets `cacheScope` to `private` on every cacheable result, because the tool list depends on the identity.
- HTTP `GET` on the MCP endpoint is answered with 405 in both eras.

### Amendments to ADR-004

ADR-004 stays in force except for these points:

| ADR-004 | Now |
| --- | --- |
| The request payload is `Arguments` | It is the whole `params` object (`CallContext.Params`). `_meta` and extension members reach the MCP server too, so detectors must see them. `Arguments` and `Tool` are views of it that the pipeline keeps in step. JSON Pointers in a request start at `params`, for example `/arguments/path` |
| The transport sets `Session` | The transport sets `Connection`; the pipeline computes `Session` after stage 1 |
| Step 15, method routing | The table in rule 8. The route also depends on whether the message is a request or a notification |
| Test 26: no stage-6 interceptor runs for `initialize` | Stage 6 runs for `initialize` and `server/discover`. Stages 2 to 5 do not. For `ping` nothing changes |

## Consequences

**Positive**

- A message is inspected and executed under the same rules, because there is no translation step that could change its meaning.
- Every client and server pair that works directly also works through the gateway, within the limits of v1 (tools only).
- Session state cannot be chosen, guessed or taken over by a client.
- What is forwarded is what was inspected: whole `params`, headers written from the body.

**Negative**

- Legacy-only clients cannot use modern-only servers.
- Elicitation, sampling and `subscriptions/listen` do not work through v1. Modern clients learn about changed tool lists from `ttlMs` or by asking again.
- The first modern request to a stdio server that does not answer the probe waits for the probe's timeout.
- On modern HTTP all calls of one agent identity share a session, so one flagged result can restrict other conversations of the same agent. This is the safe direction. Deployments that want finer sessions give each agent its own identity.
- Checking `Mcp-Param-*` needs the tool definition, so the gateway may have to fetch `tools/list` before a call.

**Follow-up**

- **T-04:** the routing table, `Params`, `Connection` and the session key; the shared step from a parsed message to a `CallContext`, with the version and era checks.
- **T-05:** the era rule for a stdio connection, the probe, capability filtering, an error constructor in `internal/mcp` that takes the list of versions that work for this server.
- **T-06:** header validation and header writing, gateway-issued legacy sessions, `Origin` validation (HTTP 403, required by MCP), 405 for `GET`.
- **T-12:** keys by identity. **T-16:** the `x-mcp-header` map next to the definition hash; a tool whose annotations break the MCP rules is hidden.

**Open**

- Notifications from the server during a call (`notifications/progress`, `notifications/message`): until T-06 decides how to scan them, the transports relay only progress, rebuilt from its token and numbers without the text, and drop the rest.
- Whether the clients we test (Claude Code, Cursor, VS Code Copilot) are modern, legacy or dual-era. Not verified yet; T-05 and T-06 record what they send.
- The probe timeout. MCP says only "reasonable"; T-05 picks a value.
- HTTP headers for a notification sent by POST: "not defined by this revision". The gateway accepts none in the modern era.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| Translate between eras | Would let every client use every server. The gateway would have to invent sessions, capabilities and answers to server requests, and each invented value is a place where inspection and execution can differ. Can be added later without changing the pipeline |
| Modern only | Breaks the servers and clients that still use the handshake, and the spec asks for 2025-06-18 |
| Legacy only | Cannot serve modern-only clients and servers |
| Era as a setting per upstream | One more thing to get wrong, and the probe answers the question. Can be added if a server handles the probe badly |
| Use `Mcp-Session-Id` as the session key | The client chooses what it sends, so it could join another session or start a clean one for every call. Modern traffic does not have it |
| The TCP connection as the session on modern HTTP | A client could drop its flags by reconnecting, and a load balancer mixes connections |
| Trust the headers and skip the body check | The server runs the body. MCP requires the check from everyone who reads the body |
| Run a `tools/call` notification through all stages and forward it | The result, if there is one, could not be inspected or returned |

## Sources

Read on 2026-12-21:

- <https://modelcontextprotocol.io/specification/versioning>
- <https://modelcontextprotocol.io/specification/2026-07-28/changelog>
- <https://modelcontextprotocol.io/specification/2026-07-28/basic/index> (statelessness, `_meta`, error codes)
- <https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning> (eras, compatibility matrix, -32022)
- <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio> (probe, cancellation)
- <https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http> (headers, -32020, removed features)
- <https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr> (`input_required`)
- <https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle> and <https://modelcontextprotocol.io/specification/2025-11-25/basic/transports> (legacy negotiation and sessions)
