# ADR-005: MCP protocol eras: same-era relay, one session key, no translation

- **Status:** Accepted
- **Date:** 2026-12-21
- **Spec:** "System architecture", "Functional requirements" (FR-01), "Non-functional requirements and SLOs" (compatibility), "Threat model" (spoofing, tampering, denial of service); FR-02, FR-04 to FR-07, FR-09
- **Supersedes:** - (amends [ADR-004](ADR-004-interceptor-pipeline.md), see [Amendments to ADR-004](#amendments-to-adr-004))
- **Amended by:** [ADR-006](ADR-006-stdio-gateway-process.md#amendments) (probe on stdio)

> **Amendment note, 2026-12-30 (T-05).** Rule 3 now says how the probe works on stdio, and the timeout of the probe is no longer open.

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
- **While an `initialize` is in flight**, every other message on the connection is refused with -32600, including a second `initialize`. Otherwise two messages sent together could both see a connection without an era. If the `initialize` fails, the connection has no era again.
- **An `initialize` whose `_meta` names a protocol version** carries the signs of both eras and is refused with -32600.
- **HTTP.** A modern request is complete in itself, and an `Mcp-Session-Id` header on it is ignored. A legacy request other than `initialize` needs a session the gateway knows.

### 3. How the gateway learns the era of the MCP server

- For a legacy client, the server's answer to the relayed `initialize` is the test.
- For modern traffic, the gateway sends its own `server/discover` (the probe): to an HTTP server when the gateway starts, to a stdio server when the first modern message arrives.
- **Only an answer decides.** A discover result or a recognised modern error (-32020, -32021, -32022) means modern. Any other JSON-RPC error means legacy, and so does an HTTP 4xx without a modern error, except 401, 403, 408 and 429.
- **No answer means unknown, not legacy.** After a timeout, a transport error, a server exit, an HTTP 5xx or an unreadable answer the gateway does not know the era. It probes again, one probe at a time, with a back-off that doubles from 1 second to at most 60 seconds. An answer that comes after the timeout still counts. On stdio a call waits at most 10 seconds, and the end of the wait does not end the probe: it stays open, and a new one is sent only after it failed (amended by ADR-006). MCP tells clients to treat a timeout as legacy; a client can start again, but here one slow start would shut out every modern client until the gateway restarts.
- **No answer is final.** The result is kept for 5 minutes, then the server is asked again. Only "modern" from a stdio server is kept for the life of its process.
- While the era is unknown, legacy traffic works as usual, and modern requests are refused with an answer that names no version and asks the client to try again.
- The probe comes from the gateway, not from an agent. Clients cannot make it run more often than the back-off allows. It is written to the log, not to the audit trail as a call.

### 4. Version errors

| Situation | Answer to the client |
| --- | --- |
| Modern request, version not supported by the gateway or named in the wrong era, server is **modern** | -32022 with `data.supported` and `data.requested` (HTTP 400). `data.supported` holds the versions the server named in its answer to the probe, reduced to those AgentGate supports |
| Modern request, server is modern but refuses the version | -32022. `data.supported` is the list from the server's error, reduced in the same way. It is written by the gateway; the server's text is not relayed |
| Modern request without client capabilities, or whose `MCP-Protocol-Version` header names 2026-07-28 while the body has no version | -32602 (HTTP 400) |
| Modern request with any version, server is **legacy** | -32600 "this MCP server needs the initialize handshake" (HTTP 400). **Never -32022:** a dual-era client would read it as proof of a modern server and not fall back |
| Modern request with any version, era of the server is **unknown** | -31001 with a message to try again. No version and no handshake is mentioned, because the gateway would be guessing |
| `initialize` asks for a version AgentGate does not support in the legacy era | Relayed with the newest supported *legacy* version in its place (2025-11-25). The legacy revisions require a server to offer another version instead of failing |
| The server's `initialize` result names a version that is not a supported legacy one | -31001 "the MCP server chose a protocol version that AgentGate does not support"; the connection is closed. No list: the server has just shown that it does not want the version it was offered |
| `initialize`, and the server refuses it | The server's error code with a gateway message that the server may support only 2026-07-28 or later |

`data.supported` holds only versions that the MCP server itself named and that AgentGate supports, never the one just refused. It can be empty.

**Errors of the MCP server.** The gateway relays the server's code with its own message, except for codes from -32020 to -32099. Those are reserved by MCP and change what a client does next, so the gateway sends one only when it wrote the error itself: -32020 for its own header check, -32022 for the rows above. From a server, any other code in that range becomes -31001. This covers a legacy server that answers -32022, which would keep a client from falling back, -32042 (URL elicitation, 2025-11-25), and -32021: the gateway removed the capability itself (rule 6), so the client could not repair it.

### 5. The session key comes from the gateway

Behavioural rules and audit events need a session. Its key is computed **by the pipeline, after stage 1**, as a hash over the authenticated user, the agent and a connection ID:

| Connection | Connection ID |
| --- | --- |
| stdio | Random, 128 bits, created when the gateway process starts |
| Legacy HTTP | Random, 128 bits, created by the gateway at `initialize` and sent to the client as `Mcp-Session-Id`. The MCP server's own session ID stays inside the gateway |
| Modern HTTP | Empty. The protocol has no session, and a TCP connection says nothing about who shares a conversation, so all calls of one identity share a session |

- **No value chosen by the client is ever part of the key:** not `Mcp-Session-Id`, not `_meta` (`clientInfo`, `baggage`, `traceparent`), not a header.
- A client presents a legacy `Mcp-Session-Id` only to look up a session the gateway created. The session is bound to the identity that opened it. If another identity uses it, the call is denied (`gateway.session_mismatch`). An unknown session ID takes the same path, through authentication and the audit trail, and both get the same answer (HTTP 404, the same body without a rule ID), so nobody learns that the ID exists.
- The MCP server name is not part of the key, so a rule can see "secret read from server A, then sent through server B".
- **Rate limits and budgets are keyed by identity, not by session.** Otherwise a client could reset them by reconnecting. For the same reason a security rule that looks back in time must also cover the identity's other recent sessions.

### 6. Requests from the MCP server to the client stay refused

ADR-004 and the architecture leave sampling, elicitation and roots out of v1. The modern form of these requests is the `input_required` result, so the same rule applies:

- On a **legacy** connection an `input_required` result is always refused. The revision does not define it, and a legacy client ignores `resultType` and could show its content to the model.
- On a **modern** connection it is refused in v1 too. A later ADR can allow it once its content is inspected and shown to the user safely.
- The gateway sends **empty client capabilities** to the server, in `initialize` and in `_meta`. Everything a client can declare there today (sampling, elicitation, roots, tasks, extensions, experimental features) needs a path that v1 does not relay. A conforming server then does not ask, or answers with -32021, which reaches the client as -31001 (rule 4).
- `inputResponses`, `requestState` and `task` in a `tools/call` are refused with -32602.

**What users lose:** tools that ask the user or the model a question in the middle of a call do not work through AgentGate v1.

### 7. Headers and body must agree (Streamable HTTP, modern)

The gateway reads the body, so it validates like a server. The checks run in the transport, before the pipeline:

- `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call`, `Mcp-Name` must each be present exactly once and equal the body value. Values are compared case-sensitively. `Mcp-Name` is decoded first when it has the `=?base64?...?=` form.
- `Mcp-Param-*` headers must equal the argument that the tool's `inputSchema` maps to them with `x-mcp-header`. An annotated argument without its header is a mismatch, except when its value is `null`: then the client must omit the header, and a header that is there is a mismatch.
- A failed check is answered with HTTP 400 and -32020. Nothing is forwarded. The message names the header, not its value.
- **Only the body fills the `CallContext`.** No header value reaches policy, detectors or the audit event.
- The gateway ends the HTTP request and opens a new one. It copies none of these headers. It writes them again **from the inspected and possibly redacted body**, because a copied `Mcp-Param-*` would carry a secret that was masked in the body. An `Mcp-Param-*` header that the tool definition does not know is dropped. This deviates on purpose from the MCP rule that intermediaries forward such headers: the gateway is the end of the client's request, and an unknown header is client text that no stage has seen.
- For legacy requests, `MCP-Protocol-Version` must equal the version of the session when it is present. The gateway ignores `Mcp-Method` and `Mcp-Name` there and never decides anything from them.

### 8. Methods per era

| Method | Era | Path |
| --- | --- | --- |
| `initialize` | Legacy | Stage 1, audit check, forward, **stage 6**, stage 7 |
| `server/discover` | Modern | Same |
| `tools/list`, `tools/call` as requests | Both | All stages |
| `tools/list`, `tools/call` as **notifications** | Both | Denied after stage 1, recorded, never forwarded |
| `ping`, `notifications/initialized` | Legacy | Stage 1, audit check, forward, stage 7 |
| `notifications/cancelled` | Both. Modern: stdio only; on HTTP it is refused, because closing the stream is the cancellation | Same |
| `subscriptions/listen` and everything else | - | Denied (`gateway.method_not_allowed`, -32601; HTTP 404 for modern) |

- A tool call has a result, so MCP defines `tools/call` as a request. Sent as a notification, it could cause a side effect whose result nobody inspects.
- `instructions` in the results of `initialize` and `server/discover` reach the model. That is why these results go through stage 6.
- The gateway hides server capabilities it does not relay (v1 keeps only `tools`, without `listChanged`), and reduces `supportedVersions` in a discover result to what it supports.
- It sets `cacheScope` to `private` on every cacheable result, because the tool list depends on the identity.
- HTTP `GET` on the MCP endpoint is answered with 405 in both eras.

**What is scanned, and what the server receives.** A route that skips stage 4 carries nothing the client wrote freely. The gateway builds its `params` anew instead of filtering them:

| Message | `params` sent to the MCP server | Scanned |
| --- | --- | --- |
| `tools/call`, `tools/list` | The client's `params` as received, with `_meta` and unknown members; client capabilities replaced by `{}` | Whole `params` at stage 4, whole result at stage 6 |
| `initialize` | Protocol version from the gateway's table, capabilities `{}`, `clientInfo` of the gateway | `params`: nothing to scan. Whole result at stage 6 |
| `server/discover` | `_meta` with version, capabilities `{}` and `clientInfo` of the gateway | Same |
| `notifications/cancelled` | `requestId`: the ID the gateway gave the running request. `reason` and all other members are dropped, and so is a notification that matches no running request | Nothing to scan |
| `ping`, `notifications/initialized` | None | Nothing to scan. The result of `ping` is replaced by `{}` |

- The JSON-RPC `id` of a client is not sent either: the gateway gives each request to a server its own ID.
- These rewrites happen before stage 1 for a request, and before stage 6 for a result. After that, only a stage's decision changes a payload.
- **Not in the audit trail:** a message that the transport refuses before stage 1 (malformed, no clear era, wrong version, a `tools/call` with invalid `params` or with `inputResponses`) is not a call yet. It is never forwarded, and it is written to the log with trace ID and code, not to the audit trail. Every message that passes these checks is audited, also when it is denied.

### Amendments to ADR-004

ADR-004 stays in force except for the points below. Its text was corrected in place on 2026-12-21 and marks each of them. The reasons for the second table are in [DECISIONS.md](../DECISIONS.md), "Points where the pipeline is stricter than ADR-004".

From the protocol eras:

| ADR-004 before | Now |
| --- | --- |
| The request payload is `Arguments` | It is the whole `params` object (`CallContext.Params`). `_meta` and extension members reach the MCP server too, so detectors must see them. `Arguments` and `Tool` are views of it that the pipeline keeps in step. JSON Pointers in a request start at `params`, for example `/arguments/path` |
| The transport sets `Session` | The transport sets `Connection` and `BoundSession`; the pipeline computes `Session` after stage 1. If `BoundSession` is set and differs, the call is denied with `gateway.session_mismatch` |
| Step 15, method routing | The table in rule 8. The route also depends on whether the message is a request or a notification |
| Test 26: no stage-6 interceptor runs for `initialize` | Stage 6 runs for `initialize` and `server/discover`. Stages 2 to 5 do not. For `ping` nothing changes |
| `UpstreamError` has code, message and cause | It also has `Reply`, an answer written by the gateway, for the errors of rule 4. Two new rule IDs, `upstream.era_mismatch` and `upstream.era_unknown`, mark calls that were not sent because of the server's era |

Stricter rules, which only narrow what is allowed:

| ADR-004 before | Now |
| --- | --- |
| Fail-open covers every error that wraps `ErrUnavailable`; the example joins two errors with `%w: %w` | Only an error that is itself marked: `ErrUnavailable` or the result of `pipeline.Unavailable(err)`. An error that combines several errors anywhere never counts |
| Every stage error is reported as "<name> unavailable" | Only a marked one; any other is "<name> failed". The rule ID stays `gateway.stage_error` |
| Any `allow` of stage 5 resolves an approval | Only an `allow` that sets `ApprovedBy` in the same step |
| A Forwarder that returns no result is not covered | `upstream.invalid_result` |
| Panic values, all stage errors and the server's message are logged | Types, stack, code and length only; the text of a marked error |
| A pipeline without stage 1 is valid | `New` refuses it, and a call without an agent name after stage 1 is denied with `gateway.no_identity` |
| Transport fields are protected by review | The pipeline restores them after every interceptor, `Ready` and `Forward`. `Credentials` stay cleared after stage 1 |
| `Run` "never panics" | Also with a nil context, a panicking clock or a panicking log handler: the outcome is a deny before anything runs |

## Consequences

**Positive**

- A message is inspected and executed under the same rules, because there is no translation step that could change its meaning.
- Every client and server pair that works directly also works through the gateway, within the limits of v1 (tools only).
- Session state cannot be chosen, guessed or taken over by a client.
- What is forwarded is what was inspected: whole `params` for `tools/call` and `tools/list`, headers written from the body, and on all other routes only values the gateway wrote.
- A version answer always rests on something the MCP server said.

**Negative**

- Legacy-only clients cannot use modern-only servers.
- Elicitation, sampling and `subscriptions/listen` do not work through v1. Modern clients learn about changed tool lists from `ttlMs` or by asking again.
- The first modern request to a stdio server that does not answer the probe waits for the probe's timeout. A server that never answers the probe serves legacy traffic only: a dual-era client falls back, a modern-only client could not have used it anyway.
- MCP servers see `agentgate` as the client name in `initialize` and `server/discover`, not the name of the agent. MCP says that servers should not change their behaviour by this name; one that does treats all agents alike.
- A client capability is never passed on, so a server feature that depends on one is not available even when it would be harmless.
- On modern HTTP all calls of one agent identity share a session, so one flagged result can restrict other conversations of the same agent. This is the safe direction. Deployments that want finer sessions give each agent its own identity.
- Checking `Mcp-Param-*` needs the tool definition, so the gateway may have to fetch `tools/list` before a call.

**Follow-up**

- **T-04:** the routing table, `Params`, `Connection` and the session key; the shared steps from a parsed message to a `CallContext` with the version and era checks, from there to the upstream request, and from the server's answer to a checked result or error; the version error in `internal/mcp` that takes the list of versions.
- **T-05:** the era state of a stdio connection and of a server, the probe, the gateway's own request IDs, the mapping of `gateway.yaml` to the pipeline. The gateway refuses to start when a required detector is enabled that it does not have yet.
- **T-06:** header validation and header writing, gateway-issued legacy sessions, `Origin` validation (HTTP 403, required by MCP), 405 for `GET`.
- **T-12:** keys by identity. **T-16:** the `x-mcp-header` map next to the definition hash; a tool whose annotations break the MCP rules is hidden.

**Open**

- Notifications from the server during a call (`notifications/progress`, `notifications/message`): until T-06 decides how to scan them, the transports relay only progress, rebuilt from its token and numbers without the text, and drop the rest.
- Whether the clients we test (Claude Code, Cursor, VS Code Copilot) are modern, legacy or dual-era. Not verified yet. The check for Claude Code is described in [its guide](../clients/claude-code.md#protocol-versions); the others follow with T-14.
- The probe timeout for HTTP. MCP says only "reasonable"; T-06 picks a value. On stdio it is 10 seconds.
- HTTP headers for a notification sent by POST: "not defined by this revision". The gateway accepts none in the modern era.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| Translate between eras | Would let every client use every server. The gateway would have to invent sessions, capabilities and answers to server requests, and each invented value is a place where inspection and execution can differ. Can be added later without changing the pipeline |
| Modern only | Breaks the servers and clients that still use the handshake, and the spec asks for 2025-06-18 |
| Legacy only | Cannot serve modern-only clients and servers |
| Replace a timed-out probe by "legacy", as MCP clients do | One slow start would refuse every modern client until the next restart, with an answer that claims something the gateway does not know |
| Filter unknown members out of `initialize`, `ping` and `notifications/cancelled` | The known members (`clientInfo`, `reason`, experimental capabilities) are free text too. Building the message anew needs no list of harmless members |
| Run stage 4 on `initialize`, `server/discover` and `notifications/cancelled` | More work per connection for text the server does not need |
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
