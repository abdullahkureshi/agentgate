# AgentGate architecture

This document describes how AgentGate is built: its components, trust boundaries, the decision sequence every call goes through, the Go packages that implement each part, and how the gateway scales. It is the map for contributors and the first stop for a security reviewer.

> **Status: design, partly implemented.** This is the design baseline for v1.0. AgentGate runs as a gateway for one MCP server on stdio (`agentgate stdio`, see [the guide for Claude Code](clients/claude-code.md)), with agent keys, access rules, prompt injection rules for calls and results, and the audit log. It does **not** look for secrets or personal data yet. What exists: configuration loading and `agentgate config validate` (`internal/config`), the JSON-RPC parser and the MCP message model (`internal/proxy/jsonrpc`, `internal/mcp`), the interceptor pipeline (`internal/pipeline`), static agent keys (`internal/identity`), the tool allow and deny list (`internal/policy`), the normaliser and the prompt injection rules (`internal/detect`, see [detection.md](detection.md)), the audit log with its `stdout` and `file` sinks and `agentgate audit verify` (`internal/audit`, see [audit.md](audit.md)), and in `internal/proxy` the steps from a parsed message to a pipeline call and back. The stdio transport is in `internal/proxy/relay` and `internal/proxy/stdio`, and `internal/gateway` connects the parts. There is no HTTP transport, no other stage and no metrics yet, so everything else here, including the latency figures, is a target and not measured behaviour. The [Package map](#package-map) names the task in the project plan that builds each part. Where the code and this document disagree, the code is wrong or this document is out of date; open an issue either way.

Requirements, SLOs and the threat model come from the [specification](SPEC.md). Decisions behind this design are recorded in the [ADRs](adr/README.md) and in [DECISIONS.md](DECISIONS.md).

## Contents

- [Purpose and scope](#purpose-and-scope)
- [System context](#system-context)
- [Trust boundaries](#trust-boundaries)
- [Decision sequence](#decision-sequence)
- [Package map](#package-map)
- [Package dependency rules](#package-dependency-rules)
- [Data flow by MCP method](#data-flow-by-mcp-method)
- [State and scaling](#state-and-scaling)
- [Performance budget](#performance-budget)
- [Out of scope](#out-of-scope)

## Purpose and scope

AgentGate is a self-hosted proxy between AI agents (MCP clients such as Claude Code, Cursor and VS Code Copilot) and Model Context Protocol servers. It enforces policy on every tool call in both directions: it decides whether a call may run, inspects arguments before they leave and results before the agent reads them, holds high-risk calls for human approval, and writes a tamper-evident audit trail.

This document covers the gateway binary (`cmd/agentgate` and `internal/`) and its interfaces to the services around it: policy bundles, approval channels, SIEM and metrics backends, and the detector sidecars. Deployment packaging (Helm, Terraform) and the admin UI are described only where they affect the data path.

## System context

The diagram is the one from the specification. Requests flow left to right through stages 1 to 5; the MCP server's result comes back through stages 6 and 7 before the agent sees it. Policy, approvals, SIEM, metrics and the optional ML detector sit off the data path so each can fail or scale independently.

```mermaid
flowchart LR
  subgraph Agents["AI agents"]
    A1[Claude Code]; A2[Cursor]; A3[Copilot]
  end
  subgraph GW["AgentGate gateway (data path)"]
    S1[1. Authenticate agent + user] --> S2[2. Verify pinned tool definition] --> S3[3. Evaluate policy OPA/Rego] --> S4[4. Scan arguments: secrets, PII] --> S5[5. Forward, or hold for approval]
    S6[6. Scan result for injection and PII] --> S7[7. Write audit event, emit metrics]
  end
  subgraph MCP["MCP servers"]
    M1[GitHub]; M2[Filesystem]; M3[Database]; M4[Cloud APIs]
  end
  Agents --> S1
  S5 --> MCP
  MCP --> S6
  S7 --> Agents
  GW -.-> P[Policy repo: Git, signed]
  GW -.-> AP[Approvals: Slack, web UI]
  GW -.-> SI[SIEM: Wazuh, Splunk]
  GW -.-> ME[Metrics: Prometheus]
  GW -.-> ML[ML detector: ONNX sidecar]
```

| Component | Role | Interface to the gateway |
| --- | --- | --- |
| AI agents | MCP clients acting for a user | MCP over stdio (gateway launched as the server command) or Streamable HTTP |
| Gateway | Stateless proxy; runs the decision sequence | - |
| MCP servers | Provide tools; hold the real credentials | MCP over stdio (gateway spawns them) or Streamable HTTP |
| Policy repository | Signed Rego bundles, reviewed by pull request | Pulled by the gateway (Git or local path), verified, hot-reloaded |
| Approvals | Slack, web UI, generic webhook | Outbound request; signed inbound callback |
| SIEM | Wazuh/Elastic, Splunk, Sentinel | Outbound, buffered: OTLP logs, syslog CEF, Splunk HEC |
| Metrics and traces | Prometheus, OpenTelemetry backends | `/metrics` scrape; OTLP traces |
| ML detector sidecar | ONNX prompt-injection classifier (optional) | Pod-local HTTP API, authenticated with a shared token from a Secret, with timeout |
| PII analyser sidecar | Presidio (optional) | Pod-local HTTP API, authenticated with a shared token from a Secret, with timeout |
| Redis | Shared state when more than one replica runs | Rate limits, session flags, pending approvals |

Component choices and their reasons are in [ADR-001](adr/ADR-001-go-data-path.md) (Go) and [ADR-002](adr/ADR-002-opa-policy-engine.md) (OPA).

## Trust boundaries

```mermaid
flowchart LR
  subgraph Z1["Zone A: agent host (untrusted input)"]
    AG[AI agent]
  end
  subgraph Z2["Zone B: gateway pod (trusted)"]
    GWP[AgentGate]
    SC[Sidecars: ML, Presidio]
  end
  subgraph Z3["Zone C: MCP servers (semi-trusted)"]
    MS[MCP servers + credentials]
  end
  subgraph Z4["Zone D: control plane"]
    PR[Policy repo]
    APP[Approvers]
  end
  subgraph Z5["Zone E: telemetry consumers"]
    SIEM[SIEM / metrics]
  end
  AG -- "TB1: authenticated MCP" --> GWP
  GWP -- "TB2: MCP, only path to servers" --> MS
  PR -- "TB3: signed bundles" --> GWP
  APP -- "TB3: signed callbacks" --> GWP
  GWP -- "TB4: redacted events, outbound only" --> SIEM
  GWP -- "TB5: pod-local, authenticated HTTP" --> SC
```

| Boundary | What crosses it | Threats (spec STRIDE) | Controls |
| --- | --- | --- | --- |
| TB1 agent to gateway | JSON-RPC requests, credentials | Spoofing, DoS, injection in arguments | Stage 1 authentication (static key, then OIDC/mTLS); size limit (1 MiB default) and JSON-RPC validation before any stage; rate limits; TLS 1.3 on external listeners |
| TB2 gateway to MCP servers | Forwarded calls, tool definitions, results | Tool poisoning, rug pull, indirect injection, elevation (bypassing the gateway) | Results and definitions are treated as untrusted (stages 2 and 6); pinning; agents never hold server credentials; NetworkPolicy lets servers accept traffic only from the gateway; upstream timeouts (T-05, T-06) and a circuit breaker per HTTP upstream (T-06) |
| TB3 control plane to gateway | Policy bundles, approval callbacks, configuration | Tampering with policy, forged or replayed approvals | Bundle signature verified before load; last good bundle kept; callback signatures and replay protection (T-19); secrets only from environment or a secret store, never in `gateway.yaml` |
| TB4 gateway to telemetry | Audit events, metrics, traces | Information disclosure, repudiation | Redact before logging; payloads off by default (`audit.log_payloads: false`); detections never carry matched text, and the audit event leaves out their spans too; credentials and payloads cannot be logged through the call context ([ADR-004](adr/ADR-004-interceptor-pipeline.md)); hash chain for tamper evidence; every event carries user, agent, trace ID, timestamp and decision, with timestamps from an NTP-synced clock (a deployment requirement, documented by T-26) |
| TB5 gateway to sidecars | Argument and result text for analysis | Disclosure, slow or failing sidecar | Pod-local only, no egress; shared-token authentication; timeouts; `required` flag decides fail behaviour ([ADR-003](adr/ADR-003-fail-closed-default.md)) |

**Deployment note.** In stdio mode the gateway runs on the developer's machine, as the same user as the agent. It still enforces policy on everything the agent sends through it, but it cannot stop that user from launching an MCP server directly, and it does not protect files of that user, such as `gateway.yaml`, from the MCP server ([ADR-006](adr/ADR-006-stdio-gateway-process.md)). The enforced boundary (TB2 with NetworkPolicy) exists only in the network deployment (Kubernetes or Compose with Streamable HTTP). The threat model (T-31) states this as an assumption.

## Decision sequence

Every `tools/call` request goes through seven stages in the spec's order. Stages 1 to 5 form the **request chain**; stage 6 forms the **response chain**; stage 7 runs once for every call, whatever happened before. The pipeline that runs them, and its exact semantics, are defined in [ADR-004](adr/ADR-004-interceptor-pipeline.md).

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent
  participant T as Transport (proxy)
  participant P as Pipeline
  participant S as Stages 1-4
  participant AP as Approval (stage 5)
  participant M as MCP server
  participant R as Stage 6 (detect)
  participant O as Stage 7 (audit, telemetry)

  A->>T: tools/call (JSON-RPC)
  T->>T: size limit, parse, build CallContext
  T->>P: Run(ctx, cc, forwarder)
  P->>S: 1 authenticate, 2 verify pin, 3 rate limit + policy, 4 scan arguments
  alt any stage denies or fails
    S-->>P: deny (short-circuit)
  else verdict is require_approval
    P->>AP: hold call
    AP-->>P: allow (approved) or deny (denied, timeout)
  end
  opt verdict is allow or redact
    P->>O: Ready check on the primary audit sink (not ready means deny, nothing forwarded)
    P->>M: forward (possibly redacted) arguments
    M-->>P: result
    P->>R: 6 scan result
    R-->>P: allow, redact or deny
  end
  P->>O: 7 record outcome (always, audit first, not cancelled by the client)
  O-->>P: ok (error means deny)
  P-->>T: Outcome
  T-->>A: result, or JSON-RPC error with reason
```

| Stage | Responsibility | Package (`internal/`) | Built by | On failure |
| --- | --- | --- | --- | --- |
| Transport | Accept the connection, enforce size limit, parse JSON-RPC, build the `CallContext`, forward upstream, write the response | `proxy`, `proxy/relay`, `proxy/stdio`, `proxy/jsonrpc`, `mcp` | T-02, T-05, T-06 | Malformed or oversized input: JSON-RPC error (-32700 / -32600), never reaches the stages. Never covered by shadow mode or fail-open |
| 1 Authenticate | Verify the agent credential; bind the call to a user, an agent and groups | `identity` | T-08 (static keys), T-20 (OIDC, mTLS) | Deny. Always enforced, also in shadow mode and under fail-open |
| 2 Verify pin | Compare the called tool's current definition hash with the approved lock file | `pinning` | T-16 | Deny (unknown or changed definition, unreadable lock file) |
| 3 Policy | Rate limits and budget caps, then session flags from earlier calls, then the policy decision (allow/deny lists, argument rules, Rego). A policy `redact` is an obligation for stages 4 and 6 | `ratelimit`, `detect` (`detect.session`), `policy` | T-12, T-18; behavioural layer (follow-up); T-08, T-09, T-15 | Deny (limit exceeded, no policy loaded, evaluation error, undefined decision, Redis unreachable) |
| 4 Scan arguments | Normalise, then signatures, secrets and PII on arguments; redact or deny per config | `detect` | T-10, T-11, T-21 | Deny if a required detector is unavailable or the content cannot be processed (also under fail-open); an unavailable optional detector is logged |
| 5 Forward or hold | Resolve `require_approval` by asking a human; then the transport forwards | `approval`, `proxy` | T-19; T-05, T-06 | Approval denied, timed out, channel unreachable or not configured: deny, also under fail-open. Upstream error: blocked and recorded as `upstream_error`, not as a policy deny; no retry |
| 6 Scan result | Normalise, then injection signatures, secrets, PII and optional ML on the result; redact or deny | `detect` (and `pinning`, `policy` for `tools/list`) | T-10, T-11, T-21, T-24; T-16 | Deny if a required detector is unavailable or the content cannot be processed (also under fail-open) |
| 7 Record | Hash-chained audit event; metrics and trace span; export to SIEM | `audit`, `telemetry` | T-07, T-23; T-22 | Primary audit sink checked before forwarding: not ready means deny before any side effect. A write failure after forwarding withholds the result. Recorder errors deny in every mode. Export sinks are buffered and never block |
| Orchestration | Method routing, ordering, merging, short-circuit, panic recovery, shadow mode, fail-open, audit ordering, timings | `pipeline` | T-04 | Any stage error or panic: deny ([ADR-003](adr/ADR-003-fail-closed-default.md)). Fail-open covers only unavailable-dependency errors at stages 2, 3, 4 and 6; content and policy-logic failures are deny decisions ([ADR-004](adr/ADR-004-interceptor-pipeline.md#semantics-of-run), step 5) |

**Why rate limiting is part of stage 3.** The spec lists "request rate" as a policy input but does not give rate limiting its own stage. The rate limiter therefore runs first in stage 3: it denies calls over a hard cap (FR-07) and fills `CallContext.Rate` so a Rego rule can use the rate too. This keeps the spec's seven stages unchanged (recorded in [DECISIONS.md](DECISIONS.md)).

**What risk score policy sees at stage 3.** In the spec's order, policy runs before the argument detectors (stage 4). At stage 3, `input.risk` therefore holds the scores known before this call's arguments are scanned: the tool-definition scan from `tools/list` and session flags from earlier results (for example "this session returned a secret"), which the `detect.session` interceptor loads into the call context just before the policy interceptor runs. Argument detectors at stage 4 apply their configured action directly (raised to `redact` when policy returned `redact`). This keeps policy evaluation cheap and the order as specified; whether stage 4 findings should feed a second policy evaluation is an open question for T-15.

## Package map

Every spec stage maps to a named package. Packages marked *new* are not in the spec's repository layout; the reason is given for each and recorded in [DECISIONS.md](DECISIONS.md).

| Package | Responsibility | Stage | Built by |
| --- | --- | --- | --- |
| `cmd/agentgate` | Binary: flags, subcommands (`stdio`, `config validate`, `key generate`, `audit verify`, `pin approve`), calls `internal/gateway` | - | T-00, T-03, T-05, T-07, T-08, T-16 |
| `internal/gateway` *(new)* | Composition root: builds stores, detectors, interceptors, recorders and transports from the configuration; owns startup, readiness and shutdown. Keeps `main` thin and testable | - | T-05 |
| `internal/config` *(new)* | Load `gateway.yaml`, apply defaults, expand `${ENV}` secrets, validate against `schemas/gateway.schema.json`. Named in the task plan (T-03) but not in the spec layout | - | T-03 |
| `internal/proxy` | Mapping of MCP messages to a `CallContext` and of an `Outcome` to JSON-RPC responses; implements `pipeline.Forwarder`; the probe. The transports are in sub-packages; Streamable HTTP with a circuit breaker per upstream comes with T-06 | Transport, 5 | T-04, T-05, T-06 |
| `internal/proxy/relay` | What every transport needs: era and version of a connection and of an MCP server, slots for running calls, request IDs, cancellation. Talks to the MCP server through the interface `Link` ([ADR-006](adr/ADR-006-stdio-gateway-process.md)) | Transport | T-05 |
| `internal/proxy/stdio` | Messages as lines, the client on standard input and output, the MCP server as a contained child process | Transport | T-05 |
| `internal/proxy/jsonrpc` | JSON-RPC 2.0 types, batch handling, size limit, error codes | Transport | T-02 |
| `internal/mcp` *(new)* | Typed views of MCP messages (`initialize`, `tools/list`, `tools/call`, results) on top of `jsonrpc`. Named in the task plan (T-02); separate from `proxy` so stage packages can decode MCP payloads without importing transports | Transport | T-02 |
| `internal/pipeline` *(new)* | `Decision`, `CallContext`, `Interceptor`, `Recorder`, `Pipeline` ([ADR-004](adr/ADR-004-interceptor-pipeline.md)). Separate from `proxy` so stages depend on the decision model, not on transports | Orchestration | T-04 |
| `internal/identity` *(new)* | Stage 1: static API keys (SHA-256 hashes, constant-time compare), then OIDC/JWT validation with JWKS cache and mTLS. The spec lists authentication as stage 1 but has no package for it | 1 | T-08, T-20 |
| `internal/pinning` | Stage 2 and `tools/list` handling: hash name, description and input schema; lock files `pins/<server>.lock.json`; hide and block changed or new tools; definition diffs for the audit event (detection layer 5, with `detect` scanning the description text) | 2, 6 | T-16 |
| `internal/ratelimit` *(new)* | Token buckets per agent and per tool, daily budget caps; memory store by default, Redis via `internal/state`. Kept out of `policy` so policy stays a pure decision function | 3 | T-12, T-18 |
| `internal/policy` | Stage 3: `Evaluator` interface; static allow/deny lists and argument rules (path roots with `..` and symlink resolution, regex, JSON Schema); embedded OPA with bundle loading, signature check and hot reload. At stage 6 it removes tools from `tools/list` that the agent may not call | 3, 6 | T-08, T-09, T-15 |
| `internal/detect` | Stages 3, 4 and 6: normaliser, signature rule packs, secrets, PII client, ML client, behavioural session rules; the argument and result scanner interceptors and the `detect.session` loader. Leaf sub-package `detect/normalise` (the normaliser); one sub-package per detector (`detect/signature`, `detect/secrets`, ...), which import only `detect/normalise` and `pipeline`. See [detection.md](detection.md) | 3, 4, 6 | T-10, T-11, T-21, T-24 |
| `internal/approval` | Stage 5: hold `require_approval` calls; Slack and webhook channels; signed callbacks with replay protection; timeout means deny | 5 | T-19 |
| `internal/audit` | Stage 7: one OCSF-aligned event per call, SHA-256 hash chain, primary sinks (stdout, file) as a `pipeline.PrimaryRecorder` with a readiness check, buffered export sinks (OTLP logs, syslog CEF, Splunk HEC), `audit verify` | 7 | T-07, T-23 |
| `internal/telemetry` | Stage 7: Prometheus metrics named in the spec, OpenTelemetry spans per call | 7 | T-22 |
| `internal/state` *(new)* | Small key-value, counter and pub/sub interfaces with an in-memory and a Redis implementation, shared by `ratelimit`, `approval` and `detect` (session flags). One place for the "Redis down means deny" rule | - | T-12 (memory), T-18 (Redis) |

The admin UI (`web/`, T-25) is served by the gateway; the package that serves it and its API is decided in T-25.

## Package dependency rules

The packages form layers. A package may import packages in lower layers only; packages in the same layer do not import each other. This keeps the build free of cycles and lets each stage be developed and tested in isolation.

```mermaid
flowchart TD
  CMD[cmd/agentgate] --> GWY[internal/gateway]
  GWY --> PROXY[internal/proxy]
  GWY --> STAGES
  PROXY --> PIPE[internal/pipeline]
  PROXY --> MCPP[internal/mcp]
  subgraph STAGES["Stage packages (no imports between them)"]
    ID[identity]; PIN[pinning]; RL[ratelimit]; POL[policy]; DET[detect]; APR[approval]; AUD[audit]; TEL[telemetry]
  end
  STAGES --> PIPE
  STAGES --> MCPP
  STAGES --> ST[internal/state]
  STAGES --> CFG[internal/config]
  MCPP --> JR[internal/proxy/jsonrpc]
  GWY --> CFG
```

The diagram shows the main import edges. The table below is the complete rule set.

| Layer | Packages | May import (besides the standard library and approved third-party modules) |
| --- | --- | --- |
| 0 (leaves) | `pipeline`, `proxy/jsonrpc`, `config`, `state` | Nothing from `internal/` |
| 1 | `mcp` | `proxy/jsonrpc` |
| 2 (stages) | `identity`, `pinning`, `ratelimit`, `policy`, `detect`, `approval`, `audit`, `telemetry` | Layers 0 and 1. Not each other |
| 3 | `proxy`, `proxy/relay`, `proxy/stdio` | `pipeline`, `mcp`, `proxy/jsonrpc`, `config`. Not the stage packages. `relay` may import `proxy`, `stdio` may import `relay`, never the other way round |
| 4 | `gateway` | Everything in `internal/` |
| 5 | `cmd/agentgate` | `gateway`, and `config`, `identity`, `audit` and `pinning` for their CLI subcommands |

Rules that follow:

- `internal/pipeline` depends only on the standard library. Payloads are `json.RawMessage`, so the decision model does not depend on the MCP message model.
- Stage packages never call each other. They share data only through the `CallContext` and shared types in `pipeline` (for example `pipeline.Detection`). If two stages need the same helper, it moves down a layer.
- `internal/proxy` owns transports and JSON-RPC framing and knows nothing about specific stages; it receives a ready `*pipeline.Pipeline`.
- Stage packages may read their own configuration section types from `internal/config`; `config` never imports a stage package.
- No package-level mutable state. Dependencies (loggers, clocks, stores, HTTP clients) are passed to constructors. Hot-reloadable state (policy bundles, rule packs, pin files) is swapped atomically inside the owning package.
- `depguard` in `.golangci.yml` enforces the leaf rule for `pipeline`, the no-cross-stage rule, the leaf rules inside `detect` and the rule that `proxy` imports no stage package, so `make lint` fails on a violation.

## Data flow by MCP method

The gateway inspects tool traffic. Other MCP methods follow a fixed, conservative path. The pipeline owns this routing ([ADR-004](adr/ADR-004-interceptor-pipeline.md), `Run` step 15, amended by [ADR-005](adr/ADR-005-mcp-protocol-eras.md)), so no stage has to check the method itself.

### Protocol eras

MCP has two eras: **legacy** (2025-06-18, 2025-11-25: `initialize` handshake) and **modern** (2026-07-28: stateless, version in every request). AgentGate speaks both and relays within one era; it does not translate. The transport checks version, era and, on HTTP, that headers and body agree before the pipeline runs. A message whose era is unclear is refused. The gateway learns the era of an MCP server only from an answer of that server; until then it refuses modern requests and asks the client to try again. The rules, the version errors and what does not work are in [ADR-005](adr/ADR-005-mcp-protocol-eras.md).

### `tools/call`

The full sequence above. The whole `params` object, including `arguments` and `_meta`, is inspected at stage 4 before it leaves the gateway; the result is inspected at stage 6 before the agent sees it. Redactions replace matches with `[REDACTED:<rule-id>]`. Over Streamable HTTP, a result streamed as Server-Sent Events is inspected per JSON-RPC message: each message is buffered whole (within the size limit) and scanned before it is relayed. Until T-06 decides how notifications from the server are scanned, only progress is relayed, without its text. A `tools/call` sent as a notification is denied and recorded, never forwarded.

### `tools/list`

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant M as MCP server
  A->>G: tools/list
  G->>G: 1 authenticate, 3 may this identity use this server?
  G->>M: tools/list
  M-->>G: tool definitions
  G->>G: 6 pinning: hash each definition, compare with lock file
  G->>G: 6 detect: scan descriptions and schemas (tool poisoning)
  G->>G: 6 policy: drop tools this identity may never call
  G->>G: 7 audit (new, changed and hidden tools)
  G-->>A: filtered tool list
```

- Changed or new tools are removed from the list and blocked at stage 2 until approved with `agentgate pin approve` (FR-09). The audit event carries a diff of the definition.
- Tools the identity may never call are hidden, so the agent does not plan with them; every call is still checked at stage 3, so hiding is a convenience, not the control.
- The definition hashes are cached per upstream for stage 2. On a cache miss (a call routed to a replica that has not seen `tools/list`, or a `notifications/tools/list_changed`), the gateway fetches `tools/list` from the upstream itself before deciding.

### Other methods

| Method | Path |
| --- | --- |
| `initialize` (legacy), `server/discover` (modern) | Stage 1, the pre-forward audit check, relayed, stage 6 (the result can carry `instructions` for the model) and stage 7. The gateway builds the `params` for the server itself and hides capabilities it does not inspect |
| `notifications/initialized`, `ping` (legacy), `notifications/cancelled` | Stage 1, the pre-forward audit check and stage 7; relayed without any text from the client ([ADR-005](adr/ADR-005-mcp-protocol-eras.md), rule 8) |
| `resources/*`, `prompts/*`, `completion/*` | Denied by default with a JSON-RPC error until a later task adds inspection for them (open question, see [DECISIONS.md](DECISIONS.md)) |
| Server-to-client requests (`sampling/createMessage`, `elicitation/create`, `roots/list`), and `input_required` results, their modern form | Denied by default; out of scope for v1 |
| Any other or unknown method | Denied after stage 1 with `gateway.method_not_allowed` (fail closed) |

A message that the transport refuses before stage 1 (malformed, unclear era, wrong version) is written to the log, not to the audit trail.

## State and scaling

The data path is stateless per call: every replica can serve every request, and a replica can be killed at any time. State that must survive across calls or be shared across replicas is kept behind `internal/state`.

| State | Single replica (default) | More than one replica | If unavailable |
| --- | --- | --- | --- |
| Rate-limit buckets and daily budgets | Memory | Redis (T-18) | Deny |
| Session flags (behavioural rules, "returned a secret") | Memory | Redis (T-18) | Deny |
| Pending approvals | Memory | Redis with pub/sub, so a callback that reaches another replica resolves the held call (T-19) | Deny |
| Tool-definition hash cache | Memory | Memory per replica, rebuilt from the upstream on a miss | Fetch from upstream; deny if that fails |
| Policy bundle, rule packs, pin files | Memory, loaded from disk or Git | Each replica loads independently | Keep the last good copy; not ready until the first load succeeds |
| Audit hash chain | One chain per process and primary sink | The same for each replica, identified by a chain ID | Primary sink failure: deny |
| MCP sessions (Streamable HTTP, legacy era only; modern requests have none) | Memory. The gateway issues the `Mcp-Session-Id` and binds it to the identity | Sticky routing on the `Mcp-Session-Id` header at the load balancer | HTTP 404; the client re-initialises |

**Session key.** Session flags and audit events use a key that the pipeline computes from the authenticated identity and a connection ID created by the gateway, never from a value the client sends. Rate limits and budgets are keyed by identity ([ADR-005](adr/ADR-005-mcp-protocol-eras.md)).

Scaling is horizontal: the Helm chart (T-26) runs two or more replicas with a PodDisruptionBudget and a HorizontalPodAutoscaler on CPU and request rate. A held approval occupies one goroutine and one connection for at most `approvals.timeout_seconds`; it does not block other calls.

## Performance budget

The spec's SLOs are less than 10 ms p95 and 25 ms p99 added latency **on the rule-based path**, and at least 1,000 tool calls per second per replica on 1 vCPU and 512 MiB. The spec does not define the term; AgentGate reads the rule-based path as everything in the decision sequence except the optional sidecars: normalisation, signatures, secrets, pinning, behavioural session rules, policy, rate limits and audit. PII (Presidio) and the ML classifier are budgeted separately by the spec and are outside the 10 ms target.

**Latency.** The table allocates the 10 ms p95 to one `tools/call` with arguments under 4 KiB and a result up to 64 KiB. It excludes time spent in the MCP server and time waiting for a human approval. Each line is a p95 target for that step; their sum is a planning figure, not a strict bound on the end-to-end p95 (percentiles of separate steps do not add up exactly). T-29 measures the real end-to-end p95 and p99.

| Step | Budget (p95) | Notes |
| --- | --- | --- |
| Transport: read, size check, parse, re-encode | 0.5 ms | Single parse into `json.RawMessage`; payload re-encoded only when redacted |
| Pipeline overhead | 0.05 ms | Per call: method routing, loop, recover, timing, the primary audit sink's `Ready` check (in memory; on Unix the file sink also looks up its path) |
| 1 Authenticate | 0.3 ms | Static key: hash and constant-time compare. JWT: signature check with cached JWKS |
| 2 Verify pin | 0.1 ms | Map lookup of a cached hash |
| 3 Rate limit | 0.05 ms / 0.8 ms | Memory / Redis round trip in the same zone |
| 3 Session flags (`detect.session`) | 0.05 ms / 0.8 ms | Memory / Redis round trip; includes the behavioural rule check (spec layer 7, under 1 ms) |
| 3 Policy | 0.7 ms | Prepared Rego query on a small input document |
| 4 Scan arguments | 1 ms | Normalise, signatures and secrets on up to 4 KiB |
| 6 Scan result | 4 ms | Normalise, signatures and secrets combined on 64 KiB (detection layers 1 to 3) |
| 7 Record | 0.5 ms | Build event, hash, write to primary sink; metrics; exports are enqueued only |
| **Total** | **about 7.3 ms (memory store) / 8.8 ms (Redis)** | Leaves 1.2 to 2.7 ms of headroom under 10 ms p95 |
| Session flag write | 0 / 0.8 ms | Only when a result finding sets a new flag (rare); not on the typical path |
| PII sidecar (when enabled) | 5 to 20 ms | Outside the rule-based SLO; configurable per route |
| ML sidecar (when enabled) | up to 40 ms | Outside the rule-based SLO; inline or asynchronous (FR-12) |

The stage 4 and stage 6 lines are AgentGate's own allocation and are tighter than the spec's detection table, whose per-layer upper bounds (normalisation under 1 ms, signatures under 2 ms, secrets under 2 ms) add up to 5 ms. With 5 ms at stage 6 the sum would exceed 10 ms, so the combined figure is the binding target: T-10 benchmarks normalisation and signatures, T-11 adds secrets, and together they must stay within 4 ms on a 64 KiB result and 1 ms on 4 KiB of arguments. T-10's own acceptance criterion (signatures under 2 ms) fits inside that. With Redis, T-18 may fetch rate-limit counters and session flags in one pipelined round trip, which would save about 0.8 ms.

**Throughput.** 1,000 calls per second on one vCPU leaves about 1 ms of CPU per call on average, and less once garbage collection and the HTTP stack take their share. The latency table above is a tail figure for large results; it is not the average cost. Its fixed-cost lines (transport, authentication, policy, record) are p95 allowances, and their typical cost is expected to be a fraction of them: a static-key check, a prepared Rego query on a small document and an audit write each take tens to a few hundred microseconds. Scanning cost grows with payload size, and the 4 ms for a 64 KiB result is mostly CPU, so a replica that received only 64 KiB results would sustain roughly 200 to 250 calls per second. The spec gives no payload size for this target. AgentGate reads it as applying to a realistic payload mix in which most results are small (a few KiB) and large results are a minority; this is an interpretation, not a change to the SLO. T-29 defines that mix explicitly (for example a median result of 2 KiB with 5% at 64 KiB), runs the k6 load test with it, and reports both the latency percentiles at 1,000 calls per second and the throughput with 64 KiB results only. Waiting time (Redis, the MCP server) costs no CPU and does not count against the throughput budget. Beyond the target, the HorizontalPodAutoscaler adds replicas on CPU. If T-29 shows that the mix cannot reach 1,000 calls per second on one vCPU, that is a throughput finding, not a latency-budget change: the shortfall is reported in `BENCHMARKS.md` and recorded in [DECISIONS.md](DECISIONS.md) with the follow-up (optimisation, or an explicit SLO change by the project owner); the SLO is not quietly relaxed.

T-10 and T-11 add benchmarks for their lines; T-29 measures the whole path under load and publishes the results in `BENCHMARKS.md`.

## Out of scope

For v1.0, following the spec's non-goals:

- Protocols other than MCP (A2A, raw OpenAI function calls); planned for v2.
- A hosted SaaS version. AgentGate is self-hosted only and sends no telemetry to its maintainers.
- A full DLP suite. Secret and PII detection cover common patterns only.
- Replacing the agent's own model safety, or an EDR on the agent host.
- Sandboxing or isolating MCP server processes. The gateway controls what reaches them, not what they can do on their host.
- Inspection of server-to-client requests (sampling, elicitation) and of resources and prompts; these are denied by default until designed.
- Multi-tenant policies and per-team dashboards (FR-18), the MCP package scanner (FR-17) and LLM-assisted triage (FR-19); v2.
- Guaranteed detection. Prompt-injection detection cannot be complete; the design relies on defence in depth (least-privilege policy, pinning, approvals) to limit damage when detection misses.
