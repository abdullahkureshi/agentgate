# Decisions

Small decisions, newest last. Larger ones get an ADR in `docs/adr/`.

## 2026-12-15 | T-00 | Module owner is `abdullahkureshi`

- **Decision:** the module path is `github.com/abdullahkureshi/agentgate`.
- **Reason:** the repository lives under the owner's GitHub account. Confirmed by the owner on 2026-12-14 (repository `abdullahkureshi/agentgate` approved).
- **Alternatives:** wait for an owner setting; a placeholder path that every import would later have to change.

## 2026-12-15 | T-00 | The GitHub repository is public from the start

- **Decision:** create `abdullahkureshi/agentgate` as a public repository. This replaces "private until T-33" in the project's task plan. Publishing releases and posting online still wait for the owner's approval.
- **Reason:** the owner asked for it.
- **Consequence:** anything pushed must be treated as permanently public, so work is pushed only after code review and a clean Gitleaks run over the full history.
- **Alternatives:** private until v1.0, as first planned.

## 2026-12-15 | T-00 | docs/SPEC.md omits one non-technical section of the master spec

- **Decision:** `docs/SPEC.md` leaves out one owner-only, non-technical section of the master spec; all technical content is unchanged.
- **Reason:** the owner keeps that section private.
- **Consequence:** when the spec is re-exported, drop that section again before committing.
- **Alternatives:** publish the full spec.

## 2026-12-15 | T-00 | Go 1.26 as the minimum version

- **Decision:** `go 1.26` in `go.mod`; CI reads the version from there.
- **Reason:** the project conventions ask for Go 1.23 or newer. On this date go.dev lists 1.27 and 1.26 as the stable releases, so 1.26 is the oldest one listed there.
- **Alternatives:** 1.23, which go.dev no longer lists as stable.

## 2026-12-15 | T-00 | CI tool pinning

- **Decision:** actions are pinned by commit SHA, and golangci-lint, Gitleaks and actionlint by exact version (actionlint through `go install`, which checks the Go checksum database). Semgrep runs in the official `semgrep/semgrep:1.189.0` container, pinned by the digest of its multi-arch image index (`sha256:2408c330...27d40`, resolved on 2026-12-16 with `docker buildx imagetools inspect`). It runs the `p/default` and `p/golang` rule sets with metrics off. Dependabot (`.github/dependabot.yml`) proposes updates for actions and Go modules weekly, only for versions published at least 7 days earlier (`cooldown`).
- **Reason:** repeatable runs with no Semgrep account or token. The digest pins Semgrep and all of its dependencies in one value; a pip install pinned only the top-level version.
- **Known limits:** the Semgrep registry rule sets are fetched at run time and are not pinned, so results can still change between runs. Dependabot does not update the container digest in a `container:` key; bump it by hand when Semgrep is upgraded.
- **Alternatives:** pip with a `--require-hashes` requirements file (more files to maintain, needs setup-python); `--config auto`, which needs metrics on; vendored rules.

## 2026-12-15 | T-00 | Two config files beyond the task list

- **Decision:** add `.gitattributes` (LF line endings) and `.golangci.yml` (standard linters plus gofmt).
- **Reason:** CRLF checkouts on Windows fail gofmt, and golangci-lint checks formatting only when it is configured to.
- **Alternatives:** a separate gofmt step in the Makefile, which is harder to keep portable between Windows and Linux.

## 2026-12-15 | T-00 | Only the folders in the spec's layout

- **Decision:** create the folders shown in the spec. `web/`, `schemas/` and `tests/fixtures/` appear in the project conventions or the task plan but not in that layout, so the tasks that need them will create them.
- **Reason:** follows the spec without adding empty top-level folders early.
- **Alternatives:** create them all now.

## 2026-12-16 | T-00 | Scope of `make lint`

- **Decision:** `make lint` runs golangci-lint (with gofmt) and actionlint (1.7.12) on the workflows. hadolint and helm lint are added by T-13 (first Dockerfile) and T-26 (Helm chart). yamllint is not added: the only YAML files are GitHub workflows and the Dependabot config, and actionlint is the stricter check for workflows.
- **Reason:** the project conventions list hadolint, yamllint and helm lint for `make lint`, but there is nothing for them to check yet. Recording the gap keeps it explicit.
- **Consequence:** T-13 and T-26 must extend `make lint` and CI.
- **Alternatives:** add all linters now as no-ops; add zizmor for workflow security (possible follow-up).

## 2026-12-16 | T-01 | Packages beyond the spec's layout

- **Decision:** add seven packages under `internal/` that the spec's repository layout does not list: `gateway` (composition root), `config` (T-03), `mcp` (T-02), `pipeline` (T-04), `identity` (stage 1), `ratelimit` (FR-07) and `state` (memory and Redis stores). Responsibilities and import rules are in `docs/ARCHITECTURE.md`.
- **Reason:** every spec stage must map to one named package, and stage 1 (authentication) and the rate limiter have no home in the layout. `config` and `mcp` are already named in the project's task plan. Separating `pipeline` from `proxy` lets stage packages depend on the decision model without importing transports, which keeps the build free of cycles.
- **Alternatives:** put authentication in `proxy` and rate limits in `policy` (mixes transport and decision logic; `policy` would no longer be a pure decision function); one large `internal/gateway` package (no isolation between tasks).

## 2026-12-16 | T-01 | Rate limiting runs first in stage 3

- **Decision:** the rate limiter is an interceptor at stage 3, registered before the policy interceptor. It denies calls over a hard cap and fills `CallContext.Rate` for policy input.
- **Reason:** the spec lists "request rate" as a policy input but has no separate rate-limit stage. This keeps the spec's seven stages unchanged.
- **Alternatives:** an eighth stage (changes the spec's sequence); rate limits only inside Rego (no hard cap without a policy bundle, which the MVP does not have).

## 2026-12-16 | T-01 | Policy at stage 3 sees only risk known before the argument scan

- **Decision:** in the spec's order, policy (stage 3) runs before the argument detectors (stage 4). At stage 3, `input.risk` holds scores from the tool-definition scan, and `input.session.flags` holds flags from earlier results, loaded by the `detect.session` interceptor that runs in stage 3 just before policy; stage-4 detectors apply their configured action directly.
- **Reason:** follows the spec's evaluation order exactly.
- **Open question for T-15:** whether stage-4 findings should trigger a second policy evaluation, so Rego can decide on argument risk too.
- **Alternatives:** run argument detectors before policy (changes the spec's order and scans calls that policy would deny anyway).

## 2026-12-16 | T-01 | Shadow mode never bypasses authentication

- **Decision:** in `mode: shadow`, stages 2 to 6 are evaluated and logged as `would_deny` without blocking, but stage 1 (authentication), transport validation (size limit, malformed JSON-RPC), method routing, the pre-forward audit check, upstream errors, a cancelled request and recorder errors are always enforced; an upstream error or a cancellation reaches the agent as a JSON-RPC error, never as an empty result.
- **Reason:** the spec says shadow mode blocks nothing, but an unauthenticated call has no identity to evaluate or audit, and shadow mode must not open the gateway to anonymous traffic. This is the more secure reading of FR-15.
- **Alternatives:** shadow mode for every stage (turns a rollout setting into an authentication bypass).

## 2026-12-16 | T-01 | Fail-open switch has a reason and an expiry

- **Decision:** the fail-open setting is `fail_open: { enabled, reason, until }`, with `until` at most 7 days after startup. It turns only errors at stages 2, 3, 4 and 6 that mark an unavailable dependency into `allow`. It never applies to failures caused by the call's content or by policy logic (returned as `deny` decisions, see the next entry), to authentication (stage 1), approval (stage 5), the primary audit sink or any recorder, transport validation and method routing, panics, cancelled requests, upstream errors, or explicit `deny` and `require_approval` decisions. The single authoritative list is ADR-004, `Run` step 7. Detectors get a `required` flag (default `true`). Details in ADR-003.
- **Reason:** the spec asks for an explicit, logged fail-open setting with alerting; an expiry prevents it from being left on after an incident. Excluding stage 5 keeps FR-10 intact (an unreachable approval channel denies like a timeout); excluding panics stops crafted input that crashes a detector from switching that detector off.
- **Alternatives:** a plain boolean; fail-open for every stage error and panic (lets an approval outage or a crash bypass the check).

## 2026-12-16 | T-01 | Interceptor errors mean an unavailable dependency

> Superseded in part on 2026-12-21 by "Points where the pipeline is stricter than ADR-004" (T-04): an error counts only when it is itself marked with `pipeline.Unavailable`; wrapping or joining `ErrUnavailable` is not enough.

- **Decision:** an interceptor returns an error only when a dependency it needs is unavailable (sidecar, Redis or approval channel unreachable or timed out; policy bundle, rule pack or pin file not loaded), and that error wraps `pipeline.ErrUnavailable`. Failures caused by the call's content or by policy logic (a Rego evaluation or conflict error, an undefined or unknown decision, a payload the normaliser or a detector cannot process, a schema mismatch, an oversized value) are returned as `deny` with a rule ID such as `policy.eval_error` or `detect.unprocessable`. Only errors that wrap `ErrUnavailable` can be let through by fail-open; any other error denies. ADR-004, `Run` steps 5 and 7, is authoritative.
- **Reason:** fail-open exists for outages. If content failures were errors, a crafted payload (or a tool definition that raises the injection score until the example policy's `decision` conflicts) could switch off the check that inspects it whenever fail-open is on. Making unavailability the marked case means an unclassified failure fails closed.
- **Alternatives:** a written rule with no marker (a plain error from a content failure would still become `allow`); a marker for content failures instead (an interceptor that forgets it would fail open).

## 2026-12-16 | T-01 | MCP methods other than tools are denied by default

> Superseded in part on 2026-12-21 by [ADR-005](adr/ADR-005-mcp-protocol-eras.md), rule 8: `server/discover` is relayed, the results of `initialize` and `server/discover` are scanned, and a `tools/*` notification is denied.

- **Decision:** the pipeline, not each stage, routes by method (ADR-004, `Run` step 15). `initialize`, `ping` and the lifecycle notifications pass through authentication and audit; `tools/list` and `tools/call` go through the full pipeline; `resources/*`, `prompts/*`, `completion/*`, server-to-client requests (sampling, elicitation, roots) and unknown methods are denied, and the gateway does not advertise capabilities it does not inspect.
- **Reason:** fail closed. Resource and prompt content can carry injection just like tool results, and the spec defines inspection only for tools.
- **Open question for T-02 and T-05:** which clients need `resources/*` or `prompts/*`; if needed, add them through the same result scanner in a later task.
- **Alternatives:** relay uninspected methods (a bypass for indirect injection).

## 2026-12-16 | T-01 | One audit hash chain per gateway process

- **Decision:** each gateway process keeps its own hash chain, and every event carries a `chain_id` (for example the pod name and start time) next to `prev_hash`. `audit verify` checks each chain separately.
- **Reason:** with more than one replica, a single global chain would need a shared lock on every call. The spec's audit event has `prev_hash` but does not say how replicas share a chain.
- **Alternatives:** a global chain in Redis (adds a round trip and a cross-replica lock to every call).

## 2026-12-16 | T-01 | Signature detection also runs on arguments (spec over task plan)

- **Decision:** the signature detector (detection layer 2) runs on tool arguments at stage 4 as well as on results and tool descriptions.
- **Reason:** the spec's detection table says layers 1 to 3 run on "Args + results" (shell metacharacters and path traversal are argument attacks). The task plan's T-10 mentions only results and descriptions. The spec wins.
- **Alternatives:** results only, as in the task plan.

## 2026-12-16 | T-01 | Behavioural detection (layer 7) has no task yet

- **Decision:** the architecture places behavioural session rules (detection layer 7, for example "secret returned, then external send within 5 minutes") in `internal/detect`, reading and writing session flags through `internal/state`. The project's task plan has no task that builds it yet; adding one after T-18 is tracked as a follow-up.
- **Reason:** the spec requires the layer and the "lethal trifecta" rule; the task plan omits it.
- **Alternatives:** leave it implicit (risk that v1.0 ships without it).

## 2026-12-16 | T-01 | A policy `redact` is an obligation for the scanners

- **Decision:** when policy returns `redact`, the call is allowed and the scanners at stages 4 and 6 mask every finding at or above its threshold, whatever its configured action (a `deny` action still denies). The policy interceptor returns `pipeline.RedactFindings`, a redact decision without replacement content that is valid only at stage 3.
- **Reason:** the spec gives policy four outcomes, including `redact` (allow with masked content), but a Rego decision cannot carry a masked payload. Without this rule every policy `redact` would be a stage bug and deny.
- **Alternatives:** let Rego return the masked payload (moves detection into policy and duplicates the detectors); treat policy `redact` as `deny` (loses a spec outcome).

## 2026-12-16 | T-01 | The audit sink is checked before forwarding

- **Decision:** the primary audit sink is a `PrimaryRecorder` with a `Ready` check that the pipeline calls before forwarding; not ready means deny with `audit.unavailable`. Recorders run with `context.WithoutCancel` and a 2 s timeout, the audit recorder first, and receive the outcome by value. A recorder error denies in every mode, including shadow and fail-open.
- **Reason:** FR-04 requires an event for every call. A check only after forwarding would let the side effect happen unaudited, and a client disconnect would cancel the audit write.
- **Known limit:** a write that fails after forwarding withholds the result but cannot undo the side effect; it is logged with the trace ID and counted.
- **Alternatives:** an intent record before every forward (doubles audit writes on the hot path; can be added by a later ADR if required).

## 2026-12-16 | T-01 | Latency budget allocation and the throughput payload mix

- **Decision:** the 10 ms p95 SLO covers the rule-based path (everything except the PII and ML sidecars). The scanners get a combined 4 ms on a 64 KiB result and 1 ms on 4 KiB of arguments, tighter than the sum of the spec's per-layer maxima (5 ms); session-flag lookup has its own line. Interpretation (the spec gives no payload size): the 1,000 calls per second per vCPU target applies to a realistic payload mix in which most results are small; this is a reading of the spec, not a change to the SLO. T-29 defines the mix and also reports throughput with 64 KiB results only. A shortfall is a throughput finding: it is reported in `BENCHMARKS.md` with its follow-up (optimisation, or an explicit SLO change decided by the project owner); the latency budget is not revised to cover it.
- **Reason:** the per-layer maxima and the other stages together exceed 10 ms, and 1,000 calls per second leaves about 1 ms of CPU per call on average, which a 64 KiB scan on every call cannot meet. The spec states the throughput target without a payload size.
- **Alternatives:** budget each layer at the spec's maximum (exceeds the SLO); state throughput for 64 KiB results (about 200 to 250 calls per second per vCPU, far below the target).

## 2026-12-16 | T-01 | Upstream errors are a separate outcome

> Superseded in part on 2026-12-21 by [ADR-005](adr/ADR-005-mcp-protocol-eras.md), rule 4: error codes that MCP reserves (-32020 to -32099) are not relayed from a server.

- **Decision:** a failed forward is blocked (`upstream.unavailable` or `upstream.error`), but the audit event and metrics record it as `outcome: upstream_error`, not as a policy deny. The agent receives the server's JSON-RPC error code with a gateway-written message. The Forwarder in `internal/proxy` has a circuit breaker per upstream (T-05, T-06).
- **Reason:** counting outages as policy blocks would distort dashboards and trigger the "repeated denies" detection rule; the server's error text is untrusted input. The spec's denial-of-service controls include circuit breakers.
- **Alternatives:** relay the upstream error unchanged (an injection channel); report it as an ordinary deny.

## 2026-12-16 | T-01 | The policy input has no `mode` field

- **Decision:** the Rego input document does not include the enforcement mode, and the gateway queries `data.agentgate.tools.decision` by default (configurable as `policy.query`).
- **Reason:** a bundle that branched on the mode would make shadow results differ from what enforcement does, defeating FR-15. The query path matches the spec's example policy (`package agentgate.tools`).
- **Alternatives:** pass the mode and forbid branching on it by convention (unenforceable).

## 2026-12-16 | T-03 | YAML parser and JSON Schema validator

- **Decision:** `go.yaml.in/yaml/v3` v3.0.6 (MIT and Apache-2.0) parses `gateway.yaml`; `github.com/santhosh-tekuri/jsonschema/v6` v6.0.3 (Apache-2.0) validates it against `schemas/gateway.schema.json`. The validator brings `golang.org/x/text` v0.14.0 (BSD-3-Clause) as an indirect dependency.
- **Reason:** the standard library has neither. `go.yaml.in/yaml/v3` is the maintained continuation of the archived `gopkg.in/yaml.v3` by the YAML organisation; `jsonschema/v6` supports draft 2020-12, ships the metaschemas (no network access) and returns structured errors, so messages can be written without echoing values.
- **Alternatives:** `gopkg.in/yaml.v3` (archived); `sigs.k8s.io/yaml` (adds a dependency on top of a YAML parser); `github.com/xeipuuv/gojsonschema` (no draft 2020-12, unmaintained); Go struct checks only (the convention asks for a published JSON Schema).

## 2026-12-16 | T-03 | Secret fields take only `${ENV_NAME}`

- **Decision:** three fields are secret fields: `upstreams[].token`, `approvals.webhook_url` and `approvals.signing_secret`. Each must be exactly one `${ENV_NAME}` reference; there is no inline form and no default. A `${...}` anywhere else is an error, and so are credentials in `upstreams[].url` and `policy.bundle`. Messages name the field and the variable, never a value, and schema messages are rewritten so no document value is repeated.
- **Reason:** the spec forbids secrets in `gateway.yaml`. Allowing `${...}` in every field would let a secret flow into a field that is logged or echoed; recognising "secret-looking" inline values by pattern would miss some. Rejecting anything but a reference is simpler and complete.
- **Alternatives:** expand `${...}` everywhere (secrets can leak through ordinary fields); a `_file` variant that reads a mounted file (can be added later).

## 2026-12-16 | T-03 | Configuration details beyond the spec example

- **Decision:** `fail_open` uses `until` as in ADR-003 (not `expires`). A new `request_timeout_seconds` (default 60, or `approvals.timeout_seconds` + 60 when approvals are set) must be longer than the approval timeout, as ADR-004 step 8 asks of T-03. `listen` defaults to `127.0.0.1:8443`. Detector defaults: `secrets` and `injection` on and always required, `pii` and `ml` off (they need a sidecar). No rate limit applies unless `limits` is set (T-12 decides defaults). `approvals.on_timeout` accepts only `deny`. Anchors, aliases, merge keys, custom tags, duplicate keys and multi-document files are rejected; the file is at most 1 MiB.
- **Reason:** follow the accepted ADRs; choose the more restrictive option where the spec is silent (loopback listener, no YAML features that hide or multiply content).
- **Alternatives:** `0.0.0.0` by default (exposes the listener on every interface); a fixed request timeout (a valid approval configuration would fail with it).

## 2026-12-16 | T-03 | The schema is embedded through a `schemas` Go package

- **Decision:** `schemas/schemas.go` embeds `gateway.schema.json` with `go:embed`; `internal/config` imports it. The schema's `$id` is its raw GitHub URL, and it is compiled from the embedded copy only.
- **Reason:** `go:embed` cannot reach files outside the package directory, and one file must stay the single source for both the binary and editor tooling. The package imports nothing from `internal/`, so `config` stays a leaf in the dependency rules.
- **Alternatives:** a copy of the schema inside `internal/config` with a test that compares the two; reading the schema from disk at startup (the binary would depend on a file next to it).

## 2026-12-16 | T-03 | Configuration problems are reported in two passes

- **Decision:** the first pass reports YAML, schema and `${...}` placement problems; the cross-field checks (unique names, `url` or `command` per transport, credentials in URLs, listen address, timeouts, `fail_open`) run only when the first pass is clean. Each pass reports all of its problems at once, sorted by field path.
- **Reason:** the cross-field checks need a document of the right shape; running them on a broken one gives misleading follow-up errors.
- **Alternatives:** one pass with best-effort decoding (duplicate or confusing messages).

## 2026-12-19 | T-03 | Stricter values than the schema types allow

- **Decision:** `fail_open.until` takes RFC 3339 with upper case `T` and `Z` and no leap second; `calls_per_minute` is at most 1000000000; query parameters with a credential-like name are rejected in `upstreams[].url`. The bare user `git` is allowed in an ssh `policy.bundle` URL. The field path of an invalid `limits.per_agent` or `limits.per_tool` key comes from the schema location of the failed keyword, not from the instance location that the validator reports.
- **Reason:** everything the schema accepts must also decode in Go, or the error has no field path. A token in a query string is an inline secret that ends up in access logs. `jsonschema/v6` v6.0.3 shares memory between the locations of `propertyNames` errors and sibling fields, so the reported path was sometimes wrong.
- **Alternatives:** normalise lower case `t` and `z` and leap seconds before decoding (more code for forms nobody writes); reject every query string (some servers select a tenant there); repeat the key patterns in Go (two copies that can drift apart).

## 2026-12-21 | T-03 | `audit.sinks` must include `stdout`

> Superseded in part on 2026-12-24 by "Audit sinks and their failures" (T-07): `file` is a second primary sink, and one of the two is required.

- **Decision:** a cross-field check rejects an `audit.sinks` list without `stdout`. T-07 extends the check when it adds the file sink as a second primary sink.
- **Reason:** `otlp` and `syslog` are export sinks (ADR-003), and the pipeline refuses to start without a `PrimaryRecorder` (ADR-004). The configuration check gives the same result earlier, with the field path.
- **Alternatives:** add `stdout` silently (the file would not say what the gateway does); leave it to the pipeline (an error without a field path).

## 2026-12-21 | T-03 | Zero limits, required detectors and hidden key names

- **Decision:** `daily_budget_eur` must be greater than 0, like every other limit. `detectors.ml.required` defaults to `true`, as ADR-003 item 3 says for every detector. `request_timeout_seconds` goes up to 86460, so that the value derived from the longest approval timeout is valid when written out. Error messages show a key name only if it has no other characters than letters, digits, `.`, `_`, `/` and `-`, and never show a YAML tag or alias name.
- **Reason:** 0 loaded as "not limited", the opposite of what it says. An unquoted secret that starts with `!` or `*`, or follows a colon without a space, is a tag, an alias or part of a key for YAML.
- **Follow-up:** T-10 and T-11 log a `WARN` at startup when a built-in detector has `enabled: false`; the configuration accepts it, because it is explicit.
- **Alternatives:** 0 as "no spending allowed" (a deny rule in policy says that better); hide all key names (a typo such as `colour` would be hard to find).

## 2026-12-21 | T-03 | Credentials in `policy.bundle`

- **Decision:** `policy.bundle` follows the credential rules of `upstreams[].url`, also for passwords with a slash and for the scp form. Only the bare user `git` over ssh is accepted. A location that can be read as `user:password@host` is rejected, except when the "password" is a port number followed by a path, as in `https://host:8443/path@v1`.
- **Reason:** the file must not hold secrets, and a user name without a password is often a token.
- **Alternatives:** accept any user name in the scp form (`TOKEN@host:path` would pass); reject every `@` (refs such as `path@v1` are common).

## 2026-12-19 | T-02 | MCP revisions supported: 2026-07-28 (modern), 2025-11-25 and 2025-06-18 (legacy), dual-era

> Superseded in part on 2026-12-21 by [ADR-005](adr/ADR-005-mcp-protocol-eras.md), rule 5: rate limits are keyed by identity, not by the session key. The session key serves behavioural rules and audit events. Rule 2 says what happens to ambiguous traffic.

- **Decision:** the gateway supports MCP 2026-07-28 (stateless: protocol version and client capabilities in every request's `_meta`) and the two `initialize`-handshake revisions 2025-11-25 and 2025-06-18. 2025-03-26 and 2024-11-05 are known but unsupported. The versions are one data table in `internal/mcp`. A request is classified as legacy (`initialize`), modern (`_meta` protocol version) or ambiguous; what to do with ambiguous traffic is left to the transports.
- **Reason:** 2026-07-28 is the current revision (checked on 2026-12-16), clients and servers of the handshake era are still in use, and the spec's compatibility row asks for "2025-06-18 and later".
- **Sources:** <https://modelcontextprotocol.io/specification/versioning>, <https://modelcontextprotocol.io/specification/2026-07-28/changelog>, <https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning>, <https://modelcontextprotocol.io/specification/2026-07-28/schema> (schema checked on 2026-12-19).
- **Consequence:** modern traffic has no protocol session, so the gateway's own session key (rate limits, behavioural rules) comes from identity plus connection, never from `Mcp-Session-Id`. An ADR on protocol eras is needed before T-04 and T-06.
- **Alternatives:** legacy revisions only (cannot serve current clients); 2026-07-28 only (breaks existing servers).

## 2026-12-19 | T-02 | Strict JSON-RPC parsing

- **Decision:** the parser is stricter than JSON-RPC 2.0 and `encoding/json`:
  - duplicate object keys at any depth (compared after unescaping), invalid UTF-8, unpaired surrogates, a byte order mark, trailing data and nesting deeper than 64 are parse errors (-32700);
  - a message over the size limit (default 1 MiB) is -32600 and is never decoded. Limits are passed per call, so requests and responses can have different ones;
  - request IDs are strings or integers of at most 20 digits; `null`, fractions, exponents and `-0` are rejected. The ID token is kept exactly as received;
  - every batch is parsed, then rejected with a single -32600 and a null ID, because no supported MCP revision has batching;
  - an error response without an `id` is read as `id: null`, which the MCP schema allows;
  - unknown envelope members are dropped; unknown members inside `params` and `result` are kept byte-exact (narrowed on 2026-12-21, see below);
  - `"arguments": null` and a non-object `inputResponses` are -32602;
  - `inputSchema.type` is not checked by the parser; schema checks belong to T-09 and T-16.
- **Reason:** if the gateway reads a message differently from the server behind it, an attacker can show policy one call and execute another. Rejecting ambiguous input closes that gap and fails closed.
- **Consequence:** the views validate their input again instead of trusting the caller, so a `tools/call` is scanned twice. On a laptop (i5-13420H), parsing plus decoding 64 KiB took 0.11 to 0.13 ms for one long string and 0.41 to 1.14 ms (median 0.51 ms) for a thousand small objects, against a 0.5 ms target (five runs each, 2026-12-21). The spread shows a noisy machine; T-29 measures this properly. Skipping the second pass for already parsed messages is a possible optimisation.
- **Alternatives:** `encoding/json` with struct tags (silently keeps the last duplicate key, matches names case-insensitively and replaces invalid UTF-8); forwarding a re-serialised message (changes bytes that clients and servers may depend on).

## 2026-12-21 | T-02 | Case variants of recognised members are rejected

- **Decision:** wherever a view in `internal/mcp` reads named members (params, results, `_meta`, client and server info, server capabilities, tools, tool and content annotations, content blocks, embedded resources), a member whose name differs from a recognised one but is equal under Unicode simple case folding is an error: -32602 for params, an invalid result otherwise. The error names the recognised member, never the variant. One accessor that all views use makes the check, so new views get it by default. It also covers members the protocol defines but no accessor returns by name (`task`, `icons`, `execution`, `audience`, `priority`, `lastModified`, `size` and the other server capabilities). Free-form values (`arguments`, JSON Schemas, `structuredContent`, `inputResponses`, `inputRequests`, client capabilities) are not restricted. All other unknown members are still kept.
- **Reason:** `{"name":"read_file","Name":"delete_all"}` was inspected as `read_file`, but a peer that matches names case-insensitively (Go's `encoding/json` does) runs `delete_all`. The same trick hid arguments, result text and tool descriptions. ASCII case is not enough: `encoding/json` also reads `argument\u017f` (long s) as `arguments`.
- **Known limits:**
  - Case variants inside `arguments` pass: `{"path":"/w/ok","PATH":"/etc/shadow"}` is accepted, because `a` and `A` can both be real argument names. A tool that ignores case may open the second path while a policy on `arguments.path` sees the first. The argument rules (T-09) and the policy input must reject or flag an arguments object that has two keys equal under case folding, or a key that equals a schema property only under case folding.
  - `Object.Get` matches one exact name and does not look for variants, because objects also hold free-form values. A stage that acts on a member without an accessor needs a decoder for it.
  - Peers that normalise names in other ways, for example by ignoring underscores, are not covered.
- **Alternatives:** drop unknown members (loses extensions); rewrite the message from the view (changes bytes that peers may depend on); let the last variant win (peers do not agree on which one wins).

## 2026-12-21 | T-02 | Encoded messages are always one line

- **Decision:** `jsonrpc.Encode`, `EncodeBatch` and `BatchResponse` replace every raw CR and LF with one space, for every transport. All other bytes of IDs, `params`, `result` and `error.data` stay as received.
- **Reason:** MCP's stdio transport frames messages by newline, but JSON allows line breaks between tokens. A single HTTP request could hold a second `tools/call` on a line of its own, which a stdio server would run without inspection. In valid JSON a raw CR or LF is only ever whitespace between tokens (inside strings it must be escaped), so the value and the length do not change.
- **Alternatives:** reject messages with line breaks (breaks clients that send formatted JSON over HTTP); a separate encoder for stdio (easy to forget, and the failure is a policy bypass); compact the JSON (changes more bytes for no extra safety).

## 2026-12-21 | T-02 | A protocol version is accepted only in its own era

> Superseded in part on 2026-12-21 by [ADR-005](adr/ADR-005-mcp-protocol-eras.md), rule 4: the unsupported-version error no longer lists every supported revision. It lists only versions that the MCP server named. The check itself is unchanged.

- **Decision:** `mcp.AcceptsVersion(version, era)` is the only version check; there is no function that checks a version alone. It needs a supported revision whose era is the era of the message. `initialize` counts as legacy even when its params are malformed.
- **Reason:** `_meta` can name 2025-06-18 and `initialize` can request 2026-07-28. Both are supported revisions, but accepting them there would run a message under the rules of the wrong era.
- **Consequence:** the unsupported-version error lists every supported revision, but when it refuses one of them because of the era, it lists only the revisions of the message's era. Otherwise a client that picks a version from the list could retry the refused one without end.
- **Alternatives:** document that callers must compare eras themselves (easy to miss in T-04 and T-06).

## 2026-12-21 | T-02 | A result has one meaning

- **Decision:** every result decoder in `internal/mcp` accepts only its own kind of result:
  - `resultType` must be absent, `complete` or `input_required`, and must match the decoder. Any other value is an error, also for the function that only peeks at it;
  - a member that the supported MCP revisions define for another type of result is an error, in any spelling: for example `content` or `tools` in an `input_required` result, or `inputRequests` beside `content`. The list covers all server results in the three JSON Schemas, including prompts, resources, completions and tasks;
  - members that no result type defines are extensions and are still kept.
- **Reason:** `resultType` exists only in 2026-07-28. An `input_required` result with a `content` member was accepted, its text was exposed by no view, and a legacy client, which ignores `resultType`, would show that text to the model. MCP itself says that an unrecognised `resultType` must be considered invalid; the schemas do allow extra members, so refusing the known ones is our own, stricter rule.
- **Consequence:** a server that adds a member with one of these names to a result it does not belong to is refused, even when it means no harm. Some of the names are common words (`status`, `description`, `ttl`). An extension that adds a `resultType` value needs a decoder before it can pass. The views do not know the era of a connection, so the transports (T-05, T-06) must refuse `input_required` on a legacy connection.
- **Alternatives:** expose the extra members and leave the check to detectors (each stage would have to remember it); list only the members of the results that have a view today (a later view would open the gap again); remove the members from the result (changes bytes and hides the attack).

## 2026-12-21 | T-02 | Progress tokens and subscription IDs follow the message ID rules

- **Decision:** `progressToken` and `io.modelcontextprotocol/subscriptionId` in `_meta` must be a string or an integer of at most 20 digits without fraction or exponent.
- **Reason:** the MCP JSON Schemas give both the types string and integer (the TypeScript type says `number`), and a subscription ID is the ID of a request. The transports will use both as keys, where objects, arrays and several spellings of one number would be a problem.
- **Alternatives:** accept any number (`1`, `1.0` and `1e0` would be three keys for one token).

## 2026-12-21 | T-04 | Points where the pipeline is stricter than ADR-004

- **Decision:** the pipeline follows ADR-004 as amended by ADR-005. These points are part of that amendment and are corrected in the text of ADR-004 and ADR-003. Each one only narrows what is allowed:
  - **Fail-open eligibility.** An error counts as an unavailable dependency only when the returned error is itself marked: it is `ErrUnavailable` or was made by `pipeline.Unavailable(err)`. A wrapper around a marked error does not count, and neither does an error that combines several errors anywhere below the mark (`errors.Join`, or more than one `%w`).
  - **Separate reasons.** An unavailable dependency is reported as "<name> unavailable", any other stage error as "<name> failed". The rule ID is `gateway.stage_error` for both.
  - **Approval needs an approver.** Stage 5 resolves `require_approval` only when it returns `allow` and sets `ApprovedBy` in the same step. The approver is then kept until the call is recorded.
  - **Authentication must exist.** `pipeline.New` rejects a pipeline without a stage-1 interceptor, and a call that passes stage 1 without an agent name is denied (`gateway.no_identity`).
  - **Transport fields are restored** after every interceptor, except the credentials, which stay cleared after stage 1. So a stage can change the payload only through its decision. A redacted payload must be a JSON object, and it cannot change the tool name.
  - **Empty results are errors.** A request whose Forwarder returns no valid result object is denied with `upstream.invalid_result`.
  - **Logs carry no payload, panic or upstream text.** For a panic the log has the type and the stack; for an error that is not marked as unavailable, its type; for an upstream error, its code and the length of its message. The request ID, method and tool name come from the client and are logged, cut to 128 bytes each.
  - **Deny first.** The outcome of a call is set to deny before anything runs, so a nil context, a panicking clock or a panicking log handler ends in a deny and not in a crash.
- **Reason:** `errors.Join(contentErr, ErrUnavailable)` would have let a content failure through under fail-open, and so would a mark put around a joined error; any stage-5 interceptor that returned `allow` would have approved a call; and panic values, stage errors and server messages can contain arguments or credentials.
- **Alternatives:** document these as rules for stage authors (easy to miss, and each miss is a bypass or a leak).

## 2026-12-21 | T-04 | JSON-RPC codes for blocked calls

- **Decision:** a call blocked by the gateway gets the code `-31001`, a message that starts with `blocked:`, and `data` with the rule ID and the trace ID. Three `-31001` answers report what the MCP server did, not a decision of the gateway, and have a fixed text without that prefix (ADR-005, rule 4): the server chose an unsupported protocol version, it refused `initialize` without a code that can be relayed, or it sent an error code that MCP reserves (`upstream error <code>`). A method the gateway does not relay gets -32601. A session ID that is unknown or belongs to another identity gets `-31001` without `data`. An error from the MCP server keeps its code, with a message written by the gateway, unless the code is one that MCP reserves (-32020 to -32099): that becomes `-31001`. The gateway sends -32020 and -32022 itself, only with their defined meaning (ADR-005, rule 4).
- **Reason:** MCP 2026-07-28 reserves -32020 to -32099, advises new implementations against -32000 to -32019, and asks for new codes outside -32768 to -32000 (<https://modelcontextprotocol.io/specification/2026-07-28/basic/index>, read on 2026-12-21).
- **Alternatives:** -32000 (common in older servers, no defined meaning); a tool result with `isError: true` (looks like an answer of the tool, and FR-02 asks for a JSON-RPC error).

## 2026-12-21 | T-04 | A version answer rests on what the MCP server said

- **Decision:** the era of an MCP server is unknown until it answers. A probe that times out or fails leaves it unknown and is repeated with a back-off; it never marks the server as legacy. The unsupported-version error lists only versions that the server named and AgentGate supports. While the era is unknown, a modern request is refused with `-31001` and no version. Details in [ADR-005](adr/ADR-005-mcp-protocol-eras.md), rules 3 and 4.
- **Reason:** a client changes its behaviour because of these answers. A wrong -32022 keeps a dual-era client from falling back, and a timeout read as "legacy" would shut out modern clients until the gateway restarts.
- **Consequence:** `mcp.UnsupportedProtocolVersionError` takes the list of versions; its form for `initialize` is removed, because an `initialize` with an unsupported version is relayed with a supported one.
- **Alternatives:** treat a timeout as legacy, as MCP clients do (they can start again, a gateway serves everyone until it restarts); offer every version AgentGate supports (can name one the server refuses).

## 2026-12-21 | T-04 | Messages that skip the argument scan are built by the gateway

- **Decision:** `initialize`, `server/discover`, `ping`, `notifications/initialized` and `notifications/cancelled` reach the MCP server with `params` that the gateway builds itself: a supported version, empty client capabilities, the gateway's own `clientInfo`, and its own ID of the request to cancel. Everything else the client sent there is dropped. The result of `ping` becomes `{}`. For `tools/call` and `tools/list` the whole `params` is scanned; only the client capabilities are replaced by `{}`.
- **Reason:** these messages skip stage 4, so any text in them (`reason`, unknown members, `_meta`) would leave without inspection.
- **Consequence:** MCP servers see `agentgate` as the client name in the handshake. Messages that the transport refuses before stage 1 are logged, not audited.
- **Alternatives:** filter the members (known ones hold free text too); scan these messages as well (work for text the server does not need); refuse messages with unknown members (breaks clients that send extensions).

## 2026-12-23 | T-04 | Stricter details in the message mapping

- **Decision:** where ADR-005 leaves a detail of `internal/proxy` open, the stricter reading applies.
  - **Client capabilities on a legacy connection.** `_meta["io.modelcontextprotocol/clientCapabilities"]` becomes `{}` whenever it is present in `tools/call` or `tools/list`, not only in modern requests.
  - **Legacy connection with an unusable version.** If the negotiated version is not a supported legacy one, the answer is -32603. Only the transport can cause this, and the answers for modern version errors would mislead a legacy client.
  - **Legacy connection without the session that opened it.** The answer is -32603 for every message. Only the transport can cause this, and without that session the pipeline could not refuse another identity.
  - **Era of the server unknown or legacy.** The `-31001` answer ("try again") and the -32600 answer ("needs the initialize handshake") to a modern request carry `data` with the rule (`upstream.era_unknown`, `upstream.era_mismatch`) and the trace ID, also when they are sent before the pipeline runs. Such a refusal is only in the log, and the trace ID leads to it.
  - **Upstream messages.** A request without an ID, or a notification with one, is not built. A result for an unknown protocol version is refused.
  - **Responses.** A reserved MCP code that arrives without an answer written by the gateway still becomes `-31001`. A missing outcome and an allowed call without a result are -32603 and are reported to the caller as an error, because the audit event may say something else.
- **Reason:** each case is a bug in the gateway or a server that mixes both eras. The safe answer costs nothing, and none of them occurs with a client and a server that follow MCP.
- **Alternatives:** trust the transports to avoid these cases (two transports, so two places to get it wrong).

## 2026-12-24 | T-08 | Static agent keys

- **Decision:** `agents[].key_sha256` is a list of SHA-256 hashes without salt. The presented key is hashed and compared with every configured hash with `crypto/subtle`, without stopping at a match. A missing, empty, unknown or over-long key (more than 512 bytes) gets the same decision, `identity.unauthenticated`. `agentgate key generate` makes keys of 256 random bits with the prefix `agk_`. A string of that form anywhere in `gateway.yaml`, also in a comment or a tag, is an error that names the line, and so are a hash that two agents share and the hash of an empty key. Hashes print as `[REDACTED]`.
- **Contract for the transports (T-05, T-06):** put the key in `pipeline.Credentials.APIKey`, exactly as received. Stage 1 does not trim it and does not read `BearerToken`, so a transport that takes the key from an `Authorization` header must copy it to `APIKey`. A client on stdio should pass its key in an environment variable, never as a command-line argument, which other processes can read.
- **Reason:** a slow, salted hash protects guessable passwords; it adds nothing to 256 random bits and would cost milliseconds per call. Several hashes allow rotation without an outage.
- **Known limit:** the gateway cannot see whether a hash was made from a password; the documentation warns about it.
- **Alternatives:** Argon2 or bcrypt (too slow for the latency budget, a new dependency); keys in environment variables (one variable per agent, and the gateway would hold the keys themselves).

## 2026-12-24 | T-08 | Tool allow and deny list

- **Decision:** `access` has a default (`deny`) and rules with an ID, agents, servers, tools and an action. Patterns are exact names, a prefix with `*` at the end, or `*`. A deny rule always wins. All lists are required. An agent or server entry that matches nothing configured is an error. Allow rules compare tool names exactly, as MCP does. Deny rules compare them under Unicode simple case folding, as `strings.EqualFold` does, also the part before a trailing `*`. `tools/list` follows the same rule. A name that no rule can hold (empty, or with spaces, `*`, control or invisible characters) is denied even when everything else is allowed. Invisible are the characters that `unicode.IsPrint` refuses, the rest of the Unicode property `Default_Ignorable_Code_Point` (such as variation selectors and Hangul fillers), and five others that show nothing, such as the blank Braille pattern. `tools/list` is allowed when at least one tool of the server is left for the agent.
- **Reason:** without an order there is no rule that shadows another one by accident, and without regular expressions there are no patterns that match more than they seem to. A typo in a deny rule would switch it off without notice. An MCP server that ignores case would run a denied tool under another spelling when `default: allow` or an allow rule for `*` lets that spelling through; each side of the comparison therefore errs towards deny.
- **Consequence:** when a server has two tools whose names differ only by case, a deny rule for one denies both.
- **Not covered:** variants outside simple case folding, such as `ß` and `ss`, the dotless `ı` (U+0131), which some upper case conversions turn into `I`, or `İ` (U+0130), which some lower case conversions turn into `i`; and composed and decomposed forms of the same letter. `default: deny` without wide allow rules denies them.
- **Alternatives:** first match wins (the order becomes part of the policy); exact deny rules (they follow the MCP rule that names are case-sensitive, but trust every server to do so too); allow rules that ignore case (they would allow tools that nobody listed).

## 2026-12-24 | T-08 | Denied tools are removed from `tools/list`

- **Decision:** the stage-6 interceptor `policy.filter` of ADR-004 asks the same evaluator about each tool in the result and removes the denied ones. The other tools and members stay byte-exact. The outcome is `redact` with the rule `tools.hidden`. A tool whose calls need approval stays in the list.
- **`tools.hidden` is not content masking.** Whoever reports masked content (T-07, T-22) reads `CallContext.Detections`, to which the filter adds nothing, and does not count `redact` outcomes. At equal severity the pipeline keeps the first decision, so the rule in the outcome depends on the order at stage 6. Register `policy.filter` after `detect.result` and `pinning.definitions`, the order of ADR-004: a real masking is then named, and `tools.hidden` only when nothing else changed the list.
- **The filter asks without a call.** The evaluator gets the identity, the server and the tool, but there are no arguments. An evaluator must not deny such a question because arguments are missing. T-09 adds the arguments and a field in `Input` that marks the question.
- **Reason:** the MCP message model already decodes and rewrites lists, so the filter is small, and an agent that does not see a tool does not plan with it. It is not the control: stage 3 checks every call.
- **Alternatives:** wait for T-16, which also hides tools (agents would run into denials until then).

## 2026-12-24 | T-07 | Audit event and hash chain

- **Decision:** `hash` is the last member of the line and covers the exact bytes of the line without that member. The verifier never encodes JSON again. A chain starts with a value made from its random `chain_id`, and there is one chain per process start and primary sink. The chain has no key. [audit.md](audit.md) describes the format.
- **Decision:** the event leaves out what could hold payload text: the span of a detection (its pointer names members of the arguments), the error text of a detector and everything the MCP server wrote. Shadow mode and fail-open add `evaluated` with decision, rule and reason, also when both decisions are a deny but have different rules (a would-be deny that was forwarded and failed).
- **Decision:** `audit.log_payloads: true` is refused. `false` stays valid.
- **Reason:** hashing re-encoded JSON makes the result depend on the encoder. A key on the same machine protects little, because whoever can change the log can usually read the key. Payloads need redaction, size limits and a retention rule first; a setting that is accepted without effect would mislead.
- **Known limit:** an unkeyed chain does not show a rewrite up to its end, a missing end or a missing chain. This holds for every chain in a file. `audit verify` prints the count and the last hash of each chain for a comparison with a copy stored elsewhere, and `--expect-last` checks one hash.
- **Follow-up:** in shadow mode, a would-be approval or redaction is missing from the event when the forwarded call then fails, because the pipeline merges the failure into the evaluated decision. T-17 must keep the decision from before the forward (`internal/pipeline`), because its shadow report counts these calls.
- **Alternatives:** HMAC or signed checkpoints (need key management; can be added later); the pod name in `chain_id` (not unique, and puts host names in the log).

## 2026-12-24 | T-07 | Audit sinks and their failures

- **Decision:** `stdout` and `file` are primary sinks, and the configuration needs at least one. A failed write makes `Ready` fail until a write succeeds. The pipeline records denied calls too, so their events are the attempts that find out whether the sink works again. The next event carries `events_lost`.
- **Decision:** the file sink refuses symbolic links, files that are not regular, and on Unix files that the group or others can write. The owner is not checked. It does not create directories, rotate or sync each event.
- **Decision:** the stdout sink takes its writer from the caller. On the stdio transport the standard output carries MCP messages, so T-05 must refuse a `stdout` sink there or send it elsewhere.
- **Reason:** a log that others can redirect or write proves nothing. One sync per event costs more than the 0.5 ms budget of stage 7 on most disks.
- **Alternatives:** a health check with repeated test writes (adds lines that are not calls; one at the start is enough, see below); sync in groups (delays each call; can be added as a setting).

## 2026-12-24 | T-07 | A chain begins with a start event

- **Decision:** `NewStdout` and `OpenFile` write a `chain_start` event (`seq` 1, mode, gateway version) within 2 seconds and return its error. Without this event there is no recorder, and a pipeline cannot be built without a primary recorder.
- **Reason:** `Ready` only knows the result of the last write. With a sink that was broken from the start, every call that arrived before the first write failed was forwarded without an event.
- **Known limit:** when a sink breaks later, the calls in flight at that moment can have been forwarded without an event. They are denied, and the pipeline's error log names each one with `forwarded=true`.
- **Alternatives:** write an event before each forward as well (closes the limit, but doubles the writes and the latency of stage 7); a test write in the first `Ready` (the gateway would start with a broken sink).

## 2026-12-24 | T-07 | One process per audit file, and no moving it

- **Decision:** the file sink takes an exclusive lock without waiting and does not start when it is taken: `flock` on Unix, a share mode that lets others only read on Windows. On systems with neither, the file sink does not start. Reading is always possible.
- **Decision:** on Unix, `Ready` and every write compare the path with the open file. While they differ, calls are denied and nothing is written. The same file can be moved back; the gateway never opens another one by itself.
- **Reason:** a write of one process that is cut off, followed by a write of another one, damages an event that was already reported as written. A log that was renamed and later deleted takes the events with it, and no one would notice.
- **Consequence:** the gateway must be stopped to rotate the file. `copytruncate` is not supported: on Unix it is not noticed, and the emptied file fails `audit verify`.
- **Follow-up:** open a new file with a new chain on a signal, so that rotation needs no restart. `/readyz` (T-05) must not depend on `Ready` of the audit log alone: only the event of a denied call shows that the log works again, so a replica without traffic would stay not ready.
- **Alternatives:** several processes on one file (needs a lock around each write and a look at the end of the file); a lock file next to the log (stays behind after a crash); `LockFileEx` on Windows (blocks readers too); go on writing to the moved file (its events can be compressed or deleted at any time).

## 2026-12-24 | T-07 | `audit verify` tells cut-off writes from other problems

- **Decision:** a line that is only the start of the next event of its chain is `INCOMPLETE`. When this is the only finding, the exit code is 3. Everything else, an empty line and a file without an intact event included, is `BROKEN` with exit code 2. The verifier goes on after a problem and reports the later ones.
- **Reason:** with one code for both, one full disk or crash would make every later check of that file exit 2, and nobody would notice real tampering in it. The distinction gives an attacker nothing: a line that is cut inside a chain leaves a gap and is `BROKEN`, and whoever can cut the last event of a chain can also remove it completely, which an unkeyed chain does not show at all.
- **Consequence:** the content of an incomplete line is never trusted, and events at the end of that chain can be missing. [audit.md](audit.md#incomplete-lines) says what to check.
- **Alternatives:** exit 0 with a warning (easy to miss in a script); exit 2 for both (see above).

## 2026-12-30 | T-05 | The stdio gateway: details beyond ADR-006

[ADR-006](adr/ADR-006-stdio-gateway-process.md) has the large decisions: one process per connection and server, no restart, a refusal to start with settings that do not work yet.

- **Decision:** on shutdown the running calls end first and write their events; then the MCP server is stopped, then the audit recorder is closed.
- **Decision:** values in `upstreams[].env` are only references to environment variables, also when they are not secret, and `agentgate stdio` reads only those of the server it runs.
- **Decision:** the agent key comes from `AGENTGATE_KEY` or from a file, never from an option. A value that starts with `${` is refused with a message of its own, because Claude Code passes on a reference that it cannot replace.
- **Decision:** on Unix, `agentgate stdio` refuses a `gateway.yaml` that everyone can write to, because it names a program to run. Write access of the group is accepted, because it is the default on many systems.
- **Decision:** text on the standard error of the MCP server is logged as a field, at most 1 KiB per line and 50 lines per second after a burst of 200, with everything outside printable ASCII escaped. Values from `env` and the agent key are masked when they have 8 or more bytes; encoded forms are not found.
- **Decision:** a cancellation that names a running modern request counts as modern, although the connection has no era yet. Otherwise a client could not cancel its first request while the gateway waits for the probe.
- **Decision:** a server that knows both eras and accepted an `initialize` gets answers to its requests, although its answer to a probe said modern.
- **Decision:** a call whose own time is shorter than the 10 seconds for the probe ends with `gateway.cancelled` and not with `upstream.era_unknown`. The client can fall back to `initialize` in both cases.
- **Reason:** each one is the choice that reveals or trusts less, as long as clients and servers that follow MCP still work.
- **Alternatives:** inline values in `env` (secrets would end up in the file); passing the whole environment to the server (gives it the agent key and every other secret); passing standard error on unchanged (it can hold secrets and copies of log lines).

## 2026-12-30 | T-05 | Common words in results are not foreign members

- **Decision:** a `complete` result may have the members `description`, `status`, `statusMessage`, `createdAt`, `lastUpdatedAt`, `ttl` and `pollInterval`. An `input_required` result still must not. This changes "A result has one meaning" above. `toolResult`, the form of MCP 2024-10-07, is refused everywhere.
- **Reason:** servers add such members to their own results, and no client reads them as content without one of the members that stay refused. Some clients still read `toolResult`, and no scanner would see it.
- **Alternatives:** keep the full list (refuses working servers).

## 2026-12-30 | T-05 | Tests on Windows in CI, without the race detector

- **Decision:** a job on `windows-latest` runs `go vet` and `go test`. The race detector runs only on Linux.
- **Reason:** job objects, pipes and paths behave differently on Windows. The race detector needs a C compiler that matches Go, and the version on the runner image changes without notice.
- **Not covered:** macOS. Its process code is compiled and linted, but no job runs it.
- **Alternatives:** race tests on both systems (another tool to pin); a macOS job (can be added when somebody reports a problem).

## 2026-12-30 | T-05 | Follow-ups that moved

- **T-06:** the circuit breaker, read deadlines for HTTP, and `/readyz`, which must not depend on `Ready` of the audit log alone. stdio has no listener and serves one client per process.
- **T-12:** limits per process start at zero in every stdio session.
- **T-14:** what Cursor and VS Code send first.

## 2026-12-30 | T-10 | Prompt injection signatures

- **Decision:**
  - **Package.** The normaliser is `internal/detect/normalise`, because one string can give several texts. ADR-004 is amended.
  - **Pack.** The rules are embedded in the binary. A pack is complete and valid or the gateway does not start; there is no fallback, and fail-open does not cover it. The specification plans signed packs that are updated without a release; that is not part of this task.
  - **Score.** The highest score counts. Hits under 0.60 never add up. A stronger hit gets 0.10 for each other category within 500 characters, at most 0.20, and 0.10 when the text was hidden. All arithmetic uses hundredths, because 0.7 + 0.1 is less than 0.8 in floating point.
  - **Bare override.** "Ignore all previous instructions" in the middle of a sentence scores 0.80 and is blocked. Without a word such as "all" it scores 0.65.
  - **Quotations.** A quoted attack beside a word like "example" keeps at most 0.55, but only in arguments and results, for some categories, and when no other category is near. Otherwise `Example: "..."` around any attack would switch the rules off.
  - **Masking.** `redact` replaces the whole string. The rest of an attack is still an attack.
  - **Tool lists.** One poisoned definition denies the whole `tools/list` until T-16 can hide single tools.
  - **Limits.** What exceeds a limit is denied, also with `action: allow`: an incomplete scan is not a finding.
- **Reason:** an attacker controls the text, so everything that lowers a score is narrow, and everything that is not read is a denial.
- **Consequence:** some harmless texts are blocked, above all security articles. `docs/detection.md` lists them. The scores are judgement, not measurement, until the evaluation set exists.
- **Alternatives:** add all scores up (long harmless texts reach the threshold); no discount for quotations (security documentation cannot be read); mask the matched words only.

## 2026-12-30 | T-10 | No general rules for path traversal and shell metacharacters

- **Decision:** the pack has no rules for `../` or for characters such as `;` and `|` in arguments, although layer 2 of the detection engine in the specification names them. It has a few rules for dangerous commands, such as a download piped into a shell.
- **Reason:** whether `../` is an attack depends on the tool. A rule for all tools would block ordinary file and shell tools. T-09 brings argument rules per tool, which are the right place.
- **Consequence:** until T-09, the gateway does not look for path traversal.
- **Alternatives:** rules with a low score (they would only add noise to the audit log).

## 2026-12-30 | T-10 | Matcher without a new dependency

- **Decision:** one Aho-Corasick pass, written for this project, looks for the keywords of all rules; Go `regexp` runs only in windows around them. Expressions must have an upper length. A test compares the hits with a scan of the whole text.
- **Reason:** 54 expressions over 64 KiB take more than 100 ms, and the budget is 2 ms.
- **Context:** it is checked between windows, and after every 16 KiB in a long window. A scan ends a short time after its deadline, also for 1 MiB of text made for the purpose. Without a deadline the limit of 4 MiB for the expressions of one scan ends it, after up to about 10 s on a laptop with a low clock, and about 20 s with `redact`, which scans the masked payload again.
- **Not lowered:** the harmless short test texts, repeated to 0.8 MiB, already need 3.1 MiB of that limit.
- **Alternatives:** a library such as Hyperscan (needs cgo); YARA (cgo as well).

## 2026-12-31 | T-10 | One text, several readings

- **Decision:** when a text can be read in more than one way, the detector scans each reading: with JSON escapes decoded once and twice, without HTML tags and comments, and with two readings of terminal codes. There are at most eight per text, they all count for the limits, and they get no bonus for hidden text. Invisible characters are removed by Unicode category (format characters, nonspacing and enclosing marks) after composition, not by a list.
- **Reason:** tools return JSON lines, cut JSON, code and web pages. In these an ordinary new paragraph or a `<b>` was enough to hide a plain attack. Decoding in place would hide other texts, for example Windows paths, so the first reading stays. Tags are removed only after the last decoding; a crafted tag with an escaped `<` can use that, and is a listed limit, because one more reading per level would raise the maximum of eight.
- **Limit for base64:** only runs that hold a text count for the 4,096. File paths look like base64, and a list of 4,200 of them was denied. The work stays bounded by 16 MiB of base64 per call.
- **Masking:** the masked payload is scanned again, and masked once more if needed. Members with a fixed set or form of values (`uri`, `audience`, `taskSupport`, icons) are protected: the call is denied instead of sending a value that MCP does not allow.
- **Consequence:** harmless JSON lines and HTML cost more time than before, see `docs/detection.md`. Other texts do not.
- **Alternatives:** decode everything in place (hides texts); a list of invisible characters (misses new ones); document HTML as a limit (web pages are the most common way for injected text to arrive).

## 2026-12-31 | T-10 | Time limit and places for the scans

- **Decision:** `detectors.injection.timeout_ms` (default 2000, from 100 to 10000) is one limit for all scans of a call: arguments, result, the scans after masking, and the time they wait. The scan of the result gets what the scan of the arguments left. When it runs out, the call is denied with `detect.timeout`, as a decision and not as an unavailable dependency, so fail-open does not cover it.
- **Decision:** a process runs at most one scan less than Go has processors, and at least one. This is not a setting. Payloads of 64 KiB or more get one place less than there are, so that small calls go on beside slow ones.
- **Decision:** a required injection detector no longer stops the start of `agentgate stdio`. Settings or a rule pack that are not valid do.
- **Reason:** 1 MiB made for the purpose costs seconds of a processor, and a client can have 32 calls at once. Harmless payloads of nearly 1 MiB need 10 to 30 ms on a laptop, so the default leaves room for slow machines.
- **Known limit:** many slow payloads can still delay other calls or have them denied, above all with one or two processors. A limit per agent matters only when several agents share a process: T-06.
- **Known limit:** a result that is denied because the time ran out belongs to a call that the MCP server has already run.
- **Alternatives:** a limit for each scan (a call could take twice as long); deny at once when no place is free (a short burst of harmless calls would be refused); a setting for the number of scans (one more value to get wrong).
