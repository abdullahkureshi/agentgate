# ADR-003: Fail closed by default, with an explicit and logged fail-open switch

- **Status:** Accepted
- **Date:** 2026-12-16
- **Spec:** "Security of the gateway itself" (hardening requirements), "Risks, limitations and mitigations" (single point of failure), "Testing, evaluation and red-team benchmarks" (chaos tests); FR-10, FR-11, FR-12, FR-15
- **Supersedes:** -
- **Amended by:** [ADR-005](ADR-005-mcp-protocol-eras.md#amendments-to-adr-004) (what is logged, which errors count as an outage, relayed error codes)

> **Amendment note, 2026-12-21 (T-04).** Corrected in place to agree with ADR-004 as amended: the last two sentences of decision 1, the first bullet of decision 4 and "Upstream errors" in decision 6. In the failure table, the policy row now names only a missing bundle; evaluation errors are in the row for call content and policy logic.

> **Amendment note, 2026-12-24 (T-07).** Decision 3: the audit event marks an unavailable optional detector with `detections[].unavailable: true` instead of `detections[].error`, because the error text can hold call content. Decision 2 also covers the audit log: a primary sink that cannot take its first event does not open, so the gateway does not start.

## Context

A security gateway that lets traffic through when one of its checks breaks is a bypass waiting to be triggered: an attacker who can slow down the policy engine, crash a detector or fill Redis gets unchecked access. The spec therefore requires: *"if the policy engine or a required detector is unavailable, calls are denied. Fail-open is an explicit, logged setting."*

At the same time the spec lists "gateway becomes a single point of failure" as a risk, with the mitigation "documented fail-open emergency switch with alerting". Operators need a way to keep agent work going during an incident without editing code, and the switch must be impossible to leave on by accident.

Things that can fail on the data path:

| Failure | Examples |
| --- | --- |
| Configuration | Invalid `gateway.yaml`, missing secret environment variable, unreadable pin file |
| Policy | No bundle loaded |
| Required detector | Rule pack failed to load, PII sidecar down or timed out when PII is required |
| Call content or policy logic | Normaliser or decoder fails on the payload (invalid UTF-8, broken base64, nesting too deep), a value over a detector's input limit, a Rego evaluation or conflict error, an undefined policy decision |
| Optional detector | ML sidecar timeout when the ML layer is marked optional |
| Shared state | Redis unreachable (rate limits, sessions, approvals) |
| Approval | No approval channel configured, channel unreachable (Slack or Redis down), timeout, callback signature invalid |
| Gateway bug | Panic or unexpected error inside a stage |
| Audit | Primary audit sink not ready before forwarding, or cannot be written |
| Upstream | MCP server down, times out or returns malformed JSON-RPC |

## Decision

**1. Every failure on the data path results in `deny`.** Failures fall into two classes. An **unavailable dependency** (sidecar, Redis or approval channel unreachable or timed out; policy bundle, rule pack or pin file not loaded) is the only thing an interceptor returns as an error. A failure caused by the **call's content or by policy logic** (the "Call content or policy logic" row above, and a schema mismatch) is returned as a `deny` decision with a rule ID such as `policy.eval_error` or `detect.unprocessable`, never as an error ([ADR-004](ADR-004-interceptor-pipeline.md), `Run` step 5). The pipeline ([ADR-004](ADR-004-interceptor-pipeline.md)) converts any stage error, any recovered panic, an unknown or zero-value verdict, an unresolved `require_approval`, a primary audit sink that is not ready before forwarding and a failed write to the primary audit sink into a `deny` decision. The agent receives a JSON-RPC error that names the stage that failed (for example `"blocked: policy engine unavailable"`) and never the internal error text. The structured log gets the trace ID, the stage and, for an unavailable dependency, the error text; for any other error or a panic only its type (and the stack), because the text can hold arguments or credentials.

**2. Startup fails closed too.** An invalid configuration, a missing secret or a policy bundle that fails verification at startup stops the process with a non-zero exit code and a message naming the field path. `/readyz` reports not ready until configuration, policy and required rule packs are loaded, so Kubernetes sends no traffic to a gateway that cannot decide.

**3. Required versus optional detectors.** Each detector has a `required` flag in `gateway.yaml`, default `true`:

```yaml
detectors:
  pii: { enabled: true, required: true, entities: [EMAIL, IBAN, PHONE], action: redact }
  ml:  { enabled: true, required: false, timeout_ms: 40 }
```

An unavailable required detector fails the stage (deny). An unavailable optional detector is recorded on the call (`detections[].unavailable: true` in the audit event), counted in `agentgate_detector_errors_total{detector}`, and the stage continues. A detector of either kind that cannot process the call's content denies the call (`detect.unprocessable`), so crafted input cannot switch off an optional detector either. Built-in in-process detectors (normaliser, signatures, secrets) cannot be marked optional.

**4. Fail-open is an emergency switch with an expiry.** It is off by default and can be set only in `gateway.yaml`, never by policy, an API call or a request:

```yaml
fail_open:
  enabled: true
  reason: "INC-2041: PII sidecar outage"   # required, non-empty
  until: "2026-12-17T08:00:00Z"            # required, at most 7 days after startup
```

When it is active and not expired:

- An **error** returned by a check at stage 2, 3, 4 or 6 that marks an unavailable dependency (made with `pipeline.Unavailable`) becomes `allow` instead of `deny`. Fail-open covers broken dependencies, not negative decisions and not bugs. Failures caused by the call's content or by policy logic (a Rego conflict, an undefined decision, a payload the normaliser cannot process, an oversized value) are `deny` decisions, not errors, so crafted input can never trigger fail-open; an error that is not itself marked as unavailability, or that combines several errors, is treated the same way.
- The complete list of what fail-open never covers is in [ADR-004, `Run` step 7](ADR-004-interceptor-pipeline.md#semantics-of-run). In short: stage 1 (authentication); stage 5 (approval), so an unreachable approval channel denies just like an approval timeout (FR-10) and a high-risk call never runs without a human; the primary audit sink and every recorder; request validation in the transport (size limit, malformed JSON-RPC) and method routing; panics; a cancelled request; explicit `deny` and `require_approval` decisions; and upstream errors. An unauthenticated, unapproved or unrecorded call is never acceptable.
- **Panics always deny.** A panic is a bug, and an attacker can often trigger it with crafted input. If fail-open turned panics into `allow`, a crafted payload could switch off a required detector for its own call.
- The gateway logs a `WARN` at startup with the reason and expiry, marks every affected call with `"fail_open": true` in the audit event, increments `agentgate_fail_open_total{stage}`, and exposes `agentgate_fail_open_active` (1 or 0) so an alert can fire for as long as the switch is on.
- After `until`, the gateway returns to fail-closed behaviour on its own and logs that it did. A missing or invalid `reason` or `until` fails configuration validation.

**5. Shadow mode is not fail-open.** `mode: shadow` (FR-15) is a deliberate rollout mode in which decisions are evaluated and logged as `would_deny` but not enforced. Its semantics are defined in [ADR-004](ADR-004-interceptor-pipeline.md). Authentication, the audit checks, upstream errors and cancellation are enforced in shadow mode too.

**6. Specific rules that follow from 1:**

- Redis unreachable means deny for every call that needs shared state (T-18).
- Approval timeout means deny (`approvals.on_timeout: deny`, the only value accepted in v1).
- Upstream errors are not policy decisions. The call is blocked, but the audit event and metrics record it as `outcome: upstream_error`, separate from policy denials; the agent receives the server's JSON-RPC error code with a gateway-written message (the server's text is untrusted). Codes that MCP reserves are not relayed ([ADR-005](ADR-005-mcp-protocol-eras.md), rule 4). Nothing is retried that could duplicate a side effect. A circuit breaker per upstream stops calls to a failing server ([ADR-004](ADR-004-interceptor-pipeline.md), step 9).
- The primary audit sink is checked before a call is forwarded; if it is not ready, the call is denied before any side effect happens. A write that fails after forwarding withholds the result, but cannot undo the side effect (ADR-004, step 14).
- Export sinks (SIEM, OTLP) are not the primary audit sink. They are buffered and asynchronous, and their failure never blocks the data path (T-23); dropped events are counted.

## Consequences

**Positive**

- No failure mode, including a gateway bug, can be used to bypass policy.
- The fail-open switch exists for incidents but cannot be left on silently: it expires, it is visible in every event and metric, and it cannot weaken authentication, approval or audit.
- Chaos tests (T-29) have an exact expected result for every failure: deny, with a named stage.

**Negative**

- Availability of agent work depends on every required component. A PII sidecar outage stops calls if PII is required. This is the intended trade-off; operators choose per detector with `required`.
- A full disk or a broken stdout pipe stops all calls, because the primary audit sink is fail-closed even under fail-open.
- Fail-open does not help when a detector crashes on certain input (panic); those calls stay blocked until the bug is fixed. This is intended.
- More configuration surface (`required`, `fail_open`) to validate and document.

**Follow-up**

- T-03 adds `fail_open` and `detectors.*.required` to `schemas/gateway.schema.json`, with the validation rules above.
- T-04 implements the error, panic and zero-value handling and tests each case.
- T-29 adds a chaos case for every row of the failure table and checks the decision.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| Fail open by default | Turns every outage or crash into a bypass. Contradicts the spec. |
| Fail-open as a plain boolean | Easy to leave on after an incident. The expiry and reason make it an auditable, time-boxed exception. |
| Fail-open that also covers authentication | Would let unauthenticated traffic reach MCP servers, which hold the real credentials. Never acceptable. |
| Fail-open that also covers approval errors | An approval-channel outage would let every call that policy marked `require_approval` run without a human. Contradicts FR-10 (timeout means deny). |
| Fail-open that also covers panics | Simpler ("any failure"), but turns a crash on crafted input into a bypass. |
| Per-stage fail modes for every stage | More flexible, but much harder to reason about and to test. The `required` flag on detectors covers the real need (optional sidecars). |
