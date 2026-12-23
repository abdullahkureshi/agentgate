# ADR-002: OPA (Rego), embedded as a library, as the policy engine

- **Status:** Accepted
- **Date:** 2026-12-16
- **Spec:** "System architecture" (component choices), "Policy model and configuration"; FR-02, FR-03, FR-08, FR-15
- **Supersedes:** -

## Context

The spec makes policy code: it lives in Git, is reviewed by pull request, is tested in CI (`opa test`, 90% rule coverage) and is hot-reloaded by the gateway within 30 s (FR-08). Every call is evaluated at stage 3 of the decision sequence with this input: identity, server, tool, arguments, risk score and request rate. The result is one of four outcomes: `allow`, `deny`, `redact` or `require_approval`.

Forces:

- Policy owners (AppSec) must be able to read, write and test rules without changing gateway code.
- Evaluation sits on the hot path; it must fit in its 0.7 ms share of the 10 ms p95 budget ([Performance budget](../ARCHITECTURE.md#performance-budget)).
- A policy change must not need a gateway release or a restart.
- Policy bundles must be signed and verified, because tampering with policy is a STRIDE threat in the spec.
- The MVP (T-08, T-09) needs allow/deny lists and argument rules before the OPA task (T-15) lands.

## Decision

Use [Open Policy Agent](https://www.openpolicyagent.org/) embedded as a Go library (`github.com/open-policy-agent/opa/v1/rego`), not as a separate server.

- **Interface.** `internal/policy` defines a small `Evaluator` interface that the stage-3 interceptor calls. The MVP implements it with static allow/deny lists and argument rules from `gateway.yaml` (T-08, T-09). T-15 adds the OPA implementation behind the same interface and moves the static rules to example Rego in `policies/`.

  ```go
  // Evaluator decides one call. Implementations must be safe for concurrent use.
  // Evaluate returns an error only when it cannot evaluate at all (no bundle
  // loaded); that error is made with pipeline.Unavailable. An evaluation error,
  // a conflict or an undefined decision is a deny Result, never an error.
  type Evaluator interface {
  	Evaluate(ctx context.Context, in Input) (Result, error)
  }
  ```

  *Note, 2026-12-24 (T-08):* `Result` is `pipeline.Decision`, because it has the same fields. `Input` starts with the identity, the server and the tool; the tasks that need more fields add them.

  The stage-6 filter for `tools/list` asks the same evaluator about each tool of the list. There is no call then, so the question has no arguments, and rules on arguments, risk or rate must not deny it: a usable tool would disappear from the list. T-09 adds the arguments to `Input` together with a field that marks this question; T-15 passes that field on to Rego.

- **Input document.** Built from the `CallContext` ([ADR-004](ADR-004-interceptor-pipeline.md)); field names follow the spec's example policy:

  ```json
  {
    "identity":  { "user": "...", "agent": "...", "groups": ["developers"] },
    "server":    { "name": "github" },
    "tool":      { "name": "push_files", "hash": "sha256:..." },
    "arguments": { },
    "risk":      { "injection_score": 0.0, "secret_score": 0.0, "pii_score": 0.0 },
    "rate":      { "calls_last_minute": 12, "calls_today": 140 },
    "session":   { "id": "s-81f2", "flags": ["returned_secret"] }
  }
  ```

  The input has no `mode` field. Shadow mode (FR-15) is applied by the pipeline after the policy decides, so a bundle cannot behave differently in shadow and enforce mode, and shadow results show exactly what enforcement would do.

- **Output.** The gateway evaluates one query, `data.agentgate.tools.decision` by default (the spec example declares `package agentgate.tools`), configurable as `policy.query`. A string (`"allow"`, as in the spec example) is accepted; an object adds a rule ID and a reason that is shown to the agent:

  ```json
  { "decision": "deny", "rule_id": "tools.high_risk_without_group", "reason": "push_files needs approval group membership" }
  ```

  Any other value, an undefined decision or an evaluation error is returned as a **deny decision, not an error**: `policy.undefined` for an undefined or unknown value, `policy.eval_error` for an evaluation error (see [ADR-003](ADR-003-fail-closed-default.md)). That includes a Rego conflict error when a bundle defines `decision` twice with different values: the spec example does this when a read-only tool has `injection_score >= 0.8` (both `"allow"` and `"deny"` hold). Deny is the intended result. Because the risk score can come from text a malicious MCP server controls, these cases must never be errors: fail-open applies only to an unavailable dependency, here "no bundle loaded" ([ADR-004](ADR-004-interceptor-pipeline.md), `Run` steps 5 and 7). T-15 adds the conflict and undefined cases to the example policy tests, with fail-open both off and on.

  The four outcomes map to the pipeline as follows: `allow`, `deny` and `require_approval` directly; `redact` is an **obligation**. A policy cannot supply a masked payload, so `"redact"` means "allow, and mask every finding of the argument and result scanners (stages 4 and 6), whatever their configured action". The policy interceptor returns it with `pipeline.RedactFindings` ([ADR-004](ADR-004-interceptor-pipeline.md), `Run` step 4).

- **Performance.** Queries are prepared once per bundle load (`rego.PrepareForEval`) and evaluated per call. The prepared query is swapped atomically on reload; in-flight calls finish on the old one.
- **Hot reload.** Bundles load from a local path or Git (`policy.bundle`), every `policy.reload_seconds`. A new bundle must pass signature verification and compile before it replaces the active one. A broken or unsigned bundle keeps the last good one, increments `agentgate_policy_reload_errors_total` and writes an alert event. If no bundle has ever loaded, `/readyz` fails and calls are denied.
- **No network access from policy.** `http.send` and other non-deterministic built-ins are disabled through the OPA capabilities setting, so a policy cannot exfiltrate call data or add latency.

## Consequences

**Positive**

- Industry-standard language that security teams already know, with a native test runner (`opa test`) and coverage reporting.
- No network hop: evaluation stays in process, well within budget with prepared queries.
- Decisions are explainable: rule ID and reason flow into the JSON-RPC error and the audit event.
- The `Evaluator` interface lets the MVP ship with static rules and switch to Rego without changing the pipeline.

**Negative**

- OPA adds a large dependency tree and roughly 10 to 20 MB to the binary. The 50 MB image budget must be checked when T-15 lands.
- Rego has a learning curve; the project must ship example policies and tests for every outcome.
- Two policy paths exist until T-15 (static rules, then Rego). Tests must cover both until the static path is removed or kept as a documented fallback.

**Follow-up**

- T-15 adds `opa test policies/` to `make test` and the 90% coverage gate.
- T-15 records the bundle signing scheme (OPA bundle signatures or Sigstore) in a new ADR.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| OPA as a separate server (sidecar) | A network hop per call, one more container to run and secure, and a new failure mode on the hot path. Embedding gives the same language without the hop. |
| Custom YAML DSL | Easy to start, but grows into an untested, undocumented language; no test runner, no coverage, no community. The spec explicitly prefers OPA over a custom DSL. |
| Cedar (`cedar-go`) | Fast and analysable, but built for principal/action/resource authorisation; argument inspection, risk scores and rate inputs fit less naturally, and fewer security teams know it. |
| CEL (Common Expression Language) | Fast and safe for single expressions, but no module system, bundles or test runner; policy-as-code workflows would have to be built around it. |
