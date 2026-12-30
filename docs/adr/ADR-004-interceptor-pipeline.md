# ADR-004: Interceptor pipeline and decision model

- **Status:** Accepted
- **Date:** 2026-12-16
- **Spec:** "System architecture", "Policy model and configuration" (evaluation order), "Detection engine", "Observability, audit logging and SIEM integration", "Threat model" (denial of service); FR-02 to FR-07, FR-10, FR-15
- **Supersedes:** -
- **Amended by:** [ADR-005](ADR-005-mcp-protocol-eras.md#amendments-to-adr-004) (request payload, session key, method routing, stricter rules), [ADR-006](ADR-006-stdio-gateway-process.md#amendments) (circuit breaker)

> **Amendment note, 2026-12-21 (T-04).** The text below was corrected in place where [ADR-005](ADR-005-mcp-protocol-eras.md#amendments-to-adr-004) or the entry "Points where the pipeline is stricter than ADR-004" in [DECISIONS.md](../DECISIONS.md) changed a rule or made an example wrong. Changed rules, steps and tests are marked "(amended)"; the types in the code blocks show the amended contract. ADR-005 lists what each rule said before.

> **Amendment note, 2026-12-24 (T-07).** Step 10: the audit event has the evaluated decision in `evaluated`, with its rule and reason, instead of `would_decision`. `PrimaryRecorder.Ready`: it must not write or block for long, but may look up the path of a local file, because the file sink on Unix has to notice that its file was moved. Before, no I/O at all was allowed.

> **Amendment note, 2026-12-30 (T-05).** The circuit breaker per upstream comes with T-06 and only for HTTP ([ADR-006](ADR-006-stdio-gateway-process.md#amendments)). Before, T-05 was to add one for stdio too.

> **Amendment note, 2026-12-30 (T-10).** The first scanner is built. Three points differ from the first text; they are marked "(amended, T-10)" below and explained in the entry "Prompt injection signatures" in [DECISIONS.md](../DECISIONS.md).
>
> 1. The normaliser is the package `internal/detect/normalise`, not `detect/text`. One string can give several texts (the string itself, and what is hidden in it), so there is no `Text` type with one normalised string.
> 2. The span of a signature finding covers the whole original value. T-11 adds offsets for detectors that mask a part of a value.
> 3. Broken base64 is `detect.unprocessable` only in members that MCP defines as base64: `data` of image and audio blocks and `blob` of an embedded resource. Anywhere else, text that does not decode is just text.

## Context

The spec defines one evaluation order for every call:

1. Authenticate the agent and user.
2. Check the tool definition against its pinned hash.
3. Evaluate the policy (identity, server, tool, arguments, risk score, request rate).
4. Run detectors on arguments (secrets, PII).
5. Forward to the MCP server, or hold for approval.
6. Run detectors on the result and apply `redact` or `deny`.
7. Write the audit event; emit metrics.

Every decision is one of `allow`, `deny`, `redact` (allow with masked content) or `require_approval`. About twenty later tasks add behaviour to these stages (static keys, then OIDC; static rules, then OPA; signatures, secrets, PII, ML; approvals; audit; metrics). They must plug in without touching the transports or each other, and the fail-closed rules of [ADR-003](ADR-003-fail-closed-default.md) must hold for all of them by construction, not by every author remembering them.

The design must also support shadow mode (FR-15: evaluate and log `would_deny`, block nothing), held approvals (FR-10), an audit event for every call (FR-04), per-stage timings for metrics and the audit event, and explainable detections (each detector returns a score from 0 to 1, a label and the matched span).

## Decision

A new package, `internal/pipeline`, owns the decision model and runs an ordered chain of **interceptors**. It depends only on the standard library. Transports in `internal/proxy` build a `CallContext` per JSON-RPC request, call `Pipeline.Run` with a `Forwarder` for the upstream, and turn the returned `Outcome` into a JSON-RPC response or error. Each stage package (`identity`, `pinning`, `ratelimit`, `policy`, `detect`, `approval`, `audit`, `telemetry`) provides interceptors or recorders and never calls another stage.

The code below is the contract T-04 implements. Names may change in review; the semantics may not without a new ADR. All snippets in this section belong to one file of package `pipeline` unless they name another package; the import block is shown once.

### Verdict and Decision

```go
// SPDX-License-Identifier: Apache-2.0

// Package pipeline runs the gateway's ordered decision stages for each MCP call.
package pipeline

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Verdict is the outcome of one stage or of the whole call.
// The zero value is VerdictUnspecified, which the pipeline treats as deny,
// so a forgotten field can never allow a call.
type Verdict uint8

const (
	VerdictUnspecified     Verdict = iota // invalid; treated as deny
	VerdictAllow                          // continue
	VerdictRedact                         // continue with Decision.Content replacing the payload (stage 3: obligation, see Run step 4)
	VerdictRequireApproval                // continue; must be resolved by stage 5 or the call is denied
	VerdictDeny                           // stop (short-circuit in enforce mode)
)

// String returns the wire name used in audit events and policy: "allow",
// "redact", "require_approval", "deny" ("unspecified" for the zero value).
func (v Verdict) String() string

// severity orders verdicts for merging: allow < redact < require_approval < deny.
// VerdictUnspecified has the severity of deny.
func (v Verdict) severity() int

// Decision is what a stage returns.
type Decision struct {
	Verdict Verdict

	// RuleID identifies the rule that produced the verdict, e.g.
	// "tools.unlisted", "secrets.aws-access-key", "ratelimit.agent.per_minute".
	// The rule of an allow is not kept: in an Outcome, RuleID is empty for allow.
	RuleID string

	// Reason is a short, human-readable explanation. It is returned to the
	// agent in the JSON-RPC error message, so it must never contain secrets,
	// matched content or internal error text.
	Reason string

	// Detections found by this stage. Allowed with any verdict, including
	// allow (for example a low-score signature hit that is only logged).
	Detections []Detection

	// Content is the replacement payload for VerdictRedact: the full new
	// params object (request chain) or result (response chain).
	// Required for VerdictRedact at every stage except stage 3, where a
	// redact decision without Content is an obligation (Run step 4).
	// Ignored for other verdicts.
	Content json.RawMessage `json:"-"`
}

// Constructors keep call sites short and make the zero value hard to return by accident.
func Allow() Decision
func Deny(ruleID, reason string) Decision
func RequireApproval(ruleID, reason string) Decision
func Redact(content json.RawMessage, ruleID, reason string, ds ...Detection) Decision

// RedactFindings is the stage-3 (policy) form of redact: allow the call, but
// mask every finding of the scanners at stages 4 and 6 (Run step 4). It
// carries no Content. Returned at any other stage, it is a stage bug (deny).
func RedactFindings(ruleID, reason string) Decision
```

### Detection

The detection engine's contract ("score from 0 to 1, a label and the matched span") is a pipeline type, so `internal/detect`, `internal/pinning` and `internal/audit` share it without importing each other.

```go
// Detection is one finding by a detector. It never holds the matched text:
// the span locates it, so secrets cannot leak into logs or audit events.
type Detection struct {
	Detector string  // "signature", "secrets", "pii", "ml", "behaviour", "pinning"
	RuleID   string  // rule in the versioned rule pack, e.g. "inj-ignore-previous-001"
	Label    string  // "prompt_injection", "aws_access_key", "EMAIL", "definition_changed"
	Score    float64 // 0..1; rule-based detectors usually return the rule's fixed score
	Span     Span
	Action   Verdict // what the stage did with this finding (allow = logged only)
	Err      string  // set only when an optional detector was unavailable; see ADR-003
}

// Span locates a match inside the payload. In a Detection stored on the
// CallContext, Start and End are byte offsets in the original string.
type Span struct {
	Pointer string // RFC 6901 JSON Pointer from the payload root, e.g. "/arguments/path" or "/content/0/text"
	Start   int    // byte offset in the original (not normalised) string
	End     int    // exclusive; End-Start is the match length
}
```

**Amended (T-10):** the span of a signature finding is the whole original value. The rest of this paragraph applies from T-11. Detectors scan normalised text (NFKC, zero-width and bidi characters removed, encodings decoded) and return spans **relative to the normalised string**. The scanner interceptor maps every span to the **original** string with the offset map kept by `text.Text` (see [How detectors fit in](#how-detectors-fit-in)) before the detection reaches the pipeline. When a match lies inside a decoded segment (for example base64), the mapped span widens to the whole encoded segment, so redaction removes the encoded form too (T-10).

### CallContext

```go
// Direction is the half of the call a stage runs in.
type Direction uint8

const (
	DirectionRequest  Direction = iota + 1 // agent -> gateway -> MCP server (stages 1-5)
	DirectionResponse                      // MCP server -> gateway -> agent (stages 6-7)
)

// Identity is the authenticated caller, set by stage 1.
type Identity struct {
	User   string   // human the agent acts for, e.g. "alice@example.com"
	Agent  string   // agent client, e.g. "claude-code"
	Groups []string // used by policy, e.g. "developers"
	AuthBy string   // "api_key", "oidc", "mtls"
}

// Credentials is the raw authentication material the transport extracted.
// Only stage 1 reads it; the pipeline clears it after stage 1. Every way of
// printing or encoding it (slog, fmt verbs including %+v and %#v, JSON)
// yields "[REDACTED]".
type Credentials struct {
	BearerToken string              // HTTP Authorization header (OIDC, T-20)
	APIKey      string              // static agent key (T-08)
	PeerCerts   []*x509.Certificate // mTLS client chain (T-20)
}

func (Credentials) LogValue() slog.Value          // slog.LogValuer
func (Credentials) String() string                // fmt.Stringer
func (Credentials) GoString() string              // fmt.GoStringer
func (Credentials) Format(f fmt.State, verb rune) // fmt.Formatter: every verb
func (Credentials) MarshalJSON() ([]byte, error)  // json.Marshaler: "[REDACTED]"
func (c *Credentials) Clear()                     // zeroes all fields; called by the pipeline
func (c Credentials) Empty() bool                 // true when no material is present
```

The five redacting methods have value receivers, so both `Credentials` and `*Credentials` are covered.

```go
// StageTiming is how long one interceptor or recorder took.
type StageTiming struct {
	Name     string
	Stage    Stage
	Duration time.Duration
	FailOpen bool // this interceptor's error was let through by fail-open
}

// CallContext carries one JSON-RPC request through the pipeline.
// It is owned by one goroutine for the duration of Run and is not safe for
// concurrent use. Interceptors write only the fields their stage owns
// (see the ownership table below) and change the payload only by returning
// a Redact decision.
type CallContext struct {
	// Set by the transport before Run.
	TraceID         string          // W3C trace ID, 32 lowercase hex characters
	RequestID       string          // JSON-RPC id, rendered as a string for audit; empty for a notification
	Received        time.Time       // when the transport read the request
	Method          string          // "tools/call", "tools/list", "initialize", ...
	Notification    bool            // the message has no id and gets no response
	ProtocolVersion string          // accepted MCP revision of the message
	Connection      string          `json:"-"` // connection ID made by the gateway; empty for modern HTTP
	BoundSession    string          `json:"-"` // Session of the call that opened this connection, if any
	Server          string          // upstream name from gateway.yaml
	Tool            string          // params.name for tools/call; empty otherwise
	Params          json.RawMessage `json:"-"` // the whole params object; nil when absent
	Arguments       json.RawMessage `json:"-"` // params.arguments for tools/call: a view of Params
	Credentials     Credentials     `json:"-"`

	// Set by stages.
	Identity     Identity           // stage 1
	ToolHash     string             // stage 2, "sha256:<hex>"
	Rate         RateInfo           // stage 3 (ratelimit), input to policy
	SessionFlags []string           // stage 3 (detect.session), e.g. "returned_secret"; input to policy
	Risk         map[string]float64 // stages 2, 4 and 6: label -> highest score, e.g. "injection_score"
	ApprovedBy   string             // stage 5

	// Set by the pipeline.
	Session        string          // hash of identity and Connection, computed after stage 1 (ADR-005)
	Result         json.RawMessage `json:"-"` // upstream result (raw "result" member), after forwarding
	Direction      Direction
	Detections     []Detection // all detections, in stage order
	Timings        []StageTiming
	Upstream       time.Duration // time spent waiting for the MCP server
	verdict        Verdict       // running merged verdict
	redactFindings bool          // set by a stage-3 RedactFindings decision (Run step 4)
}

// RateInfo is the caller's recent activity, filled by the rate limiter for policy input.
type RateInfo struct {
	CallsLastMinute int
	CallsToday      int
	BudgetUsedToday float64 // EUR; 0 unless per-tool prices are configured (T-12 decides)
}

// Payload returns the content the current direction inspects:
// Params in the request chain, Result in the response chain.
func (cc *CallContext) Payload() json.RawMessage

// Verdict returns the merged verdict so far; stage 5 uses it to see a pending approval.
func (cc *CallContext) Verdict() Verdict

// RedactFindings reports whether policy asked for every finding to be
// masked (Run step 4). The scanners at stages 4 and 6 read it.
func (cc *CallContext) RedactFindings() bool

// AddRisk records a score under a label, keeping the highest value.
func (cc *CallContext) AddRisk(label string, score float64)

// LogValue implements slog.LogValuer. It returns a curated group:
// trace_id, request_id, method, session, server, tool, identity.user,
// identity.agent and verdict. Values the client chooses are cut to a fixed
// length. It never includes Credentials, Connection, Params, Arguments, Result
// or detection spans.
func (cc *CallContext) LogValue() slog.Value

// Format implements fmt.Formatter with the same curated fields for every
// verb, so fmt.Sprintf("%+v", cc) cannot print credentials or payloads.
func (cc *CallContext) Format(f fmt.State, verb rune)
```

**Why both `LogValue` and `Format`.** `slog` calls `LogValue` only when the value itself is the attribute. A `CallContext` logged as `slog.Any("call", cc)` would otherwise go through `json.Marshal` (JSON handler) or `%+v` (text handler) and print every exported field. `CallContext.LogValue` and `CallContext.Format` close those paths; the `json:"-"` tags and `Credentials.MarshalJSON` close direct JSON encoding; `Credentials`' own methods cover the field when it is logged or formatted alone. The audit event is built field by field by `internal/audit` and never by encoding a `CallContext`. Code must handle a `CallContext` through a pointer; formatting a dereferenced copy is a review finding.

**Field ownership (amended).** A stage writes only its own fields. The pipeline enforces what it can: credentials are cleared after stage 1 and stay cleared, no copy is kept; the fields of the transport and of the pipeline are restored after every interceptor, `Ready` and `Forward`, and `Identity` after stage 1; `ApprovedBy` is kept only from a stage-5 approval; payload changes only through `Decision.Content`; the verdict and the redact obligation are unexported. Code review enforces the rest.

| Field | Written by |
| --- | --- |
| `TraceID`, `RequestID`, `Received`, `Method`, `Notification`, `ProtocolVersion`, `Connection`, `BoundSession`, `Server`, `Tool`, `Params`, `Arguments`, `Credentials` | Transport (`internal/proxy`) |
| `Identity` | Stage 1 (`internal/identity`) |
| `ToolHash` | Stage 2 (`internal/pinning`) |
| `Rate` | Stage 3 (`internal/ratelimit`) |
| `SessionFlags` | Stage 3 (`internal/detect`, interceptor `detect.session`) |
| `Risk` (via `AddRisk`) | Stages 4 and 6 (`internal/detect`), stage 2 for definition scans |
| `ApprovedBy` | Stage 5 (`internal/approval`) |
| `Session`, `Params` / `Arguments` / `Result` after redaction, `Result`, `Direction`, `Detections`, `Timings`, `Upstream`, verdict, redact obligation, `Credentials` (cleared) | Pipeline |

### Interceptor, Recorder and Forwarder

```go
// Stage is a position in the spec's evaluation order.
type Stage uint8

const (
	StageAuthenticate  Stage = 1 // request
	StageVerifyPin     Stage = 2 // request
	StagePolicy        Stage = 3 // request
	StageScanArguments Stage = 4 // request
	StageForward       Stage = 5 // request: approval hold; forwarding itself is done by the Forwarder
	StageScanResult    Stage = 6 // response
	StageRecord        Stage = 7 // response; Recorders only
)

// Direction reports which chain the stage belongs to.
func (s Stage) Direction() Direction

// ErrUnavailable means "a dependency this stage needs is unavailable".
// Interceptors return it through Unavailable, with the context inside:
//
//	return pipeline.Decision{}, pipeline.Unavailable(fmt.Errorf("pii sidecar: %w", err))
//
// Only an error that is itself marked can be let through by fail-open (Run
// step 7): ErrUnavailable or a value made by Unavailable. A wrapper around one
// does not count. An error that combines several errors anywhere (errors.Join,
// or fmt.Errorf with more than one %w) never counts, because one of them could
// be about the call's content.
var ErrUnavailable = errors.New("dependency unavailable")

// Unavailable marks err as an unavailable dependency; nil gives ErrUnavailable.
// The text of err is logged, so it must not hold credentials.
func Unavailable(err error) error

// Interceptor is one check in stages 1 to 6.
// Implementations must be safe for concurrent use by many calls and must
// respect ctx cancellation.
//
// Error contract (Run step 5). Handle returns a non-nil error only when a
// dependency it needs is unavailable: a sidecar, Redis or the approval
// channel is unreachable or timed out, or the policy bundle, rule pack or
// pin file is not loaded. Such errors are made with Unavailable. Anything caused
// by the call's own content or by policy logic is a Decision, never an
// error: a Rego evaluation or conflict error, an undefined or unknown
// policy decision, a payload the normaliser or a detector cannot process,
// a schema mismatch and an oversized value are returned as Deny with a
// rule ID (for example "policy.eval_error", "detect.unprocessable").
type Interceptor interface {
	Name() string // stable, used in metrics, audit and error messages
	Stage() Stage // 1-6
	Handle(ctx context.Context, cc *CallContext) (Decision, error)
}

// Recorder is a stage-7 observer. Recorders run exactly once per call, after
// the decision is final, including for denied, panicked and upstream-failed
// calls. They receive the Outcome by value and cannot change it, except that
// an error or panic from a recorder turns the call into a deny (Run step 14).
// Asynchronous exporters must buffer and never return an error for a full
// or failed export.
type Recorder interface {
	Name() string
	Record(ctx context.Context, cc *CallContext, out Outcome) error
}

// PrimaryRecorder is a Recorder whose write is required for every call: the
// primary audit sink (ADR-003). Primary recorders run before all other
// recorders, and the pipeline calls Ready before forwarding (Run step 9).
// Ready runs for every call: it reports the sink's last known health and must
// not write or do anything that can block for long. Looking up the path of a
// local file is allowed.
type PrimaryRecorder interface {
	Recorder
	Ready(ctx context.Context) error
}

// Forwarder sends the (possibly redacted) request to the upstream MCP
// server and returns the raw JSON-RPC result. Implemented by internal/proxy.
// Any failure is returned as an *UpstreamError: a JSON-RPC error response
// from the server, a transport failure, a timeout, an open circuit breaker,
// an invalid result, or a server of another MCP era. Other error types are
// treated as a transport failure.
type Forwarder interface {
	Forward(ctx context.Context, cc *CallContext) (json.RawMessage, error)
}

// ForwarderFunc adapts a function to Forwarder.
type ForwarderFunc func(ctx context.Context, cc *CallContext) (json.RawMessage, error)

// Forward calls f(ctx, cc).
func (f ForwarderFunc) Forward(ctx context.Context, cc *CallContext) (json.RawMessage, error) {
	return f(ctx, cc)
}

// UpstreamError is a failure reported by, or on the way to, the MCP server.
type UpstreamError struct {
	// Code is the JSON-RPC error code the server returned (for example
	// -32602), or 0 when the server was unreachable, timed out or the
	// circuit breaker was open.
	Code int

	// Message is the server's error text. It is untrusted: neither logged
	// (only its length is) nor relayed to the agent (Run step 9).
	Message string

	// Err is the transport error, if any, or one of the errors below, from
	// which the pipeline picks the rule ID.
	Err error

	// Reply, when set, is the answer to the agent. The gateway wrote all of
	// it: fixed texts and checked values, never the server's text (ADR-005,
	// rule 4).
	Reply *Reply
}

// Reply is a JSON-RPC error written by the gateway.
type Reply struct {
	Code    int
	Message string
	Data    json.RawMessage
}

// Errors for UpstreamError.Err, with the rule ID they give.
var (
	ErrInvalidResult = errors.New("invalid upstream result")           // upstream.invalid_result
	ErrEraMismatch   = errors.New("upstream uses another MCP era")     // upstream.era_mismatch
	ErrEraUnknown    = errors.New("upstream MCP era is not known yet") // upstream.era_unknown
)

func (e *UpstreamError) Error() string
func (e *UpstreamError) Unwrap() error
```

### Pipeline

```go
// Mode is the enforcement mode from gateway.yaml. The zero value is enforce.
type Mode uint8

const (
	ModeEnforce Mode = iota
	ModeShadow
)

// FailOpen is the ADR-003 emergency switch; the zero value is off.
type FailOpen struct {
	Enabled bool
	Reason  string
	Until   time.Time
}

// Options configures a Pipeline. The zero value is valid: fail-closed and
// enforcing.
type Options struct {
	Mode          Mode
	FailOpen      FailOpen
	RecordTimeout time.Duration    // per-call limit for all recorders together; 0 means 2 s
	Logger        *slog.Logger     // nil means slog.Default()
	Now           func() time.Time // nil means time.Now; tests inject a fake clock
}

// Outcome is the result of Run. Recorders receive a copy; its slices and
// payloads are read-only.
type Outcome struct {
	// Decision is what is enforced: the transport returns Result to the agent
	// when Allowed reports true, and a JSON-RPC error otherwise. For a plain
	// allow, RuleID and Reason are empty, also when a stage set them.
	Decision Decision

	// Evaluated is what enforce mode would have decided. It differs from
	// Decision only in shadow mode or when fail-open let an error through.
	Evaluated Decision

	Shadow      bool            // true when Evaluated was not enforced (audit: would_deny etc.)
	FailOpen    bool            // true when fail-open let an error through; always false in shadow mode
	Result      json.RawMessage `json:"-"` // final, possibly redacted, result for the agent; nil when blocked
	UpstreamErr *UpstreamError  `json:"-"` // set when the Forwarder failed; Decision is then deny (Run step 9)
}

// Allowed reports whether the transport may return Result to the agent:
// true only when Decision.Verdict is allow or redact. Every other value,
// including VerdictUnspecified, is a block.
func (o Outcome) Allowed() bool

// Pipeline is immutable after New and safe for concurrent use.
type Pipeline struct {
	opts      Options
	request   []Interceptor // stages 1-5, sorted by stage, stable within a stage
	response  []Interceptor // stage 6
	recorders []Recorder    // stage 7: primary recorders first, then the rest, each in registration order
}

// New sorts interceptors by stage (registration order within a stage),
// puts primary recorders first, and rejects invalid wiring: duplicate or
// malformed names, a stage outside 1-6, a nil entry, no stage-1 interceptor, or
// no PrimaryRecorder.
func New(opts Options, interceptors []Interceptor, recorders []Recorder) (*Pipeline, error)

// Run processes one call end to end: request chain, forward, response chain,
// recorders. It never panics, also with a nil context, a panicking clock or a
// panicking log handler: the outcome is a deny before anything runs. It runs
// the recorders exactly once. Only a Pipeline that New did not build has none;
// it denies every call.
func (p *Pipeline) Run(ctx context.Context, cc *CallContext, fwd Forwarder) *Outcome
```

### Semantics of `Run`

1. **Ordering.** Request interceptors run in stage order 1, 2, 3, 4, 5; response interceptors in stage 6; recorders last. Within a stage, registration order decides (in stage 3: `ratelimit`, then `detect.session`, then `policy`). `New` does the sorting, so wiring code cannot reorder the spec's sequence. Which stages run at all depends on the method (step 15).
2. **Merging.** The call's verdict is the most severe verdict so far: `deny` > `require_approval` > `redact` > `allow`. A stage cannot lower a verdict set by an earlier stage, except stage 5, whose job is to resolve `require_approval` (step 8). Each stage's detections are appended to `cc.Detections` in order. The run starts with a plain `allow`, and at equal severity the first decision stays, so the rule ID and reason of a stage's `allow` never reach the `Outcome` or the audit event's decision.
3. **Short-circuit on deny.** In enforce mode, the first `deny` (or `VerdictUnspecified`) stops the chain: later interceptors and the Forwarder do not run. Recorders still run.
4. **Redact.** When a stage returns `VerdictRedact` with `Content`, the pipeline replaces the current payload (the whole `Params` in the request chain, `Result` in the response chain; amended) with `Decision.Content` before the next stage runs, so later stages see the redacted content and the upstream or agent never sees the original. Stages that redact replace matches with `[REDACTED:<rule-id>]` (T-11).
   - **Policy redact is an obligation.** A policy decision has no replacement payload, so at stage 3 `VerdictRedact` without `Content` (built with `RedactFindings`) is valid: the pipeline merges `redact`, leaves the payload unchanged and sets the redact obligation (`cc.RedactFindings()`). The scanners at stages 4 and 6 then treat every finding at or above its threshold as at least `redact`, whatever its configured action; a finding configured as `deny` still denies. This is how the spec's "`redact` (allow with masked content)" policy outcome is enforced. If nothing is found, the call proceeds unchanged and the audit event still records `redact` with the policy's rule ID.
   - At any other stage, `VerdictRedact` without `Content`, and at every stage `Content` that is not a valid JSON object or that changes the tool name (amended), is a stage bug and becomes `deny` (`gateway.invalid_redact`).
5. **Errors (amended).** An error from `Handle` means "a dependency is unavailable", never "this call is bad" (the error contract in the `Interceptor` doc comment). A non-nil error becomes `deny` with the rule ID `gateway.stage_error`. The reason is "<name> unavailable" for a marked error and "<name> failed" for any other, so a bug does not look like an outage. The text of a marked error is logged with the trace ID and stage name; of any other error only the type, because its text can hold call content. Neither is returned to the agent.
   - **Content and policy-logic failures are decisions.** An interceptor that cannot process the call's content, or whose policy logic fails, returns `Deny` with a rule ID and no error, so fail-open (step 7) can never be triggered by crafted input:

     | Failure | Rule ID |
     | --- | --- |
     | Rego evaluation error, including a conflict (a rule such as `decision` with more than one value) | `policy.eval_error` |
     | Undefined policy decision, or a value other than the four outcomes | `policy.undefined` |
     | Policy input cannot be built from the call (for example arguments that do not match the expected shape) | `policy.invalid_input` |
     | Normaliser or decoder fails on a payload value (invalid UTF-8, broken base64 in a member that MCP defines as base64 (amended, T-10), nesting deeper than the limit, a payload that is not valid JSON) or a detector rejects it as unprocessable | `detect.unprocessable` |
     | A value larger than a detector's input limit (checked before a sidecar is called) | `detect.too_large` |
     | A tool definition that cannot be parsed or hashed | `pinning.unprocessable` |

   - **The default is closed.** An error that is not itself marked, or that combines several errors, is treated as a content failure: it denies with `gateway.stage_error` and fail-open never applies to it. An interceptor that forgets to classify a failure therefore fails closed, not open.
6. **Panics (amended).** Each `Handle`, `Record`, `Ready` and `Forward` call runs inside `recover`. A panic becomes `Deny("gateway.internal_error", "internal error in <name>")`; the type of the panic value and the stack are logged at `ERROR`, not the value, which can hold call content. The outcome is set to a deny before anything runs, and the deferred functions only recover and store. A panic in the clock, in the log handler or in the pipeline itself therefore ends in a deny too. The process never crashes because of one call.
7. **Fail-open.** This is the only place that defines what fail-open covers; ADR-003 and DECISIONS.md refer to it. When `Options.FailOpen` is enabled and `Until` has not passed, an **error returned by `Handle` that is marked with `Unavailable`** (step 5, amended) at **stage 2, 3, 4 or 6**, while the call's `ctx` is not cancelled, produces `allow` instead of `deny`: the error's `allow` is merged like any other decision (so an earlier `redact` or `require_approval` stays), `Outcome.FailOpen` is set, `agentgate_fail_open_total{stage}` is incremented and a `WARN` is logged. Fail-open **never** applies to:
   - content and policy-logic failures (step 5): a Rego evaluation or conflict error, an undefined or unknown decision, a payload the normaliser or a detector cannot process, a schema mismatch or an oversized value. Interceptors return these as `Deny` with a rule ID, and an error that is not marked, or that combines several errors, is treated the same way, so a crafted call cannot switch off the check that inspects it;
   - stage 1 (authentication);
   - stage 5 (approval): an approval-channel error, timeout or cancellation denies, because stage 5 is the only stage that may lower `require_approval` and an error there must not resolve a pending approval;
   - recorders, the pre-forward audit check (step 9) or any other primary audit sink failure;
   - transport validation (size limit, malformed JSON-RPC) and method routing (step 15);
   - panics (step 6): a panic is a bug that crafted input can often trigger, so under fail-open it would be a bypass of a required detector;
   - a cancelled context (step 12);
   - explicit decisions: `deny`, `require_approval`, `VerdictUnspecified` and an invalid redact (step 4);
   - the end-of-chain `approval.unavailable` rule (step 8);
   - upstream errors (step 9).

   A dependency timeout counts as unavailability. Interceptors check a detector's input limit before calling a sidecar (`detect.too_large`), so a timeout signals a slow dependency rather than an oversized call. A crafted value within the limits that is slow to process can still time out a sidecar while fail-open is on; this residual risk is why fail-open is time-boxed and every call it lets through is marked `fail_open` in the audit event.
8. **Approval hand-off (stage 5, FR-10; amended).** A stage that wants a human decision returns `RequireApproval`. The approval interceptor (`internal/approval`, T-19) is registered at `StageForward`; when `cc.Verdict()` is `require_approval` it creates the request, waits until approved, denied or `approvals.timeout_seconds` (or `ctx` is cancelled) and returns `Allow()` (setting `cc.ApprovedBy`) or `Deny("approval.denied" | "approval.timeout", ...)`. Only an `allow` that sets `ApprovedBy` in the same `Handle` approves; an `allow` without an approver, for example from another stage-5 interceptor, resolves nothing. The pipeline keeps the approver until the recorders have run. When stage 5 approves, the pipeline resolves `require_approval` to the most severe other decision seen so far (`redact` or `allow`), so an earlier redaction stays visible in the audit event and metrics. Only stage 5 may lower `require_approval`. If the request chain ends with the verdict still `require_approval` (no approval interceptor configured, as in the MVP), the call is denied with rule `approval.unavailable`. In the response chain, `require_approval` is treated as `deny`: a result cannot be held for approval in v1.
   - **Timeouts.** The approval wait runs under the call's `ctx`. The transport's request timeout for `tools/call` must therefore be longer than `approvals.timeout_seconds`; T-03 rejects a configuration where it is not. Agent clients may still abort a call earlier with their own tool timeout; T-19 documents the limits of the supported clients.
9. **Forwarding (amended).** If the request chain ends in `allow` or `redact`:
   - **Audit first.** The pipeline calls `Ready` on every `PrimaryRecorder`. If one returns an error (or panics), the call is denied with `Deny("audit.unavailable", "audit log unavailable")` and the Forwarder is not called. This holds in every mode, including shadow and fail-open. `Ready` narrows the window in which a side effect can happen without an audit record; it does not close it (see step 14).
   - The pipeline then calls `fwd.Forward` with `ctx`, measures `cc.Upstream`, stores `cc.Result` and runs the response chain on it.
   - A Forwarder error skips the response chain. The decision is `Deny("upstream.unavailable", ...)` when `UpstreamError.Code` is 0 and `Deny("upstream.error", ...)` when the server returned a JSON-RPC error; an answer without a valid result object is `upstream.invalid_result`, and a server of another MCP era `upstream.era_mismatch` or `upstream.era_unknown`; `Outcome.UpstreamErr` is set in every case. The audit event and metrics record these calls with `outcome: upstream_error`, separate from policy denials, so dashboards and the "repeated denies" detection rule count only policy decisions (T-07, T-22). The transport relays a server's JSON-RPC error code to the agent with a gateway-written message (for example `"upstream error -32602"`), except for codes reserved by MCP and for version errors ([ADR-005](ADR-005-mcp-protocol-eras.md), rule 4). The server's own message is untrusted: the log has its code and length, not its text. T-06 may relay the message after scanning it with the stage-6 detectors.
   - The pipeline never retries, because a tool call may have side effects. Circuit breaking per upstream (the spec's denial-of-service control) lives in the Forwarder for HTTP upstreams (`internal/proxy`, T-06; amended): an open breaker returns an `UpstreamError` with code 0 without contacting the server.
10. **Shadow mode (FR-15, T-17).** In `ModeShadow`, stages 2 to 6 never short-circuit and never change the payload: every interceptor runs, the worst verdict is kept in `Outcome.Evaluated`, `Outcome.Decision` is `allow` and `Outcome.Shadow` is set. Redact decisions and the redact obligation are recorded but not applied, approvals are not requested (the approval interceptor does nothing in shadow mode), and stage errors and panics are recorded as `would_deny`. Shadow mode blocks nothing in stages 2 to 6 by definition, so recording a panic as `would_deny` there adds no bypass that shadow mode does not already allow. The audit event reports `decision: allow` and the evaluated decision in `evaluated.decision`: `deny`, `require_approval` or `redact` ([audit.md](../audit.md)). Shadow mode never covers the gateway's own boundaries: **stage 1, transport validation, method routing (step 15), the pre-forward audit check (step 9), upstream errors (step 9), a cancelled context (step 12) and recorder errors (step 14) are enforced in every mode.** Without an identity or an audit record there is nothing meaningful to evaluate, and shadow mode must not open the auth boundary. An upstream error or a cancellation leaves no result to return, so `Outcome.Decision` is the deny from step 9 or step 12, `Allowed()` is false and the agent receives a JSON-RPC error, never `result: null`.
11. **Timings.** The pipeline measures every interceptor and recorder with `Options.Now` and appends a `StageTiming`. Gateway latency for the audit event is total time minus `cc.Upstream` and minus time spent waiting for approval.
12. **Context.** `ctx` carries the call's deadline and cancellation from the transport (client disconnect, request timeout). The pipeline adds no global state; interceptors that call sidecars set their own, shorter timeouts. A cancelled context at any stage denies the call (`gateway.cancelled`), in every mode: before or during the request chain, while waiting for approval or the Forwarder, and during the response chain. The pipeline checks `ctx.Err()` after every interceptor and after `Forward`; when it is set, the call is denied with `gateway.cancelled` whatever the stage returned, so an interceptor that returns `ctx.Err()` is never a stage error and never reaches fail-open (step 7). Recorders still run (step 14).
13. **Concurrency.** A `Pipeline` serves many calls concurrently. A `CallContext` belongs to one call. Recorders must copy what they need before returning and must not keep a pointer to `cc`.
14. **Recording (stage 7).** Recorders run once per call, in a fixed order, with their own context:
    - **Context.** Recorders get `context.WithoutCancel(ctx)` with a timeout of `Options.RecordTimeout` (default 2 s) for all recorders together. A client that disconnects or a request that times out after forwarding does not cancel the audit write.
    - **Order.** Primary recorders (the audit log) run first, then the others (telemetry, export queues), each group in registration order. Each recorder receives the `Outcome` by value.
    - **Errors.** A recorder error, panic or timeout denies the call **in every mode, including shadow and fail-open**. If a primary recorder fails, the outcome becomes `Deny("audit.unavailable", ...)` before the remaining recorders run, so telemetry records the final decision. Non-primary recorders must never return an error (they buffer); if one does, the call is still denied and an `ERROR` log with the trace ID records the override, because the audit event was already written with the earlier decision.
    - **Limits.** A recorder failure after forwarding withholds the result from the agent, but the side effect at the MCP server has already happened. The pre-forward `Ready` check (step 9) makes that case rare; when it happens, the `ERROR` log line with the trace ID, user, server and tool is the remaining record, and `agentgate_audit_write_errors_total` lets an alert fire.
15. **Method routing (amended).** The pipeline, not each interceptor, decides which stages run for a method, so a detector that forgets to check `cc.Method` cannot open a path. The route also depends on whether the message is a request or a notification; the full table is in [ADR-005](ADR-005-mcp-protocol-eras.md), rule 8:
    - `tools/call` and `tools/list` as requests: all stages. Interceptors that have nothing to check for a method (for example the argument scanner on `tools/list`) return `Allow()`.
    - `tools/call` and `tools/list` as notifications: denied after stage 1 (`gateway.notification_not_allowed`), recorded, never forwarded.
    - `initialize` and `server/discover`: stage 1, forwarding (with the pre-forward audit check), stage 6 and the recorders. Their results can carry `instructions` for the model.
    - `ping`, `notifications/initialized`, `notifications/cancelled`: stage 1, then forwarding (with the pre-forward audit check) and the recorders. Stages 2 to 6 do not run.
    - The messages that skip stage 4 carry only `params` that the gateway built itself.
    - Any other method, including `resources/*`, `prompts/*`, `completion/*` and unknown methods: denied after stage 1 and before stage 2 with `Deny("gateway.method_not_allowed", ...)`. A denied notification is dropped (notifications have no response) and recorded. The list is fixed in v1; a later ADR adds methods when their content is inspected.

### How the spec's stages map to interceptors

| Stage | Interceptor or recorder | Package | Built by |
| --- | --- | --- | --- |
| 1 Authenticate (`StageAuthenticate`) | `identity` | `internal/identity` | T-08 (static keys), T-20 (OIDC, mTLS) |
| 2 Verify pin (`StageVerifyPin`) | `pinning` | `internal/pinning` | T-16 |
| 3 Policy (`StagePolicy`) | `ratelimit`, then `detect.session`, then `policy` | `internal/ratelimit`, `internal/detect`, `internal/policy` | T-12, T-18; behavioural layer (follow-up, see [DECISIONS.md](../DECISIONS.md)); T-08, T-09, T-15 |
| 4 Scan arguments (`StageScanArguments`) | `detect.arguments` | `internal/detect` | T-10, T-11, T-21 |
| 5 Forward or hold (`StageForward`) | `approval`; forwarding by the `Forwarder` | `internal/approval`, `internal/proxy` | T-19; T-05, T-06 |
| 6 Scan result (`StageScanResult`) | `detect.result`; for `tools/list` also `pinning.definitions` and `policy.filter` | `internal/detect`, `internal/pinning`, `internal/policy` | T-10, T-11, T-21, T-24; T-16; T-08, T-15 |
| 7 Record (`StageRecord`) | `audit` (primary), `telemetry` (Recorders) | `internal/audit`, `internal/telemetry` | T-07, T-23; T-22 |

A stage is allowed to be empty: until T-16, nothing runs at stage 2, and the order of the others is unchanged. Until the behavioural layer is built, `detect.session` is not registered and `cc.SessionFlags` is empty.

`detect.session` loads the session's flags (for example `returned_secret`) from `internal/state` into `cc.SessionFlags`, so policy at stage 3 can use them. The result scanner at stage 6 sets new flags in the store when a finding calls for it.

### How detectors fit in

**Amended (T-10).** `detect.NewScanners(cfg.Detectors.Injection, logger)` returns the interceptors `detect.arguments` and `detect.result`, or none when the detector is off. An error stops the start. All scans of one call share a time limit, and a gateway process runs only some scans at once; a call that runs out of time gets a deny decision with `detect.timeout` and not an error, so fail-open does not cover it. The normaliser is `internal/detect/normalise`, the rules engine `internal/detect/signature`; neither imports another package of `internal/`, apart from `signature`, which imports `normalise`. The `Text` type and the `Detector` interface below are not built: with one detector they would add nothing. T-11 brings the second one and decides on the interface and on offsets.

`internal/detect` exposes one small interface and composes detectors into the scanning interceptors. The `Text` type and the normaliser that builds it live in the leaf package `internal/detect/text`, so detector sub-packages (`detect/signature`, `detect/secrets`, ...) import `detect/text` and `pipeline` only, and `detect` imports the sub-packages without a cycle.

```go
package text

// Text is one string value from the payload, already normalised,
// with the mapping back to offsets in the original string.
// New (the normaliser, T-10) is the only way to build one.
type Text struct {
	Pointer    string // JSON Pointer of the value
	Original   string
	Normalised string
	offsets    []int // normalised byte offset -> original byte offset (T-10)
}

// New normalises original (NFKC, zero-width and bidi removal, decoding).
func New(pointer, original string) (Text, error)

// Span maps a span in Normalised to a span in Original, widening it to the
// whole encoded segment when the match lies inside decoded content.
func (t Text) Span(start, end int) pipeline.Span
```

```go
package detect

// Detector finds one class of problem in text. Implementations are pure
// and safe for concurrent use; sidecar clients honour ctx deadlines.
// Returned spans are relative to in.Normalised; the scanner maps them to
// the original string with in.Span before recording the detection.
// Detect returns an error made with pipeline.Unavailable when a
// dependency (sidecar, rule pack) is unavailable; any other error means
// the input cannot be processed, and the scanner denies the call with
// "detect.unprocessable".
type Detector interface {
	Name() string
	Detect(ctx context.Context, in text.Text) ([]pipeline.Detection, error)
}
```

The scanner interceptor walks every string value in the payload, normalises it once, runs the enabled detectors, maps each span to the original string, records each score with `cc.AddRisk`, and maps findings to a verdict using the configured action and threshold (`detectors.injection: { threshold: 0.8, action: deny }`), raised to at least `redact` when `cc.RedactFindings()` is set. If any finding is to be redacted, the interceptor builds the redacted payload and returns `Redact(...)`. Errors follow the contract of `Run` step 5:

- `text.New` fails, or a detector returns an error that is not marked with `pipeline.Unavailable`: the content cannot be processed, and the interceptor returns `Deny("detect.unprocessable", ...)` for required and optional detectors alike.
- A value exceeds a detector's input limit: `Deny("detect.too_large", ...)`, checked before any sidecar call.
- A required detector is unavailable: the interceptor returns the marked error (deny, or `allow` under fail-open). It returns that error itself, or a new `Unavailable(...)` around its text; it does not join the errors of several detectors, and it returns the `deny` when any detector reported a content failure.
- An optional detector is unavailable: a `Detection` with `Err` set, and the stage continues (ADR-003).

### Minimal usage sketch

```go
p, err := pipeline.New(
	opts, // pipeline.Options built from the configuration (mode, fail_open)
	[]pipeline.Interceptor{
		identity.NewStatic(cfg.Agents),          // stage 1
		ratelimit.New(store, cfg.Limits),        // stage 3, registered first
		policy.NewInterceptor(evaluator),        // stage 3
		injection[0],                            // stage 4, from detect.NewScanners (amended, T-10)
		injection[1],                            // stage 6
	},
	[]pipeline.Recorder{auditLog, metrics}, // stage 7; auditLog is a PrimaryRecorder
)
if err != nil {
	return fmt.Errorf("build pipeline: %w", err)
}

// In the transport, per JSON-RPC request. NewCall checks version and era and
// builds the CallContext from the body.
cc, refusal := proxy.NewCall(msg, conn, pipeline.Credentials{APIKey: key}, traceID, now)
if refusal != nil {
	return jsonrpc.NewErrorResponse(req.ID, refusal)
}
out := p.Run(ctx, cc, upstream) // upstream implements pipeline.Forwarder
return proxy.Response(req.ID, traceID, out) // the result, or a JSON-RPC error: "blocked: <reason>"
```

### Tests T-04 must include

From the task plan's acceptance criteria, plus the rules above:

| # | Case | Expected |
| --- | --- | --- |
| 1 | A stage-3 interceptor returns `deny` | Stages 4 to 6 and the Forwarder do not run; recorders run once; `Outcome.Decision` is deny with the stage's rule ID. |
| 2 | An interceptor panics | `deny` with `gateway.internal_error`; the test process does not crash; recorders run. |
| 3 | An interceptor returns an error (amended) | `deny` with `gateway.stage_error`; the reason is "<name> unavailable" for a marked error and "<name> failed" for any other; the error text is not in `Decision.Reason`. |
| 4 | A recorder panics or returns an error | The call is denied. |
| 5 | A request-chain stage returns `redact` | The next stage and the Forwarder see the new `Params` and `Arguments` (amended). |
| 6 | A response-chain stage returns `redact` | `Outcome.Result` is the redacted result. |
| 7 | `redact` without `Content` at stage 1, 2, 4, 5 or 6, or with invalid JSON, no object or another tool name at any stage (amended) | `deny` with `gateway.invalid_redact`. |
| 8 | Interceptors registered in shuffled order | Run order is 1, 2, 3, 4, 5, then 6, then recorders; registration order within a stage is kept. |
| 9 | A stage returns the zero `Decision{}` | `deny`. |
| 10 | `require_approval` with no stage-5 interceptor | `deny` with `approval.unavailable`. |
| 11 | `require_approval` resolved by a fake stage-5 interceptor that sets `ApprovedBy` (amended) | Allowed and forwarded; without `ApprovedBy` denied with `approval.unavailable`; a non-stage-5 interceptor cannot lower the verdict; with an earlier `redact`, the final verdict is `redact`. |
| 12 | Forwarder returns an `UpstreamError` with code 0, then one with code -32602 | Response chain skipped; `deny` with `upstream.unavailable`, then `upstream.error`; `UpstreamErr` set with the code; no retry; the server's message is not in `Decision.Reason`. |
| 13 | Shadow mode with a denying stage | All stages run, the call is forwarded, `Decision` is allow, `Evaluated` is deny, `Shadow` is true. |
| 14 | Shadow mode with a failing stage 1 | `deny` (authentication is always enforced). |
| 15 | Fail-open enabled (amended) | A stage-4 error made with `Unavailable` gives `allow` with `FailOpen` set; the same error wrapped again or joined with another one denies; an explicit `deny` from another stage still denies; expired fail-open denies; a stage-4 **panic** denies; a stage-1 error denies; `require_approval` from stage 3 with a stage-5 interceptor that returns an error denies; `require_approval` with no stage-5 interceptor denies (`approval.unavailable`); a primary recorder error denies; `Ready` failing denies. |
| 16 | Cancelled context | Cancelled before the request chain: `deny` with `gateway.cancelled`, Forwarder not called. Cancelled during stage 6 with fail-open enabled, the interceptor returning `ctx.Err()`: `deny` with `gateway.cancelled`, `FailOpen` false. Recorders run in both cases. |
| 17 | Timings | One `StageTiming` per interceptor and recorder that ran, measured with the injected clock. |
| 18 | `New` with a duplicate name, a nil interceptor, a stage outside 1-6, no stage-1 interceptor (amended) or no `PrimaryRecorder` | Error. |
| 19 | Credentials and payloads in logs | Before and after stage 1, none of these contain the test key, token or argument text: `slog` JSON and text handler output for `slog.Any("call", cc)` and `slog.Any("creds", cc.Credentials)`, `fmt.Sprintf` with `%v`, `%+v`, `%#v` and `%s` of `cc` and `cc.Credentials`, and `json.Marshal(cc)`. Credentials are empty after stage 1. |
| 20 | Concurrency | Many parallel `Run` calls under `-race` with shared interceptors. |
| 21 | Stage 3 returns `RedactFindings` | Not denied; payload unchanged at stage 3; a stage-4 finding configured as `allow` (logged only) is redacted; a finding configured as `deny` still denies; final verdict `redact`. |
| 22 | `PrimaryRecorder.Ready` returns an error, in enforce and in shadow mode | `deny` with `audit.unavailable`; Forwarder not called; recorders run. |
| 23 | The call's context is cancelled after forwarding | Recorders still run with a live context and write the event. |
| 24 | The primary recorder returns an error | Telemetry recorder runs after it and receives `deny` with `audit.unavailable`. |
| 25 | Shadow mode with a recorder error | `deny`. |
| 26 | Method routing (amended) | `ping` runs stage 1, the `Ready` check, forwarding and the recorders, and no stage-2 to stage-6 interceptor; `initialize` and `server/discover` also run stage 6; `tools/call` as a notification is denied and recorded, never forwarded; `resources/read` and an unknown method are denied with `gateway.method_not_allowed` and no stage-2 to stage-6 interceptor runs. |
| 27 | `ForwarderFunc` | Satisfies `Forwarder` (compile-time assertion). |
| 28 | `Outcome.Allowed` | True only for allow and redact; false for deny, `require_approval` and the zero value. |
| 29 | Fail-open enabled, failures caused by the call's content | A stage-3 interceptor returns `Deny("policy.eval_error", ...)` (as for a Rego conflict); a stage-4 interceptor returns `Deny("detect.unprocessable", ...)` (as for invalid UTF-8 or broken base64); a stage-6 interceptor returns an error that is not marked with `Unavailable`. Each is denied with its rule ID (`gateway.stage_error` for the plain error), `FailOpen` false, Forwarder not called for the stage-3 and stage-4 cases. |
| 30 | Shadow mode, Forwarder fails or the call is cancelled | `UpstreamError` with code 0: `Decision` deny with `upstream.unavailable`, `Allowed()` false, `Result` nil, `UpstreamErr` set; with code -32602: `upstream.error`; context cancelled during `Forward`: `gateway.cancelled`. In no case is the outcome allowed with an empty result. |

## Consequences

**Positive**

- Fail-closed behaviour lives in one place and is tested once; stage authors cannot forget it.
- The spec's order is enforced by `New`, not by wiring discipline. Which stages run for a method is decided by the pipeline too.
- Stage packages depend only on `internal/pipeline` (and their own dependencies), so they can be built and tested in parallel by different tasks, and no import cycles arise.
- Shadow mode, fail-open, audit ordering and timings are cross-cutting features implemented once in the pipeline.
- `CallContext` is a plain struct with raw JSON payloads, so `internal/pipeline` does not depend on the MCP message model and stays a leaf package.
- Credentials and payloads cannot reach a log through ordinary logging or formatting of the call.
- Fail-open applies only to errors marked with `Unavailable`. Crafted input produces a decision or an unmarked error, both of which deny, so it cannot trigger fail-open; an interceptor that forgets to classify a failure fails closed.

**Negative**

- Interceptors receive a mutable `*CallContext`; the ownership rules are only partly enforced by the type system. Review must check them.
- Payloads are `json.RawMessage`; stages that need typed access decode them with `internal/mcp` helpers, which costs a parse per stage. If profiling shows this matters, T-04 or a later task can cache one decoded view on the `CallContext`.
- A held approval occupies a goroutine and a connection for up to `approvals.timeout_seconds`, and the transport's request timeout must be longer than that. This is acceptable for the expected volume and is bounded by the timeout.
- Stage authors must classify failures: an unavailable dependency is returned with `Unavailable`, everything else is a `Deny` with a rule ID. A dependency error that is not marked is safe (it denies) but loses the benefit of fail-open during an incident; tests per stage check the marking.
- The audit write after forwarding can still fail after the side effect has happened. The pre-forward `Ready` check makes this rare but cannot rule it out without a two-phase (intent, then result) audit record, which would double the audit writes per call.

**Follow-up**

- T-04 implements this package with the tests above, at least 80% coverage, and a benchmark of an empty pipeline (target: under 5 µs per call).
- T-04 adds an import rule (`depguard` in `.golangci.yml`) that forbids `internal/pipeline` from importing other `internal/` packages and stage packages from importing each other (see [Package dependency rules](../ARCHITECTURE.md#package-dependency-rules)).
- T-06 adds a circuit breaker per HTTP upstream in the Forwarder (amended).
- T-10, T-11, T-15, T-16, T-21 and T-24 include the content-failure cases under fail-open in their acceptance tests (malformed or adversarial payloads, oversized values, an unparsable tool definition, a Rego conflict, an undefined decision), each expecting `deny` with its rule ID, and use `Unavailable` only for unavailable dependencies (sidecar, Redis, bundle or rule pack not loaded).
- T-07 adds `outcome: upstream_error` to the audit event; T-22 keeps upstream errors out of the policy-deny counts.
- If audit records ever have to cover side effects without exception, a later ADR adds an intent record written before forwarding.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| `net/http`-style middleware (`func(next Handler) Handler`) | Familiar, but each stage controls whether `next` runs, so fail-closed behaviour, ordering, shadow mode and timings would be re-implemented (and possibly forgotten) in every stage. |
| One monolithic `Decide` function | Simple at first, but every later task would edit the same function; no isolation, no parallel development, hard to test stages alone. |
| Stages communicate through an untyped `map[string]any` | Flexible, but loses type safety and makes the policy input and audit event schema implicit. |
| Interceptors return a new `CallContext` (immutable style) | Cleaner ownership, but copies arguments and results per stage on the hot path; the redact-through-`Decision.Content` rule gives the important guarantee (single point of payload change) without the copies. |
| Audit intent record before every forward | Closes the gap between the side effect and the audit write, but doubles audit writes on the hot path. The `Ready` check gives most of the benefit without a second write per call. |
