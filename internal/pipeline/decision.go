// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// Verdict is the outcome of one stage or of the whole call.
// The zero value is VerdictUnspecified, which the pipeline treats as deny,
// so a forgotten field can never allow a call.
type Verdict uint8

// Verdicts.
const (
	VerdictUnspecified     Verdict = iota // invalid; treated as deny
	VerdictAllow                          // continue
	VerdictRedact                         // continue with Decision.Content replacing the payload; at stage 3 without Content an obligation
	VerdictRequireApproval                // continue; must be resolved by stage 5 or the call is denied
	VerdictDeny                           // stop (short-circuit in enforce mode)
)

// String returns the wire name used in audit events and policy: "allow",
// "redact", "require_approval", "deny" ("unspecified" for the zero value and
// for any value that is not defined).
func (v Verdict) String() string {
	switch v {
	case VerdictAllow:
		return "allow"
	case VerdictRedact:
		return "redact"
	case VerdictRequireApproval:
		return "require_approval"
	case VerdictDeny:
		return "deny"
	default:
		return "unspecified"
	}
}

// severity orders verdicts for merging: allow < redact < require_approval <
// deny. Every other value has the severity of deny.
func (v Verdict) severity() int {
	switch v {
	case VerdictAllow:
		return 1
	case VerdictRedact:
		return 2
	case VerdictRequireApproval:
		return 3
	default:
		return 4
	}
}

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
	// params object (request chain) or result (response chain). It is required
	// for VerdictRedact at every stage except stage 3, where a redact decision
	// without Content is an obligation (see RedactFindings). It is ignored for
	// other verdicts, and always nil in an Outcome.
	Content json.RawMessage `json:"-"`
}

// Allow lets the call continue.
func Allow() Decision { return Decision{Verdict: VerdictAllow} }

// Deny blocks the call.
func Deny(ruleID, reason string) Decision {
	return Decision{Verdict: VerdictDeny, RuleID: ruleID, Reason: reason}
}

// RequireApproval holds the call for a human decision at stage 5.
func RequireApproval(ruleID, reason string) Decision {
	return Decision{Verdict: VerdictRequireApproval, RuleID: ruleID, Reason: reason}
}

// Redact lets the call continue with content as the new payload. The pipeline
// copies content and checks that it is a JSON object that names the same tool.
func Redact(content json.RawMessage, ruleID, reason string, ds ...Detection) Decision {
	return Decision{Verdict: VerdictRedact, RuleID: ruleID, Reason: reason, Detections: ds, Content: content}
}

// RedactFindings is the stage-3 (policy) form of redact: allow the call, but
// mask every finding of the scanners at stages 4 and 6. It carries no
// Content. Returned at any other stage, it is a stage bug (deny).
func RedactFindings(ruleID, reason string) Decision {
	return Decision{Verdict: VerdictRedact, RuleID: ruleID, Reason: reason}
}

// LogValue implements slog.LogValuer: verdict, rule and reason only.
func (d Decision) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("verdict", d.Verdict.String()),
		slog.String("rule", d.RuleID),
		slog.String("reason", d.Reason),
	)
}

// Format implements fmt.Formatter with the same fields for every verb.
func (d Decision) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, fmt.Sprintf("decision{verdict=%s rule=%q reason=%q}", d.Verdict, d.RuleID, d.Reason))
}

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

	Shadow      bool            // true when shadow mode did not enforce Evaluated (audit: would_deny etc.)
	FailOpen    bool            // true when fail-open let an error through; always false in shadow mode
	Result      json.RawMessage `json:"-"` // final, possibly redacted, result for the agent; nil when blocked and for a notification
	UpstreamErr *UpstreamError  `json:"-"` // set when the Forwarder failed; Decision is then deny
}

// Allowed reports whether the transport may return Result to the agent:
// true only when Decision.Verdict is allow or redact. Every other value,
// including VerdictUnspecified, is a block.
func (o Outcome) Allowed() bool {
	return o.Decision.Verdict == VerdictAllow || o.Decision.Verdict == VerdictRedact
}

// upstreamCode returns the server's error code, 0 when there is none.
func (o Outcome) upstreamCode() int {
	if o.UpstreamErr == nil {
		return 0
	}
	return o.UpstreamErr.Code
}

// LogValue implements slog.LogValuer. It never includes the result or the text
// of an upstream error.
func (o Outcome) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Attr{Key: "decision", Value: o.Decision.LogValue()},
		slog.Attr{Key: "evaluated", Value: o.Evaluated.LogValue()},
		slog.Bool("shadow", o.Shadow),
		slog.Bool("fail_open", o.FailOpen),
		slog.Bool("upstream_error", o.UpstreamErr != nil),
		slog.Int("upstream_code", o.upstreamCode()),
	)
}

// Format implements fmt.Formatter with the same fields for every verb.
func (o Outcome) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, fmt.Sprintf("outcome{decision=%s evaluated=%s shadow=%t fail_open=%t upstream_error=%t upstream_code=%d}",
		o.Decision, o.Evaluated, o.Shadow, o.FailOpen, o.UpstreamErr != nil, o.upstreamCode()))
}

// merged is a running decision. A require_approval is kept apart from the best
// other decision, so that an approval falls back to that one.
type merged struct {
	best     Decision
	approval Decision
	pending  bool
}

// add merges d: the more severe verdict wins, and at equal severity the first
// one stays.
func (m *merged) add(d Decision) {
	if d.Verdict == VerdictRequireApproval {
		if !m.pending {
			m.approval, m.pending = d, true
		}
		return
	}
	if d.Verdict.severity() > m.best.Verdict.severity() {
		m.best = d
	}
}

func (m *merged) denied() bool {
	return m.best.Verdict.severity() == VerdictDeny.severity()
}

func (m *merged) decision() Decision {
	if m.pending && !m.denied() {
		return m.approval
	}
	return m.best
}
