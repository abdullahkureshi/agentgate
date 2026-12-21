// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"time"
	"unicode/utf8"
)

// Identity is the authenticated caller, set by stage 1.
type Identity struct {
	User   string   // human the agent acts for, e.g. "alice@example.com"
	Agent  string   // agent client, e.g. "claude-code"; required
	Groups []string // used by policy, e.g. "developers"; read-only after stage 1
	AuthBy string   // "api_key", "oidc", "mtls"
}

// RateInfo is the caller's recent activity, filled by the rate limiter for
// policy input.
type RateInfo struct {
	CallsLastMinute int
	CallsToday      int
	BudgetUsedToday float64 // EUR; 0 unless per-tool prices are configured
}

// StageTiming is how long one interceptor or recorder took.
type StageTiming struct {
	Name     string
	Stage    Stage
	Duration time.Duration
	FailOpen bool // this interceptor's error was let through by fail-open; false in shadow mode
}

// CallContext carries one MCP message through the pipeline. It is owned by one
// goroutine for the duration of Run and is not safe for concurrent use.
// Interceptors write only the fields their stage owns and change the payload
// only by returning a Redact decision. Handle it through a pointer.
type CallContext struct {
	// Set by the transport before Run.
	TraceID         string          // W3C trace ID, 32 lowercase hex characters
	RequestID       string          // JSON-RPC id, rendered as a string for audit; empty for a notification
	Received        time.Time       // when the transport read the message
	Method          string          // "tools/call", "tools/list", "initialize", ...
	Notification    bool            // the message has no id and gets no response
	ProtocolVersion string          // accepted MCP revision of the message
	Connection      string          `json:"-"` // connection ID made by the gateway; empty for modern HTTP. Never logged
	BoundSession    string          `json:"-"` // Session of the call that opened this connection; empty when none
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
	Risk         map[string]float64 // stages 2, 4 and 6 through AddRisk: label -> highest score
	ApprovedBy   string             // stage 5; kept only when it approved a pending call

	// Set by the pipeline.
	Session    string          // SessionKey(Identity, Connection), after stage 1
	Result     json.RawMessage `json:"-"` // upstream result, after forwarding. Can hold a blocked result: never log it
	Direction  Direction
	Detections []Detection // all detections, in stage order
	Timings    []StageTiming
	Upstream   time.Duration // time spent waiting for the MCP server

	verdict        Verdict // enforced verdict so far
	redactFindings bool    // set by a stage-3 RedactFindings decision
}

// Payload returns the content the current direction inspects: Params in the
// request chain, Result in the response chain. The bytes are read-only.
func (cc *CallContext) Payload() json.RawMessage {
	if cc.Direction == DirectionResponse {
		return cc.Result
	}
	return cc.Params
}

// Verdict returns the merged enforced verdict so far; stage 5 uses it to see a
// pending approval. In shadow mode it is allow, so nobody is asked.
func (cc *CallContext) Verdict() Verdict { return cc.verdict }

// RedactFindings reports whether policy asked for every finding to be masked.
// The scanners at stages 4 and 6 read it.
func (cc *CallContext) RedactFindings() bool { return cc.redactFindings }

// AddRisk records a score under a label, keeping the highest value. The score
// is clamped to 0..1, and a score that is not a number counts as 1.
func (cc *CallContext) AddRisk(label string, score float64) {
	switch {
	case math.IsNaN(score) || score > 1:
		score = 1
	case score < 0:
		score = 0
	}
	if cc.Risk == nil {
		cc.Risk = make(map[string]float64)
	}
	if old, ok := cc.Risk[label]; !ok || score > old {
		cc.Risk[label] = score
	}
}

// maxLoggedBytes bounds each value of the call that the client chooses.
const maxLoggedBytes = 128

// LogValue implements slog.LogValuer. It returns a curated group and never
// includes Credentials, Connection, payloads or detection spans. The request
// ID, the method and the tool name come from the client and are cut.
func (cc *CallContext) LogValue() slog.Value {
	if cc == nil {
		return slog.StringValue("<nil>")
	}
	return slog.GroupValue(
		slog.String("trace_id", cc.TraceID),
		slog.String("request_id", cut(cc.RequestID, maxLoggedBytes)),
		slog.String("method", cut(cc.Method, maxLoggedBytes)),
		slog.String("session", cc.Session),
		slog.String("server", cc.Server),
		slog.String("tool", cut(cc.Tool, maxLoggedBytes)),
		slog.Group("identity", slog.String("user", cc.Identity.User), slog.String("agent", cc.Identity.Agent)),
		slog.String("verdict", cc.verdict.String()),
	)
}

// Format implements fmt.Formatter with the same curated fields for every
// verb, so fmt.Sprintf("%+v", cc) cannot print credentials or payloads.
func (cc *CallContext) Format(f fmt.State, _ rune) {
	if cc == nil {
		_, _ = io.WriteString(f, "<nil>")
		return
	}
	_, _ = io.WriteString(f, fmt.Sprintf("call{trace_id=%q request_id=%q method=%q session=%q server=%q tool=%q identity.user=%q identity.agent=%q verdict=%s}",
		cc.TraceID, cut(cc.RequestID, maxLoggedBytes), cut(cc.Method, maxLoggedBytes), cc.Session, cc.Server,
		cut(cc.Tool, maxLoggedBytes), cc.Identity.User, cc.Identity.Agent, cc.verdict))
}

// cut shortens s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sessionKeyTag separates these hashes from any other use and carries the
// version of the format.
const sessionKeyTag = "agentgate-session-v1"

// SessionKey returns "s-" and 32 hex digits: the first 16 bytes of SHA-256
// over a version tag, User, Agent and connection, each with its length in
// front, so no two different inputs run together.
func SessionKey(id Identity, connection string) string {
	var b []byte
	for _, s := range []string{sessionKeyTag, id.User, id.Agent, connection} {
		b = binary.BigEndian.AppendUint64(b, uint64(len(s)))
		b = append(b, s...)
	}
	sum := sha256.Sum256(b)
	return "s-" + hex.EncodeToString(sum[:16])
}
