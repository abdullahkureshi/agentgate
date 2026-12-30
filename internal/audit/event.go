// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// Limits in bytes for the strings of an event, and for the number of
// detections. They bound the length of a line, see maxLineBytes.
const (
	maxShort      = 64
	maxName       = 128 // chosen by the client: request ID, method, tool
	maxIdentity   = 256
	maxReason     = 512
	maxDetections = 32
)

// timeFormat is RFC 3339 in UTC with milliseconds.
const timeFormat = "2006-01-02T15:04:05.000Z"

// event is what the recorder knows about a call. The chain members (chain_id,
// seq, events_lost, prev_hash, hash) are added by chain.line. It is filled
// field by field, never by encoding a CallContext.
type event struct {
	Time              string      `json:"time"`
	Event             string      `json:"event"`
	TraceID           string      `json:"trace_id"`
	RequestID         string      `json:"request_id,omitempty"`
	Method            string      `json:"method"`
	Notification      bool        `json:"notification,omitempty"`
	ProtocolVersion   string      `json:"protocol_version,omitempty"`
	Actor             actor       `json:"actor"`
	Target            target      `json:"target"`
	Mode              string      `json:"mode"`
	Outcome           string      `json:"outcome"`
	Decision          string      `json:"decision"`
	Rule              string      `json:"rule"`
	Reason            string      `json:"reason"`
	Evaluated         *evaluated  `json:"evaluated,omitempty"`
	FailOpen          bool        `json:"fail_open"`
	ApprovedBy        string      `json:"approved_by,omitempty"`
	Detections        []detection `json:"detections"`
	DetectionsOmitted int         `json:"detections_omitted,omitempty"`
	RiskScore         float64     `json:"risk_score"`
	LatencyMS         latency     `json:"latency_ms"`
	UpstreamCode      int         `json:"upstream_code,omitempty"`
	MitreAtlas        []string    `json:"mitre_atlas,omitempty"`
	Truncated         []string    `json:"truncated,omitempty"`
}

type actor struct {
	User    string `json:"user"`
	Agent   string `json:"agent"`
	Session string `json:"session"`
}

type target struct {
	Server   string `json:"server"`
	Tool     string `json:"tool"`
	ToolHash string `json:"tool_hash,omitempty"`
}

type evaluated struct {
	Decision string `json:"decision"`
	Rule     string `json:"rule"`
	Reason   string `json:"reason"`
}

type detection struct {
	Type        string  `json:"type"`
	Rule        string  `json:"rule"`
	Label       string  `json:"label"`
	Score       float64 `json:"score"`
	Action      string  `json:"action"`
	Unavailable bool    `json:"unavailable,omitempty"`
}

type latency struct {
	Gateway  float64 `json:"gateway"`
	Upstream float64 `json:"upstream"`
	Approval float64 `json:"approval,omitempty"`
}

// Values of "event" and "outcome".
const (
	eventToolCall   = "tool_call"
	eventMessage    = "mcp_message" // every other method
	eventChainStart = "chain_start" // not a call: the first event of a chain

	outcomeAllow         = "allow"
	outcomeDeny          = "deny"
	outcomeUpstreamError = "upstream_error" // blocked, but not by a decision
)

// chainStart is the first event of every chain. It has a type of its own,
// because it has no call, no decision and no outcome.
type chainStart struct {
	Time           string `json:"time"`
	Event          string `json:"event"`
	Mode           string `json:"mode"`
	GatewayVersion string `json:"gateway_version"`
}

func newChainStart(now time.Time, mode, version string) *chainStart {
	return &chainStart{
		Time:           now.UTC().Format(timeFormat),
		Event:          eventChainStart,
		Mode:           mode,
		GatewayVersion: shorten(cmp.Or(version, "unknown"), maxShort),
	}
}

// newEvent copies the loggable facts of a call. Text of the MCP server
// (UpstreamError.Message and Err), Detection.Err and Detection.Span stay out:
// the pointer of a span holds member names of the payload.
func newEvent(now time.Time, mode string, cc *pipeline.CallContext, out *pipeline.Outcome) *event {
	ev := &event{
		Time:         now.UTC().Format(timeFormat),
		Event:        eventMessage,
		Notification: cc.Notification,
		Mode:         mode,
		Outcome:      outcomeDeny,
		Decision:     out.Decision.Verdict.String(),
		FailOpen:     out.FailOpen,
		LatencyMS:    newLatency(now, cc),
	}
	if cc.Method == "tools/call" {
		ev.Event = eventToolCall
	}
	switch {
	case out.UpstreamErr != nil:
		ev.Outcome = outcomeUpstreamError
		ev.UpstreamCode = out.UpstreamErr.Code
	case out.Allowed():
		ev.Outcome = outcomeAllow
	}

	ev.TraceID = ev.cut("trace_id", cc.TraceID, maxShort)
	ev.RequestID = ev.cut("request_id", cc.RequestID, maxName)
	ev.Method = ev.cut("method", cc.Method, maxName)
	ev.ProtocolVersion = ev.cut("protocol_version", cc.ProtocolVersion, maxShort)
	ev.Actor.User = ev.cut("actor.user", cc.Identity.User, maxIdentity)
	ev.Actor.Agent = ev.cut("actor.agent", cc.Identity.Agent, maxIdentity)
	ev.Actor.Session = ev.cut("actor.session", cc.Session, maxShort)
	ev.Target.Server = ev.cut("target.server", cc.Server, maxName)
	ev.Target.Tool = ev.cut("target.tool", cc.Tool, maxName)
	ev.Target.ToolHash = ev.cut("target.tool_hash", cc.ToolHash, maxName)
	ev.Rule = ev.cut("rule", out.Decision.RuleID, maxName)
	ev.Reason = ev.cut("reason", out.Decision.Reason, maxReason)
	ev.ApprovedBy = ev.cut("approved_by", cc.ApprovedBy, maxIdentity)
	// The verdicts can be the same although shadow mode did not enforce a deny:
	// the call was forwarded and then failed. The rules tell them apart.
	if out.Shadow || out.FailOpen || out.Evaluated.Verdict != out.Decision.Verdict || out.Evaluated.RuleID != out.Decision.RuleID {
		ev.Evaluated = &evaluated{
			Decision: out.Evaluated.Verdict.String(),
			Rule:     ev.cut("evaluated.rule", out.Evaluated.RuleID, maxName),
			Reason:   ev.cut("evaluated.reason", out.Evaluated.Reason, maxReason),
		}
	}
	for _, score := range cc.Risk {
		ev.RiskScore = max(ev.RiskScore, unit(score))
	}
	ev.addDetections(cc.Detections)
	return ev
}

// addDetections keeps at most maxDetections, the ones with the most severe
// action first, so that many harmless hits cannot push out the one that counts.
func (ev *event) addDetections(ds []pipeline.Detection) {
	for i := range ds {
		if family, _, _ := strings.Cut(ds[i].Label, "."); family == "prompt_injection" { // the category follows
			ev.MitreAtlas = []string{"AML.T0051"}
			break
		}
	}
	if len(ds) > maxDetections {
		ev.DetectionsOmitted = len(ds) - maxDetections
		ds = slices.Clone(ds)
		slices.SortStableFunc(ds, func(a, b pipeline.Detection) int {
			return cmp.Or(cmp.Compare(b.Action, a.Action), cmp.Compare(unit(b.Score), unit(a.Score)))
		})
		ds = ds[:maxDetections]
	}
	ev.Detections = make([]detection, len(ds))
	for i, d := range ds {
		ev.Detections[i] = detection{
			Type:        ev.cut("detections.type", d.Detector, maxShort),
			Rule:        ev.cut("detections.rule", d.RuleID, maxName),
			Label:       ev.cut("detections.label", d.Label, maxShort),
			Score:       unit(d.Score),
			Action:      d.Action.String(),
			Unavailable: d.Err != "",
		}
	}
}

// newLatency splits the time since the message was read. Stage 5 only waits
// for a person, so its time is not latency of the gateway (ADR-004, step 11).
func newLatency(now time.Time, cc *pipeline.CallContext) latency {
	var approval, stages time.Duration
	for _, t := range cc.Timings {
		if t.Stage == pipeline.StageForward {
			approval += t.Duration
		} else {
			stages += t.Duration
		}
	}
	gateway := stages
	if !cc.Received.IsZero() {
		gateway = now.Sub(cc.Received) - cc.Upstream - approval
	}
	return latency{Gateway: millis(gateway), Upstream: millis(cc.Upstream), Approval: millis(approval)}
}

func millis(d time.Duration) float64 {
	return float64(max(d, 0).Microseconds()) / 1000
}

// unit clamps a score to 0..1. A score that is not a number counts as 1, as in
// CallContext.AddRisk, and could not be encoded.
func unit(score float64) float64 {
	if math.IsNaN(score) {
		return 1
	}
	return min(max(score, 0), 1)
}

// cut shortens s to at most n bytes and notes the field when it did.
func (ev *event) cut(field, s string, n int) string {
	short := shorten(s, n)
	if len(short) < len(s) && !slices.Contains(ev.Truncated, field) {
		ev.Truncated = append(ev.Truncated, field)
	}
	return short
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Do not split a character. In invalid UTF-8 there may be none to keep whole.
	for i := n; i > n-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return s[:n]
}

// encode returns an event as a JSON object in printable ASCII. No value can
// end the line or reach a terminal as a control or direction character.
func encode(ev any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return nil, fmt.Errorf("audit: encode event: %w", err)
	}
	return escapeNonASCII(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

// escapeNonASCII replaces DEL and every character above it with a \u escape.
// In JSON made by encoding/json they occur only inside strings.
func escapeNonASCII(b []byte) []byte {
	special := func(r rune) bool { return r >= 0x7f }
	i := bytes.IndexFunc(b, special)
	if i < 0 {
		return b
	}
	out := append(make([]byte, 0, len(b)+64), b[:i]...)
	for _, r := range string(b[i:]) {
		switch {
		case !special(r):
			out = append(out, byte(r))
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
	}
	return out
}
