// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

func recordOne(t *testing.T, cc *pipeline.CallContext, out pipeline.Outcome) string {
	t.Helper()
	var buf bytes.Buffer
	r := newTestRecorder(t, &buf)
	if err := r.Record(context.Background(), cc, out); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, buf.String(), 1, 1)
	return callLines(buf.String())[0]
}

// TestEventFormat fixes the documented format, the order of members included.
func TestEventFormat(t *testing.T) {
	cc := testCall("push_files")
	cc.ToolHash = "sha256:9c1e"
	cc.ApprovedBy = "secops-oncall"
	cc.Risk = map[string]float64{"a": 0.2, "b": 0.42}
	cc.Upstream = 4 * time.Millisecond
	cc.Timings = []pipeline.StageTiming{
		{Name: "policy", Stage: pipeline.StagePolicy, Duration: time.Millisecond},
		{Name: "approval", Stage: pipeline.StageForward, Duration: 2 * time.Millisecond},
	}
	cc.Detections = []pipeline.Detection{
		{Detector: "signature", RuleID: "inj-1", Label: "prompt_injection", Score: 0.9, Action: pipeline.VerdictRedact,
			Span: pipeline.Span{Pointer: "/arguments/" + fakeKey, Start: 3, End: 9}},
		{Detector: "ml", Err: "dial " + fakeKey},
	}
	var buf bytes.Buffer
	r := newTestRecorder(t, &buf)
	buf.Reset()
	r.chain = chain{id: "c-00000000000000000000000000000000", hash: genesis("c-00000000000000000000000000000000")}
	if err := r.Record(context.Background(), cc, denied("tools.deny", "not <allowed> & logged")); err != nil {
		t.Fatal(err)
	}
	want := `{"chain_id":"c-00000000000000000000000000000000","seq":1,"time":"2026-12-24T09:14:22.481Z","event":"tool_call",` +
		`"trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","request_id":"7","method":"tools/call","protocol_version":"2025-11-25",` +
		`"actor":{"user":"alice@example.com","agent":"claude-code","session":"s-81f2"},` +
		`"target":{"server":"github","tool":"push_files","tool_hash":"sha256:9c1e"},"mode":"enforce","outcome":"deny","decision":"deny",` +
		`"rule":"tools.deny","reason":"not <allowed> & logged","fail_open":false,"approved_by":"secops-oncall",` +
		`"detections":[{"type":"signature","rule":"inj-1","label":"prompt_injection","score":0.9,"action":"redact"},` +
		`{"type":"ml","rule":"","label":"","score":0,"action":"unspecified","unavailable":true}],` +
		`"risk_score":0.42,"latency_ms":{"gateway":4,"upstream":4,"approval":2},"mitre_atlas":["AML.T0051"],` +
		`"prev_hash":"` + genesis("c-00000000000000000000000000000000") + `"}`
	if got := unseal(strings.TrimSuffix(buf.String(), "\n")); got != want {
		t.Errorf("event =\n%s\nwant\n%s", got, want)
	}
}

func TestOutcomes(t *testing.T) {
	d, a := pipeline.Deny("r", "why"), pipeline.Allow()
	tests := []struct {
		name string
		out  pipeline.Outcome
		want map[string]any
	}{
		{"allow", allowed(), map[string]any{"outcome": "allow", "decision": "allow", "rule": "", "evaluated": nil}},
		{"redact", pipeline.Outcome{Decision: pipeline.RedactFindings("p", "mask"), Evaluated: pipeline.RedactFindings("p", "mask")}, map[string]any{"outcome": "allow", "decision": "redact", "rule": "p", "evaluated": nil}},
		{"deny", denied("r", "why"), map[string]any{"outcome": "deny", "decision": "deny", "rule": "r", "reason": "why", "evaluated": nil}},
		{"zero", pipeline.Outcome{}, map[string]any{"outcome": "deny", "decision": "unspecified"}},
		{"shadow", pipeline.Outcome{Decision: a, Evaluated: d, Shadow: true}, map[string]any{"outcome": "allow", "decision": "allow",
			"evaluated": map[string]any{"decision": "deny", "rule": "r", "reason": "why"}}},
		{"fail open", pipeline.Outcome{Decision: a, Evaluated: d, FailOpen: true}, map[string]any{"fail_open": true,
			"evaluated": map[string]any{"decision": "deny", "rule": "r", "reason": "why"}}},
		{"upstream", pipeline.Outcome{Decision: d, Evaluated: d, UpstreamErr: &pipeline.UpstreamError{Code: -32602}},
			map[string]any{"outcome": "upstream_error", "decision": "deny", "upstream_code": -32602.0, "evaluated": nil}},
		{"shadow, denied for another reason", pipeline.Outcome{Decision: pipeline.Deny("upstream.error", "it failed"), Evaluated: d, UpstreamErr: &pipeline.UpstreamError{Code: 1}},
			map[string]any{"outcome": "upstream_error", "rule": "upstream.error", "evaluated": map[string]any{"decision": "deny", "rule": "r", "reason": "why"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := decode(t, recordOne(t, testCall("x"), tt.out))
			for k, want := range tt.want {
				g, _ := json.Marshal(got[k])
				w, _ := json.Marshal(want)
				if !bytes.Equal(g, w) {
					t.Errorf("%s = %s, want %s", k, g, w)
				}
			}
		})
	}
}

// TestNothingSensitive fills every field that must not be logged with a fake
// key.
func TestNothingSensitive(t *testing.T) {
	raw := json.RawMessage(`{"k":"` + fakeKey + `"}`)
	cc := testCall("x")
	cc.Connection, cc.BoundSession = fakeKey, fakeKey
	cc.Params, cc.Arguments, cc.Result = raw, raw, raw
	cc.Identity.Groups = []string{fakeKey}
	cc.SessionFlags = []string{fakeKey}
	cc.Risk = map[string]float64{fakeKey: 1}
	cc.Detections = []pipeline.Detection{{Detector: "secrets", Err: fakeKey, Span: pipeline.Span{Pointer: "/" + fakeKey}}}
	out := denied("upstream.error", "the MCP server returned an error")
	out.Decision.Content, out.Result = raw, raw
	out.UpstreamErr = &pipeline.UpstreamError{Code: 1, Message: fakeKey, Err: errors.New(fakeKey),
		Reply: &pipeline.Reply{Message: fakeKey, Data: raw}}
	if line := recordOne(t, cc, out); strings.Contains(line, fakeKey) {
		t.Errorf("the event holds a value that must not be logged: %s", line)
	}
}

// TestForgedLines: strings that the client chooses stay inside their value.
func TestForgedLines(t *testing.T) {
	forged := testLog(t, 1)[0]
	for _, s := range []string{
		"x\n" + forged[:60], "x\r\n{}", "x\u2028y\u2029z\u0085", "\x1b[2J\u009b2J", "a\u202eb", "\x00\x7f\xff\xfe",
		`","decision":"allow`, `x"}` + "\n", "\U0001F600 \u0645\u0644\u0641", `\n\u000a`,
	} {
		cc := testCall(s)
		cc.RequestID, cc.Method, cc.Identity.Agent, cc.Identity.User = s, s, s, s
		line := recordOne(t, cc, denied(s, s))
		for i := range len(line) {
			if line[i] < 0x20 || line[i] > 0x7e {
				t.Fatalf("byte %#x in the line for %q", line[i], s)
			}
		}
		m := decode(t, line)
		if want := strings.ToValidUTF8(s, "\ufffd"); !strings.Contains(s, "\xff") && m["target"].(map[string]any)["tool"] != want {
			t.Errorf("tool = %q, want %q", m["target"].(map[string]any)["tool"], want)
		}
		if m["decision"] != "deny" {
			t.Errorf("decision = %v for %q", m["decision"], s)
		}
	}
}

// TestLongValues: the longest possible event stays far below the limit of
// Verify, and says what was cut.
func TestLongValues(t *testing.T) {
	for _, s := range []string{strings.Repeat("a", 1<<20), strings.Repeat("\x01", 1<<16), strings.Repeat("\u00e9", 1<<16), strings.Repeat("\x80", 1<<16)} {
		cc := testCall(s)
		cc.TraceID, cc.RequestID, cc.Method, cc.ProtocolVersion, cc.Session, cc.Server, cc.ToolHash, cc.ApprovedBy = s, s, s, s, s, s, s, s
		cc.Identity = pipeline.Identity{User: s, Agent: s}
		for range 5000 {
			cc.Detections = append(cc.Detections, pipeline.Detection{Detector: s, RuleID: s, Label: s, Action: pipeline.VerdictAllow})
		}
		out := pipeline.Outcome{Decision: pipeline.Deny(s, s), Evaluated: pipeline.Deny(s, s), Shadow: true}
		line := recordOne(t, cc, out)
		if len(line) > maxLineBytes/8 {
			t.Errorf("event has %d bytes", len(line))
		}
		m := decode(t, line)
		if n := len(m["truncated"].([]any)); n != 18 {
			t.Errorf("truncated = %v", m["truncated"])
		}
		if m["method"] == "" || m["detections_omitted"] != 5000.0-maxDetections {
			t.Errorf("method %q, omitted %v", m["method"], m["detections_omitted"])
		}
	}
}

// TestManyDetections: a flood of harmless hits does not hide the severe one,
// and the detections of the call keep their order.
func TestManyDetections(t *testing.T) {
	cc := testCall("x")
	for range 100 {
		cc.Detections = append(cc.Detections, pipeline.Detection{RuleID: "noise", Score: 1, Action: pipeline.VerdictAllow})
	}
	cc.Detections = append(cc.Detections, pipeline.Detection{RuleID: "real", Label: "prompt_injection", Score: 0.1, Action: pipeline.VerdictDeny})
	before := slices.Clone(cc.Detections)
	m := decode(t, recordOne(t, cc, allowed()))
	ds := m["detections"].([]any)
	if len(ds) != maxDetections || ds[0].(map[string]any)["rule"] != "real" || m["mitre_atlas"] == nil {
		t.Errorf("detections = %v", ds)
	}
	if !slices.Equal(before, cc.Detections) {
		t.Error("the detections of the call changed")
	}
}

// TestAtlasTag: the detector adds the category to the label.
func TestAtlasTag(t *testing.T) {
	for label, want := range map[string]bool{
		"prompt_injection": true, "prompt_injection.secrecy": true, "prompt_injections": false, "secret.aws": false, "": false,
	} {
		cc := testCall("x")
		cc.Detections = []pipeline.Detection{{RuleID: "r", Label: label}}
		if m := decode(t, recordOne(t, cc, allowed())); (m["mitre_atlas"] != nil) != want {
			t.Errorf("label %q: mitre_atlas = %v", label, m["mitre_atlas"])
		}
	}
}

// TestOddNumbers: no value of a stage can make an event impossible to encode.
func TestOddNumbers(t *testing.T) {
	cc := testCall("x")
	cc.Received = testNow.Add(time.Hour)
	cc.Upstream = -time.Second
	cc.Risk = map[string]float64{"nan": math.NaN(), "inf": math.Inf(1), "neg": math.Inf(-1)}
	for _, s := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 7} {
		cc.Detections = append(cc.Detections, pipeline.Detection{Score: s})
	}
	m := decode(t, recordOne(t, cc, allowed()))
	for i, want := range []float64{1, 1, 0, 1} {
		if got := m["detections"].([]any)[i].(map[string]any)["score"]; got != want {
			t.Errorf("score of detection %d = %v, want %v", i, got, want)
		}
	}
	if m["risk_score"] != 1.0 || m["latency_ms"].(map[string]any)["gateway"] != 0.0 {
		t.Errorf("risk %v, latency %v", m["risk_score"], m["latency_ms"])
	}
	// NaN alone, because infinity counts as 1 too.
	cc.Risk = map[string]float64{"nan": math.NaN()}
	if m := decode(t, recordOne(t, cc, allowed())); m["risk_score"] != 1.0 {
		t.Errorf("risk of NaN = %v, want 1", m["risk_score"])
	}
	// Without the time of receipt, the timings of the stages count.
	cc = &pipeline.CallContext{Timings: []pipeline.StageTiming{{Stage: pipeline.StagePolicy, Duration: 1500 * time.Microsecond}}}
	m = decode(t, recordOne(t, cc, allowed()))
	if m["latency_ms"].(map[string]any)["gateway"] != 1.5 || m["event"] != "mcp_message" {
		t.Errorf("event = %v", m)
	}
}

func BenchmarkRecord(b *testing.B) {
	r, err := OpenFile(b.TempDir()+"/audit.log", testOptions())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	cc := testCall("push_files")
	cc.Detections = []pipeline.Detection{{Detector: "secrets", RuleID: "aws-access-key", Label: "aws_access_key", Score: 1, Action: pipeline.VerdictRedact}}
	out := allowed()
	b.ReportAllocs()
	for b.Loop() {
		if err := r.Record(context.Background(), cc, out); err != nil {
			b.Fatal(err)
		}
	}
}
