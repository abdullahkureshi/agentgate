// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fakeKey    = "AKIAEXAMPLEEXAMPLE00"
	callParams = `{"name":"read_file","arguments":{"path":"/etc/hosts"},"_meta":{"x":1}}`
	callResult = `{"content":[{"type":"text","text":"hello"}]}`
)

var testStart = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

// trace records the order of events.
type trace struct {
	mu     sync.Mutex
	events []string
}

func (tr *trace) add(s string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.events = append(tr.events, s)
}

func (tr *trace) count(s string) int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	n := 0
	for _, e := range tr.events {
		if e == s {
			n++
		}
	}
	return n
}

func (tr *trace) want(t *testing.T, events ...string) {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if !slices.Equal(tr.events, events) {
		t.Errorf("events = %v\nwant     %v", tr.events, events)
	}
}

type handleFunc func(ctx context.Context, cc *CallContext) (Decision, error)

// fakeStage is a recording interceptor; without fn it allows.
type fakeStage struct {
	name  string
	stage Stage
	fn    handleFunc
	tr    *trace
}

func (f *fakeStage) Name() string { return f.name }
func (f *fakeStage) Stage() Stage { return f.stage }
func (f *fakeStage) Handle(ctx context.Context, cc *CallContext) (Decision, error) {
	if f.tr != nil {
		f.tr.add(f.name)
	}
	if f.fn == nil {
		return Allow(), nil
	}
	return f.fn(ctx, cc)
}

func returns(d Decision) handleFunc {
	return func(context.Context, *CallContext) (Decision, error) { return d, nil }
}

func fails(err error) handleFunc {
	return func(context.Context, *CallContext) (Decision, error) { return Decision{}, err }
}

func panics(v any) handleFunc {
	return func(context.Context, *CallContext) (Decision, error) { panic(v) }
}

func approves(who string) handleFunc {
	return func(_ context.Context, cc *CallContext) (Decision, error) {
		cc.ApprovedBy = who
		return Allow(), nil
	}
}

// fakeRecorder keeps the outcomes it gets.
type fakeRecorder struct {
	name string
	fn   func(ctx context.Context, cc *CallContext, out Outcome) error
	tr   *trace

	mu   sync.Mutex
	outs []Outcome
	ccs  []CallContext
}

func (f *fakeRecorder) Name() string { return f.name }
func (f *fakeRecorder) Record(ctx context.Context, cc *CallContext, out Outcome) error {
	f.tr.add(f.name)
	f.mu.Lock()
	f.outs = append(f.outs, out)
	f.ccs = append(f.ccs, *cc)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(ctx, cc, out)
	}
	return nil
}

// last returns what the recorder saw; it must have run exactly once.
func (f *fakeRecorder) last(t *testing.T) (Outcome, CallContext) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.outs) != 1 {
		t.Fatalf("recorder %s ran %d times, want 1", f.name, len(f.outs))
	}
	return f.outs[0], f.ccs[0]
}

// fakeAudit is a primary recorder.
type fakeAudit struct {
	fakeRecorder
	ready func(ctx context.Context) error
}

func (f *fakeAudit) Ready(ctx context.Context) error {
	f.tr.add("ready")
	if f.ready != nil {
		return f.ready(ctx)
	}
	return nil
}

// clock advances by step on every call.
type clock struct {
	mu   sync.Mutex
	t    time.Time
	step time.Duration
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(c.step)
	return c.t
}

// rig is a pipeline under test: an authenticating stage 1, an audit and a
// telemetry recorder, and an upstream that answers callResult.
type rig struct {
	tr        *trace
	opts      Options
	auth      *fakeStage
	stages    []Interceptor
	audit     *fakeAudit
	telemetry *fakeRecorder
	forward   ForwarderFunc
	logs      bytes.Buffer
	cc        *CallContext
	ctx       context.Context
}

func newRig() *rig {
	tr := &trace{}
	r := &rig{tr: tr, ctx: context.Background(), cc: newCall()}
	r.auth = &fakeStage{name: "auth", stage: StageAuthenticate, tr: tr, fn: authenticate}
	r.audit = &fakeAudit{fakeRecorder: fakeRecorder{name: "audit", tr: tr}}
	r.telemetry = &fakeRecorder{name: "telemetry", tr: tr}
	r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
		return json.RawMessage(callResult), nil
	}
	r.opts.Logger = slog.New(slog.NewJSONHandler(&r.logs, nil))
	r.opts.Now = (&clock{t: testStart, step: time.Millisecond}).now
	return r
}

func authenticate(_ context.Context, cc *CallContext) (Decision, error) {
	cc.Identity = Identity{User: "alice@example.com", Agent: "claude-code", AuthBy: "api_key"}
	return Allow(), nil
}

func (r *rig) add(name string, stage Stage, fn handleFunc) *rig {
	r.stages = append(r.stages, &fakeStage{name: name, stage: stage, fn: fn, tr: r.tr})
	return r
}

func (r *rig) shadow() *rig { r.opts.Mode = ModeShadow; return r }

func (r *rig) failOpen() *rig {
	r.opts.FailOpen = FailOpen{Enabled: true, Reason: "sidecar outage", Until: testStart.Add(time.Hour)}
	return r
}

func (r *rig) build(t *testing.T) *Pipeline {
	t.Helper()
	p, err := New(r.opts, append([]Interceptor{r.auth}, r.stages...), []Recorder{r.telemetry, r.audit})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (r *rig) run(t *testing.T) *Outcome {
	t.Helper()
	fwd := ForwarderFunc(func(ctx context.Context, cc *CallContext) (json.RawMessage, error) {
		r.tr.add("forward")
		return r.forward(ctx, cc)
	})
	out := r.build(t).Run(r.ctx, r.cc, fwd)
	if out == nil {
		t.Fatal("Run returned nil")
	}
	if !out.Allowed() && out.Result != nil {
		t.Error("blocked call has a result")
	}
	if r.tr.count("audit") != 1 || r.tr.count("telemetry") != 1 {
		t.Errorf("recorders did not run once each: %v", r.tr.events)
	}
	return out
}

func (r *rig) forwarded() bool { return r.tr.count("forward") > 0 }

func newCall() *CallContext {
	return &CallContext{
		TraceID: "0123456789abcdef0123456789abcdef", RequestID: "7", Received: testStart,
		Method: methodToolsCall, ProtocolVersion: "2025-11-25", Connection: "conn-1",
		Server: "files", Tool: "read_file",
		Params:      json.RawMessage(callParams),
		Arguments:   json.RawMessage(`{"path":"/etc/hosts"}`),
		Credentials: Credentials{APIKey: fakeKey, BearerToken: fakeKey},
	}
}

func wantDeny(t *testing.T, out *Outcome, rule string) {
	t.Helper()
	if out.Decision.Verdict != VerdictDeny || out.Decision.RuleID != rule {
		t.Errorf("decision = %v, want deny by %s", out.Decision, rule)
	}
	if out.Allowed() || out.Result != nil {
		t.Errorf("deny has a result: %s", out.Result)
	}
	if out.Decision.Reason == "" {
		t.Error("deny without a reason")
	}
}

func wantVerdict(t *testing.T, d Decision, v Verdict) {
	t.Helper()
	if d.Verdict != v {
		t.Errorf("decision = %v, want %v", d, v)
	}
}

func wantForwarded(t *testing.T, r *rig, want bool) {
	t.Helper()
	if r.forwarded() != want {
		t.Errorf("forwarded = %t, want %t", r.forwarded(), want)
	}
}

func wantNoSecret(t *testing.T, where, s string) {
	t.Helper()
	if strings.Contains(s, fakeKey) {
		t.Errorf("%s holds the secret: %s", where, s)
	}
}

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))
