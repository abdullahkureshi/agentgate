// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

type stage struct {
	name   string
	stage  pipeline.Stage
	handle func(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error)
}

func (s stage) Name() string          { return s.name }
func (s stage) Stage() pipeline.Stage { return s.stage }
func (s stage) Handle(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	return s.handle(ctx, cc)
}

// testStages do what the tool name of the call says.
func testStages() []pipeline.Interceptor {
	return []pipeline.Interceptor{
		stage{"auth", pipeline.StageAuthenticate, func(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
			if cc.Tool == "bad_key" {
				return pipeline.Deny("auth.invalid", "unknown key"), nil
			}
			cc.Identity = pipeline.Identity{User: "alice@example.com", Agent: "claude-code"}
			return pipeline.Allow(), nil
		}},
		stage{"policy", pipeline.StagePolicy, func(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
			switch cc.Tool {
			case "deny":
				return pipeline.Deny("tools.deny", "not allowed"), nil
			case "redact":
				return pipeline.RedactFindings("tools.redact", "mask"), nil
			case "approve", "unapproved":
				return pipeline.RequireApproval("tools.approve", "needs a person"), nil
			case "broken":
				return pipeline.Decision{}, errors.New(fakeKey)
			case "outage":
				return pipeline.Decision{}, pipeline.ErrUnavailable
			case "panic":
				panic(fakeKey)
			case "unspecified":
				return pipeline.Decision{}, nil
			}
			return pipeline.Allow(), nil
		}},
		stage{"approval", pipeline.StageForward, func(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
			if cc.Tool == "approve" {
				cc.ApprovedBy = "secops-oncall"
			}
			return pipeline.Allow(), nil
		}},
	}
}

var testForwarder = pipeline.ForwarderFunc(func(_ context.Context, cc *pipeline.CallContext) (json.RawMessage, error) {
	switch cc.Tool {
	case "server_error":
		return nil, &pipeline.UpstreamError{Code: -32602, Message: fakeKey}
	case "server_down":
		return nil, errors.New(fakeKey)
	case "server_panic":
		panic(fakeKey)
	}
	return json.RawMessage(`{"content":[{"type":"text","text":"` + fakeKey + `"}]}`), nil
})

func newTestPipeline(t *testing.T, opts pipeline.Options, rec pipeline.Recorder) *pipeline.Pipeline {
	t.Helper()
	opts.Logger = quiet()
	p, err := pipeline.New(opts, testStages(), []pipeline.Recorder{rec})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestEveryCallIsRecorded runs calls of every kind at the same time through a
// real pipeline, in each mode, and finds exactly one event for each.
func TestEveryCallIsRecorded(t *testing.T) {
	const allow, deny, upstream = "allow/allow", "deny/deny", "upstream_error/deny"
	enforce := map[string]string{
		"read": allow, "deny": deny, "redact": "allow/redact", "approve": allow, "unapproved": deny, "broken": deny, "outage": deny,
		"panic": deny, "unspecified": deny, "bad_key": deny, "server_error": upstream, "server_down": upstream, "server_panic": deny,
	}
	shadow := map[string]string{"deny": allow, "redact": allow, "unapproved": allow, "broken": allow, "outage": allow, "panic": allow, "unspecified": allow}
	tests := []struct {
		name     string
		opts     pipeline.Options
		override map[string]string
	}{
		{"enforce", pipeline.Options{}, nil},
		{"shadow", pipeline.Options{Mode: pipeline.ModeShadow}, shadow},
		{"fail open", pipeline.Options{FailOpen: pipeline.FailOpen{Enabled: true, Reason: "INC-1", Until: time.Now().Add(time.Hour)}}, map[string]string{"outage": allow}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer // the recorder makes the writes exclusive
			rec, err := NewStdout(&buf, Options{Mode: tt.opts.Mode, Logger: quiet()})
			if err != nil {
				t.Fatal(err)
			}
			p := newTestPipeline(t, tt.opts, rec)
			const rounds = 40
			want := make(map[string]string)
			var wg sync.WaitGroup
			for tool, outcome := range enforce {
				if o, ok := tt.override[tool]; ok {
					outcome = o
				}
				for i := range rounds {
					id := fmt.Sprintf("%s-%d", tool, i)
					want[id] = outcome
					wg.Go(func() {
						cc := testCall(tool)
						cc.TraceID, cc.Received = id, time.Now()
						cc.Credentials = pipeline.Credentials{APIKey: fakeKey, BearerToken: fakeKey}
						cc.Params = json.RawMessage(`{"name":"` + tool + `","arguments":{"key":"` + fakeKey + `"}}`)
						out := p.Run(context.Background(), cc, testForwarder)
						if out.Allowed() != strings.HasPrefix(outcome, "allow") {
							t.Errorf("%s: allowed = %t", id, out.Allowed())
						}
					})
				}
			}
			wg.Wait()
			if strings.Contains(buf.String(), fakeKey) {
				t.Error("the log holds a payload, a credential or upstream text")
			}
			wantValid(t, buf.String(), uint64(len(want)), 1)
			for _, line := range splitLines(buf.String()) {
				m := decode(t, line)
				id := m["trace_id"].(string)
				if got := fmt.Sprintf("%s/%s", m["outcome"], m["decision"]); got != want[id] {
					t.Errorf("%s: outcome/decision = %s, want %s", id, got, want[id])
				}
				if tt.name != "fail open" && m["mode"] != tt.name {
					t.Errorf("mode = %v", m["mode"])
				}
				if strings.HasPrefix(id, "approve") && tt.name == "enforce" && m["approved_by"] != "secops-oncall" {
					t.Errorf("approved_by = %v", m["approved_by"])
				}
				if strings.HasPrefix(id, "deny-") && tt.name == "shadow" && m["evaluated"].(map[string]any)["rule"] != "tools.deny" {
					t.Errorf("evaluated = %v", m["evaluated"])
				}
				delete(want, id)
			}
			if len(want) != 0 {
				t.Errorf("%d calls have no event or two calls share one: %v", len(want), want)
			}
		})
	}
}

// TestWriteFailure: a failed write denies its call, blocks the next one before
// forwarding, and the log recovers with the event of that denied call.
func TestWriteFailure(t *testing.T) {
	full := errors.New("no space left on device")
	sink := &fakeSink{}
	rec := newTestRecorder(t, sink)
	p := newTestPipeline(t, pipeline.Options{}, rec)
	forwarded := 0
	run := func() pipeline.Decision {
		return p.Run(context.Background(), testCall("read"), pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
			forwarded++
			return json.RawMessage(`{}`), nil
		})).Decision
	}
	if d := run(); d.Verdict != pipeline.VerdictAllow || rec.Ready(context.Background()) != nil {
		t.Fatalf("first call: %v", d)
	}
	sink.fail(0, full)
	for range 3 {
		if d := run(); d.RuleID != "audit.unavailable" {
			t.Fatalf("decision = %v", d)
		}
		if err := rec.Ready(context.Background()); !errors.Is(err, full) {
			t.Fatalf("Ready = %v", err)
		}
	}
	if forwarded != 2 {
		t.Errorf("forwarded %d calls, want 2", forwarded)
	}
	sink.fail(-1, nil)
	if d := run(); d.RuleID != "audit.unavailable" { // still not ready before this call
		t.Fatalf("decision = %v", d)
	}
	if d := run(); d.Verdict != pipeline.VerdictAllow {
		t.Fatalf("after recovery: %v", d)
	}
	wantValid(t, sink.String(), 3, 1)
	m := decode(t, splitLines(sink.String())[1])
	if m["events_lost"] != 3.0 || m["rule"] != "audit.unavailable" {
		t.Errorf("event after the failure = %v", m)
	}
	if m := decode(t, splitLines(sink.String())[2]); m["events_lost"] != nil {
		t.Errorf("events_lost is repeated: %v", m)
	}
}

// TestCutOffWrites fails a write after every possible number of bytes. The
// events around it stay intact, and a cut-off event is always reported.
func TestCutOffWrites(t *testing.T) {
	size := len(testLog(t, 1)[0]) + 1
	for n := range size + 1 {
		sink := &fakeSink{}
		rec := newTestRecorder(t, sink)
		record(t, rec, "read_file")
		sink.fail(n, errors.New("disk full"))
		if rec.Record(context.Background(), testCall("read_file"), allowed()) == nil {
			t.Fatal("no error")
		}
		sink.fail(-1, nil)
		record(t, rec, "read_file")
		record(t, rec, "read_file")
		switch {
		case n == 0:
			wantValid(t, sink.String(), 3, 1)
		case n >= size-1: // the event is complete, at most the line feed was missing
			wantValid(t, sink.String(), 4, 1)
		default:
			if rep := wantProblem(t, sink.String(), 2, "not a complete audit event"); rep.ProblemCount != 1 || rep.Events != 3 {
				t.Fatalf("after %d bytes: %d problems, %d events", n, rep.ProblemCount, rep.Events)
			}
		}
	}
	// A failure in the line feed that ends the cut-off line.
	sink := &fakeSink{}
	rec := newTestRecorder(t, sink)
	for _, n := range []int{5, 0, 1, 0, 7} {
		sink.fail(n, errors.New("disk full"))
		if rec.Record(context.Background(), testCall("x"), allowed()) == nil {
			t.Fatal("no error")
		}
	}
	sink.fail(-1, nil)
	record(t, rec, "x")
	if rep := wantProblem(t, sink.String(), 1, "not a complete"); rep.Events != 1 || rep.ProblemCount != 2 {
		t.Errorf("report = %+v", rep)
	}
}

type shortWriter struct{ bytes.Buffer }

func (w *shortWriter) Write(p []byte) (int, error) { return w.Buffer.Write(p[:3]) }

func TestBadWriters(t *testing.T) {
	if err := newTestRecorder(t, &shortWriter{}).Record(context.Background(), testCall("x"), allowed()); err == nil {
		t.Error("a short write without an error was accepted")
	}
	sink := &fakeSink{panic: true}
	rec := newTestRecorder(t, sink)
	for range 2 {
		err := rec.Record(context.Background(), testCall("x"), allowed())
		if err == nil || strings.Contains(err.Error(), fakeKey) || rec.Ready(context.Background()) == nil {
			t.Fatalf("panic: %v", err)
		}
	}
	sink.panic = false
	record(t, rec, "x")
	if rec.Ready(context.Background()) != nil {
		t.Error("not ready after a good write")
	}
}

// TestStalledSink: a write that hangs fails its call and the calls after it
// when their time is over, and nothing is lost or reordered once it returns.
func TestStalledSink(t *testing.T) {
	sink := &fakeSink{block: make(chan struct{})}
	rec := newTestRecorder(t, sink)
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		err := rec.Record(ctx, testCall("x"), allowed())
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || rec.Ready(context.Background()) == nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	close(sink.block)
	record(t, rec, "x")
	if err := rec.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantValid(t, sink.String(), 2, 1)
	if m := decode(t, splitLines(sink.String())[1]); m["events_lost"] != 2.0 {
		t.Errorf("events_lost = %v, want 2", m["events_lost"])
	}
}

// TestConcurrentFailures mixes failing and good writes; the chain never forks.
func TestConcurrentFailures(t *testing.T) {
	sink := &fakeSink{}
	rec := newTestRecorder(t, sink)
	var wg sync.WaitGroup
	for i := range 400 {
		wg.Go(func() {
			switch i % 7 {
			case 0:
				sink.fail(0, errors.New("disk full"))
			case 3:
				sink.fail(-1, nil)
			}
			_ = rec.Record(context.Background(), testCall("x"), allowed())
			_ = rec.Ready(context.Background())
		})
	}
	wg.Wait()
	sink.fail(-1, nil)
	record(t, rec, "x")
	total := 0.0
	for _, line := range splitLines(sink.String()) {
		total++
		if n, ok := decode(t, line)["events_lost"].(float64); ok {
			total += n
		}
	}
	if rep := verify(t, sink.String()); !rep.Valid() || total != 401 {
		t.Errorf("problems %v, %v events written or counted as lost, want 401", rep.Problems, total)
	}
}

// TestHealthIsLogged: one line when the log fails and one when it works again.
func TestHealthIsLogged(t *testing.T) {
	var logs bytes.Buffer
	sink := &fakeSink{}
	rec, err := NewStdout(sink, Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	sink.fail(0, errors.New("disk full"))
	for range 3 {
		_ = rec.Record(context.Background(), testCall("x"), allowed())
	}
	sink.fail(-1, nil)
	record(t, rec, "x")
	record(t, rec, "x")
	if got := logs.String(); strings.Count(got, "\n") != 2 || !strings.Contains(got, "disk full") || !strings.Contains(got, "audit log works again") {
		t.Errorf("logs = %s", got)
	}
}

func TestOptions(t *testing.T) {
	if _, err := NewStdout(nil, Options{}); err == nil {
		t.Error("nil writer accepted")
	}
	if _, err := NewStdout(&bytes.Buffer{}, Options{Mode: 9}); err == nil {
		t.Error("unknown mode accepted")
	}
	rec, err := NewStdout(&bytes.Buffer{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	record(t, rec, "x")
	if rec.Name() != "audit.stdout" || rec.Close() != nil {
		t.Error("name or close")
	}
}
