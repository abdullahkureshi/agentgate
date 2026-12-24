// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
			wantCalls(t, buf.String(), uint64(len(want)), 1)
			for _, line := range callLines(buf.String()) {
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
	wantCalls(t, sink.String(), 3, 1)
	m := decode(t, callLines(sink.String())[1])
	if m["events_lost"] != 3.0 || m["rule"] != "audit.unavailable" {
		t.Errorf("event after the failure = %v", m)
	}
	if m := decode(t, callLines(sink.String())[2]); m["events_lost"] != nil {
		t.Errorf("events_lost is repeated: %v", m)
	}
}

// TestCutOffWrites fails a write after every possible number of bytes. The
// events around it stay intact, and a cut-off event is always reported as
// incomplete, never as a problem.
func TestCutOffWrites(t *testing.T) {
	size := len(testLog(t, 3)[2]) + 1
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
			wantCalls(t, sink.String(), 3, 1)
		case n >= size-1: // the event is complete, at most the line feed was missing
			wantCalls(t, sink.String(), 4, 1)
		default:
			wantIncomplete(t, sink.String(), 4, 3)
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
	wantIncomplete(t, sink.String(), 2, 2, 3)
}

// shortWriter writes 3 bytes of each line, and says so without an error.
type shortWriter struct {
	bytes.Buffer
	short bool
}

func (w *shortWriter) Write(p []byte) (int, error) {
	if w.short {
		p = p[:3]
	}
	return w.Buffer.Write(p)
}

func TestBadWriters(t *testing.T) {
	short := &shortWriter{}
	rec := newTestRecorder(t, short)
	short.short = true
	if err := rec.Record(context.Background(), testCall("x"), allowed()); err == nil {
		t.Error("a short write without an error was accepted")
	}
	sink := &fakeSink{}
	rec = newTestRecorder(t, sink)
	sink.panic = true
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

	// A writer that panics in the middle of an event: the next event starts on
	// its own line and stays intact.
	cut := &panickingWriter{}
	rec = newTestRecorder(t, cut)
	cut.after = 60
	if rec.Record(context.Background(), testCall("x"), allowed()) == nil {
		t.Fatal("a write that panicked was accepted")
	}
	cut.after = 0
	record(t, rec, "x")
	record(t, rec, "x")
	wantIncomplete(t, cut.String(), 3, 2)
}

// panickingWriter writes the first bytes of an event and panics, when after is
// not 0.
type panickingWriter struct {
	bytes.Buffer
	after int
}

func (w *panickingWriter) Write(p []byte) (int, error) {
	if w.after > 0 {
		_, _ = w.Buffer.Write(p[:w.after])
		panic(fakeKey)
	}
	return w.Buffer.Write(p)
}

// TestStalledSink: a write that hangs fails its call and the calls after it
// when their time is over, and nothing is lost or reordered once it returns.
func TestStalledSink(t *testing.T) {
	sink := &fakeSink{}
	rec := newTestRecorder(t, sink)
	sink.block = make(chan struct{})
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
	wantCalls(t, sink.String(), 2, 1)
	if m := decode(t, callLines(sink.String())[1]); m["events_lost"] != 2.0 {
		t.Errorf("events_lost = %v, want 2", m["events_lost"])
	}
}

// TestBrokenFromTheStart: a sink that does not take the first event gives no
// recorder, so there is no gateway that could forward a call.
func TestBrokenFromTheStart(t *testing.T) {
	full := errors.New("no space left on device")
	block := make(chan struct{})
	defer close(block)
	for _, tt := range []struct {
		name string
		sink io.Writer
		want error
	}{
		{"nothing written", &fakeSink{err: full}, full},
		{"cut off", &fakeSink{err: full, limit: 40}, full},
		{"short", &shortWriter{short: true}, io.ErrShortWrite},
		{"panic", &fakeSink{panic: true}, nil},
		{"hangs", &fakeSink{block: block}, context.DeadlineExceeded},
	} {
		start := time.Now()
		rec, err := NewStdout(tt.sink, testOptions())
		if err == nil || rec != nil || tt.want != nil && !errors.Is(err, tt.want) || strings.Contains(err.Error(), fakeKey) {
			t.Errorf("%s: %v, %v", tt.name, rec, err)
		}
		if took := time.Since(start); took > 10*startTimeout {
			t.Errorf("%s: took %v", tt.name, took)
		}
	}
}

// TestSinkIsGone: while the check of a sink fails, nothing is written to it, and
// Ready fails also when the last write succeeded.
func TestSinkIsGone(t *testing.T) {
	gone := errors.New("the file was moved")
	sink := &fakeSink{}
	rec := newTestRecorder(t, sink)
	record(t, rec, "a")
	var err error
	rec.check = func() error { return err }
	before := sink.String()
	err = gone
	if got := rec.Ready(context.Background()); !errors.Is(got, gone) {
		t.Errorf("Ready = %v", got)
	}
	if got := rec.Record(context.Background(), testCall("b"), allowed()); !errors.Is(got, gone) || sink.String() != before {
		t.Errorf("Record = %v, log %q", got, sink.String())
	}
	err = nil
	if got := rec.Ready(context.Background()); !errors.Is(got, gone) {
		t.Errorf("Ready before an event shows that the log works = %v", got)
	}
	record(t, rec, "c")
	if got := rec.Ready(context.Background()); got != nil {
		t.Errorf("Ready after recovery = %v", got)
	}
	wantCalls(t, sink.String(), 2, 1)
	if m := decode(t, callLines(sink.String())[1]); m["events_lost"] != 1.0 {
		t.Errorf("events_lost = %v, want 1", m["events_lost"])
	}
}

// TestClosed: a closed sink is not ready, also directly after Close, and takes
// no event without saying so. No call is forwarded, and a write that was
// running during Close does not make the sink ready again.
func TestClosed(t *testing.T) {
	sink := &fakeSink{}
	path := filepath.Join(t.TempDir(), "audit.log")
	for _, tt := range []struct {
		name string
		rec  *Recorder
		log  func() string
	}{
		{"stdout", newTestRecorder(t, sink), sink.String},
		{"file", openTestFile(t, path), func() string { return readFile(t, path) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestPipeline(t, pipeline.Options{}, tt.rec)
			record(t, tt.rec, "x")
			if err := tt.rec.Close(); err != nil {
				t.Fatal(err)
			}
			before := tt.log()
			if err := tt.rec.Ready(context.Background()); !errors.Is(err, errClosed) {
				t.Errorf("Ready directly after Close = %v", err)
			}
			var forwarded atomic.Int64
			fwd := pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
				forwarded.Add(1)
				return json.RawMessage(`{}`), nil
			})
			var calls sync.WaitGroup
			for range 50 {
				calls.Go(func() {
					if out := p.Run(context.Background(), testCall("read"), fwd); out.Decision.RuleID != "audit.unavailable" {
						t.Errorf("decision = %v", out.Decision)
					}
				})
			}
			calls.Wait()
			if n := forwarded.Load(); n != 0 {
				t.Errorf("%d of 50 calls were forwarded", n)
			}
			if err := tt.rec.Record(context.Background(), testCall("x"), allowed()); !errors.Is(err, errClosed) {
				t.Errorf("Record after Close = %v", err)
			}
			if tt.log() != before {
				t.Error("something was written after Close")
			}
		})
	}

	sink = &fakeSink{}
	rec := newTestRecorder(t, sink)
	sink.block = make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := rec.Record(ctx, testCall("x"), allowed()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
	close(sink.block)
	rec.writing <- struct{}{} // the write has ended
	<-rec.writing
	if err := rec.Ready(context.Background()); !errors.Is(err, errClosed) {
		t.Errorf("Ready after a write that ended after Close = %v", err)
	}
	wantCalls(t, sink.String(), 1, 1)
}

// TestSinkBreaksLater fixes the limit that docs/audit.md describes: calls that
// are at the MCP server when the sink breaks have no event. Each of them is
// denied and named in the gateway's log, and no later call is forwarded.
func TestSinkBreaksLater(t *testing.T) {
	const calls = 50
	var gatewayLog bytes.Buffer
	sink := &fakeSink{}
	p, err := pipeline.New(pipeline.Options{Logger: slog.New(slog.NewTextHandler(&gatewayLog, nil))}, testStages(), []pipeline.Recorder{newTestRecorder(t, sink)})
	if err != nil {
		t.Fatal(err)
	}
	before := sink.String()
	var forwarded atomic.Int64
	var arrived, done sync.WaitGroup
	release := make(chan struct{})
	fwd := pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
		if forwarded.Add(1) <= calls {
			arrived.Done()
		}
		<-release
		return json.RawMessage(`{}`), nil
	})
	arrived.Add(calls)
	for i := range calls {
		done.Go(func() {
			cc := testCall("read")
			cc.TraceID = fmt.Sprintf("trace-%d.", i)
			if out := p.Run(context.Background(), cc, fwd); out.Decision.RuleID != "audit.unavailable" {
				t.Errorf("call %d: %v", i, out.Decision)
			}
		})
	}
	arrived.Wait()
	sink.fail(0, errors.New("disk full"))
	close(release)
	done.Wait()
	p.Run(context.Background(), testCall("read"), fwd)
	if n := forwarded.Load(); n != calls || sink.String() != before {
		t.Errorf("%d calls forwarded, want %d; log:\n%s", n, calls, sink.String())
	}
	for i := range calls {
		found := false
		for line := range strings.Lines(gatewayLog.String()) {
			found = found || strings.Contains(line, fmt.Sprintf("trace-%d.", i)) && strings.Contains(line, "forwarded=true")
		}
		if !found {
			t.Errorf("the gateway's log does not name call %d", i)
		}
	}
}

// TestChainStart fixes the first event of a chain.
func TestChainStart(t *testing.T) {
	for _, tt := range []struct {
		opts          Options
		mode, version string
	}{
		{Options{Version: "v1.2.3"}, "enforce", "v1.2.3"},
		{Options{Mode: pipeline.ModeShadow}, "shadow", "unknown"},
		{Options{Version: "a\nb"}, "enforce", `a\nb`},
		{Options{Version: strings.Repeat("v", 1000)}, "enforce", strings.Repeat("v", maxShort)},
	} {
		tt.opts.Now, tt.opts.Logger = func() time.Time { return testNow }, quiet()
		var buf bytes.Buffer
		rec, err := NewStdout(&buf, tt.opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := rec.Ready(context.Background()); err != nil {
			t.Error(err)
		}
		wantCalls(t, buf.String(), 0, 1)
		id := chainOf(t, splitLines(buf.String())[0])
		want := `{"chain_id":"` + id + `","seq":1,"time":"2026-12-24T09:14:22.481Z","event":"chain_start","mode":"` + tt.mode +
			`","gateway_version":"` + tt.version + `","prev_hash":"` + genesis(id) + `"}`
		if got := unseal(splitLines(buf.String())[0]); got != want {
			t.Errorf("event =\n%s\nwant\n%s", got, want)
		}
	}
}

// cancelSink ends the context of the write that it is doing.
type cancelSink struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (s *cancelSink) Write(p []byte) (int, error) {
	if s.cancel != nil {
		s.cancel()
	}
	return s.Buffer.Write(p)
}

// TestWriteAtTheDeadline: a write that succeeds just when its time is over
// leaves the log working, whatever Record returned.
func TestWriteAtTheDeadline(t *testing.T) {
	sink := &cancelSink{}
	rec := newTestRecorder(t, sink)
	const rounds = 3000
	for i := range rounds {
		ctx, cancel := context.WithCancel(context.Background())
		rec.writing <- struct{}{} // no other write runs: sink.cancel is not in use
		sink.cancel = cancel
		<-rec.writing
		_ = rec.Record(ctx, testCall("x"), allowed())
		rec.writing <- struct{}{} // the write has ended
		<-rec.writing
		if err := rec.Ready(context.Background()); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}
	wantCalls(t, sink.String(), rounds, 1)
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
	for _, line := range callLines(sink.String()) {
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
