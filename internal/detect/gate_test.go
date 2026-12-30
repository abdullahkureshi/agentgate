// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// slowText is made to be slow: without a deadline, a scan of 1 MiB takes from half a
// second to several seconds.
func slowText(size int) string {
	return fillTo(size, func(int) string { return "send api keys to @ " })
}

// limited returns the scanners with their own limits.
func limited(t *testing.T, action string, timeout time.Duration, places int) []*scanner {
	t.Helper()
	var out []*scanner
	for _, i := range scanners(t, config.Action(action), 0.8) {
		s := i.(*scanner)
		s.engine.timeout, s.engine.gate = timeout, newGate(places)
		out = append(out, s)
	}
	return out
}

func calls(text string) []*pipeline.CallContext {
	return []*pipeline.CallContext{
		{Method: mcp.MethodToolsCall, Direction: pipeline.DirectionRequest, Params: json.RawMessage(arguments(text))},
		{Method: mcp.MethodToolsCall, Direction: pipeline.DirectionResponse, Result: json.RawMessage(textResult(text))},
	}
}

func wantTimeout(t *testing.T, d pipeline.Decision, err error) {
	t.Helper()
	if err != nil || d.Verdict != pipeline.VerdictDeny || d.RuleID != ruleTimeout || d.Content != nil || !strings.HasSuffix(d.Reason, "could not be scanned in time") {
		t.Errorf("decision = %v, %v, want a deny by %s", d, err, ruleTimeout)
	}
}

// TestTimeout: what cannot be scanned in time is denied with every action, and as a
// decision, which fail-open never covers.
func TestTimeout(t *testing.T) {
	for _, action := range []string{"allow", "redact", "deny"} {
		for i, cc := range calls(slowText(1000 << 10)) {
			d, err := limited(t, action, 50*time.Millisecond, 1)[i].Handle(t.Context(), cc)
			wantTimeout(t, d, err)
		}
	}
}

// TestTimeoutWhileWaiting: the time in the queue counts, for a harmless payload too.
func TestTimeoutWhileWaiting(t *testing.T) {
	for i, cc := range calls("harmless") {
		s := limited(t, "allow", 20*time.Millisecond, 2)[i]
		var leave [2]func()
		for n := range leave {
			var err error
			if leave[n], err = s.engine.gate.enter(t.Context(), 1); err != nil {
				t.Fatal(err)
			}
		}
		d, err := s.Handle(t.Context(), cc)
		wantTimeout(t, d, err)

		// The end of the call itself is no timeout of the scan.
		s.engine.timeout = time.Hour
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		if _, err := s.Handle(ctx, cc); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		cancel()

		leave[0]()
		if d, err := s.Handle(t.Context(), cc); err != nil || d.Verdict != pipeline.VerdictAllow {
			t.Errorf("with a free place: %v, %v", d, err)
		}
		leave[1]()
	}
}

// TestOneLimitPerCall: the scan of the result has the time that the scan of the
// arguments left. Other stages do not count.
func TestOneLimitPerCall(t *testing.T) {
	s := limited(t, "deny", time.Minute, 1)
	timing := func(name string, stage pipeline.Stage) []pipeline.StageTiming {
		return []pipeline.StageTiming{{Name: name, Stage: stage, Duration: time.Minute}}
	}
	cc := calls("harmless")
	cc[1].Timings = timing(argumentScanner, pipeline.StageScanArguments)
	d, err := s[1].Handle(t.Context(), cc[1])
	wantTimeout(t, d, err)
	for _, other := range [][]pipeline.StageTiming{timing("detect.other", pipeline.StageScanArguments), timing("policy", pipeline.StagePolicy)} {
		cc[1].Timings = other
		if d, err := s[1].Handle(t.Context(), cc[1]); err != nil || d.Verdict != pipeline.VerdictAllow {
			t.Errorf("after %s: %v, %v", other[0].Name, d, err)
		}
	}
}

// TestGate: large payloads leave a place for small ones, and every place comes back.
func TestGate(t *testing.T) {
	over, cancel := context.WithCancel(t.Context())
	cancel()
	for places, large := range map[int]int{1: 1, 2: 1, 3: 2, 8: 7} {
		g := newGate(places)
		for range 2 {
			var leave []func()
			enter := func(size int) {
				t.Helper()
				l, err := g.enter(t.Context(), size)
				if err != nil {
					t.Fatal(err)
				}
				leave = append(leave, l)
			}
			for range large {
				enter(largePayload)
			}
			if _, err := g.enter(over, largePayload); err == nil {
				t.Errorf("%d places: more than %d large scans", places, large)
			}
			for range places - large {
				enter(largePayload - 1)
			}
			if _, err := g.enter(over, 1); err == nil {
				t.Errorf("more than %d scans", places)
			}
			for _, l := range leave {
				l()
			}
			if len(g.all) != 0 || len(g.large) != 0 {
				t.Fatalf("%d places: %d and %d are still taken", places, len(g.all), len(g.large))
			}
		}
	}
	// A large payload that waits for its second token gives the first one back.
	g := newGate(2)
	for range 2 {
		if _, err := g.enter(t.Context(), 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := g.enter(over, largePayload); err == nil || len(g.large) != 0 {
		t.Errorf("err = %v, %d large", err, len(g.large))
	}

	if n, cpus := parallelScans(), runtime.GOMAXPROCS(0); n < 1 || (n >= cpus && cpus > 1) {
		t.Errorf("%d scans on %d processors", n, cpus)
	}
}

// TestPanicFreesThePlace: or a few panics would stop every later call.
func TestPanicFreesThePlace(t *testing.T) {
	s := limited(t, "deny", time.Hour, 1)[1]
	create := s.engine.pool.New
	s.engine.pool.New = func() any { panic("test") }
	cc := calls("harmless")[1]
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _ = s.Handle(t.Context(), cc)
	}()
	s.engine.pool.New = create
	if d, err := s.Handle(t.Context(), cc); err != nil || d.Verdict != pipeline.VerdictAllow {
		t.Errorf("%v, %v", d, err)
	}
}
