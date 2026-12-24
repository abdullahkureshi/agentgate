// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

const (
	fakeKey = "AKIAEXAMPLEEXAMPLE00"
	traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
)

var testNow = time.Date(2026, 12, 24, 9, 14, 22, 481_000_000, time.UTC)

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

func testOptions() Options {
	return Options{Logger: quiet(), Now: func() time.Time { return testNow }}
}

func newTestRecorder(t testing.TB, w io.Writer) *Recorder {
	t.Helper()
	r, err := NewStdout(w, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func testCall(tool string) *pipeline.CallContext {
	return &pipeline.CallContext{
		TraceID:         traceID,
		RequestID:       "7",
		Received:        testNow.Add(-10 * time.Millisecond),
		Method:          "tools/call",
		ProtocolVersion: "2025-11-25",
		Server:          "github",
		Tool:            tool,
		Identity:        pipeline.Identity{User: "alice@example.com", Agent: "claude-code"},
		Session:         "s-81f2",
	}
}

func allowed() pipeline.Outcome {
	return pipeline.Outcome{Decision: pipeline.Allow(), Evaluated: pipeline.Allow()}
}

func denied(rule, reason string) pipeline.Outcome {
	d := pipeline.Deny(rule, reason)
	return pipeline.Outcome{Decision: d, Evaluated: d}
}

func record(t testing.TB, r *Recorder, tool string) {
	t.Helper()
	if err := r.Record(context.Background(), testCall(tool), allowed()); err != nil {
		t.Fatal(err)
	}
}

// testLog returns the lines of one chain of n events, without line feeds: the
// start of the chain and n-1 calls.
func testLog(t testing.TB, n int) []string {
	t.Helper()
	var buf bytes.Buffer
	r := newTestRecorder(t, &buf)
	for range n - 1 {
		record(t, r, "read_file")
	}
	return splitLines(buf.String())
}

// callLines returns the lines of a log without the first event of each chain.
func callLines(log string) []string {
	return slices.DeleteFunc(splitLines(log), func(l string) bool { return strings.Contains(l, `"event":"chain_start"`) })
}

func splitLines(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }

func joinLines(lines []string) string { return strings.Join(lines, "\n") + "\n" }

func verify(t testing.TB, log string) *Report {
	t.Helper()
	rep, err := Verify(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func wantValid(t testing.TB, log string, events uint64, chains int) *Report {
	t.Helper()
	rep := verify(t, log)
	if !rep.Valid() || rep.Events != events || len(rep.Chains) != chains {
		t.Fatalf("valid=%t events=%d chains=%d problems=%v, want %d events in %d chains", rep.Valid(), rep.Events, len(rep.Chains), rep.Problems, events, chains)
	}
	return rep
}

// wantCalls checks a log of calls in some chains, each of which begins with its
// start event.
func wantCalls(t testing.TB, log string, calls uint64, chains int) *Report {
	t.Helper()
	rep := wantValid(t, log, calls+uint64(chains), chains) // #nosec G115 -- a small number
	started := make(map[any]bool)
	for i, line := range splitLines(log) {
		m := decode(t, line)
		if first := !started[m["chain_id"]]; first != (m["event"] == "chain_start") || first != (m["seq"] == 1.0) {
			t.Fatalf("line %d has the event %v and seq %v, first of its chain: %t", i+1, m["event"], m["seq"], first)
		}
		started[m["chain_id"]] = true
	}
	return rep
}

// wantIncomplete checks a log in which these incomplete lines are the only
// finding.
func wantIncomplete(t testing.TB, log string, events uint64, lines ...uint64) {
	t.Helper()
	rep := verify(t, log)
	if rep.Valid() || rep.ProblemCount != 0 || rep.Events != events || !slices.Equal(rep.Incomplete, lines) || rep.IncompleteCount != uint64(len(lines)) {
		t.Fatalf("valid=%t events=%d problems=%v incomplete=%v, want %d events and only the incomplete lines %v",
			rep.Valid(), rep.Events, rep.Problems, rep.Incomplete, events, lines)
	}
}

// wantProblem checks the first problem.
func wantProblem(t testing.TB, log string, line uint64, reason string) *Report {
	t.Helper()
	rep := verify(t, log)
	if rep.Valid() || len(rep.Problems) == 0 {
		t.Fatalf("the log is valid, want a problem on line %d", line)
	}
	if p := rep.Problems[0]; p.Line != line || !strings.Contains(p.Reason, reason) {
		t.Fatalf("problem = line %d: %s\nwant      line %d: %s", p.Line, p.Reason, line, reason)
	}
	return rep
}

// decode reads one line into a map.
func decode(t testing.TB, line string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("%v in %q", err, line)
	}
	return m
}

// seal gives a line without a hash a correct one, as an attacker can.
func seal(withoutHash string) string {
	sum := sha256.Sum256([]byte(withoutHash))
	return strings.TrimSuffix(withoutHash, "}") + `,"hash":"` + formatHash(sum) + `"}`
}

// unseal removes the hash.
func unseal(line string) string { return line[:len(line)-hashTail] + "}" }

// fakeSink is a writer whose next writes can fail after some bytes.
type fakeSink struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int // bytes accepted per write; negative: everything
	err   error
	block chan struct{} // when set, a write waits for it
	panic bool
}

func (s *fakeSink) Write(p []byte) (int, error) {
	if s.block != nil {
		<-s.block
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.panic {
		panic(fakeKey)
	}
	if s.err == nil {
		return s.buf.Write(p)
	}
	n := len(p)
	if s.limit >= 0 {
		n = min(n, s.limit)
	}
	s.buf.Write(p[:n])
	return n, s.err
}

func (s *fakeSink) fail(limit int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.limit, s.err = limit, err
}

func (s *fakeSink) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}
