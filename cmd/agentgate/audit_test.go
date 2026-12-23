// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/audit"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// writeAudit writes two chains of three calls and returns the path.
func writeAudit(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	for range 2 {
		rec, err := audit.OpenFile(path, audit.Options{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			cc := &pipeline.CallContext{Method: "tools/call", Tool: "read_file"}
			if err := rec.Record(context.Background(), cc, pipeline.Outcome{Decision: pipeline.Allow()}); err != nil {
				t.Fatal(err)
			}
		}
		if err := rec.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var o, e bytes.Buffer
	code = run(args, &o, &e)
	return code, o.String(), e.String()
}

// TestAuditVerify checks the exit codes 0, 2 and 1, and that a problem is
// reported with its line.
func TestAuditVerify(t *testing.T) {
	path := writeAudit(t)
	code, stdout, stderr := runCLI("audit", "verify", path)
	if code != 0 || stderr != "" || !strings.HasPrefix(stdout, "OK: "+path+": 8 event(s) in 2 chain(s)\n") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	last := regexp.MustCompile(`(?m)^  c-[0-9a-f]{32} events=4 last=(sha256:[0-9a-f]{64})$`).FindAllStringSubmatch(stdout, -1)
	if len(last) != 2 {
		t.Fatalf("stdout = %q", stdout)
	}
	for _, m := range last {
		if code, _, stderr := runCLI("audit", "verify", "--expect-last", m[1], path); code != 0 {
			t.Errorf("--expect-last %s: %d %s", m[1], code, stderr)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	write := func(content string) string {
		p := filepath.Join(t.TempDir(), "changed.log")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	short := write(strings.Join(lines[:5], ""))
	if code, _, _ := runCLI("audit", "verify", short); code != 0 {
		t.Error("a missing end is documented as not visible without --expect-last")
	}
	edited := write(strings.Replace(string(data), lines[5], strings.Replace(lines[5], "read_file", "send_mail", 1), 1))
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"edited line", []string{edited}, 2, "\n  line 6: the hash does not match"},
		{"many problems", []string{write(strings.Repeat("x\n", 30))}, 2, "and 10 more"},
		{"empty", []string{write("")}, 2, "no events"},
		{"missing end", []string{"--expect-last", last[1][1], short}, 2, "no chain ends with the expected hash"},
		{"bad hash", []string{"--expect-last", "sha256:12", path}, 2, "64 lower case hex digits"},
		{"empty hash", []string{"--expect-last=", path}, 2, "64 lower case hex digits"},
		{"missing file", []string{filepath.Join(t.TempDir(), "nope.log")}, 1, "nope.log"},
		{"directory", []string{t.TempDir()}, 1, "audit: "},
		{"no file", nil, 2, auditUsage},
		{"two files", []string{path, path}, 2, auditUsage},
		{"unknown flag", []string{"--nope", path}, 2, auditUsage},
	} {
		code, stdout, stderr := runCLI(append([]string{"audit", "verify"}, tt.args...)...)
		if code != tt.code || stdout != "" || !strings.Contains(stderr, tt.want) {
			t.Errorf("%s: code %d, stdout %q, stderr %q", tt.name, code, stdout, stderr)
		}
	}
	for _, args := range [][]string{{"audit"}, {"audit", "check"}} {
		if code, _, stderr := runCLI(args...); code != 2 || !strings.Contains(stderr, auditUsage) {
			t.Errorf("%v: code %d, stderr %q", args, code, stderr)
		}
	}
	if code, _, _ := runCLI("audit", "verify", "-h"); code != 0 {
		t.Errorf("-h exits %d", code)
	}
}

// TestAuditVerifyIncomplete: lines that a cut-off write left exit 3 when they are
// the only finding, and 2 with any other one.
func TestAuditVerifyIncomplete(t *testing.T) {
	path := writeAudit(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")[:8]
	lastHash := regexp.MustCompile(`"hash":"(.*)"`).FindStringSubmatch(lines[2])[1]
	cut := lines[3][:150] + "\n"
	log := func(l ...string) string { return strings.Join(l, "") }
	crash := log(lines[0], lines[1], lines[2], cut, log(lines[4:]...))
	for _, tt := range []struct {
		name   string
		log    string
		args   []string
		code   int
		stdout int // lines
		want   []string
	}{
		{"crash, then a new chain", crash, nil, 3, 2, []string{"INCOMPLETE: ", ": 1 incomplete line(s), 7 intact event(s) in 2 chain(s)\n  line 4: incomplete", "compare the last hashes"}},
		{"crash at the end", log(lines[0], lines[1], lines[2], cut[:100]), nil, 3, 1, []string{"\n  line 4: incomplete"}},
		{"many", log(lines[0], strings.Repeat("{\n", 30)), nil, 3, 1, []string{"30 incomplete line(s)", "and 10 more incomplete"}},
		{"expected hash is there", crash, []string{"--expect-last", lastHash}, 3, 2, []string{"INCOMPLETE: "}},
		{"expected hash is missing", crash, []string{"--expect-last", "sha256:" + strings.Repeat("0", 64)}, 2, 0, []string{"BROKEN: ", "no chain ends with", "line 4: incomplete"}},
		{"cut inside a chain", log(lines[0], lines[1], lines[2][:150], "\n", log(lines[3:]...)), nil, 2, 0, []string{"BROKEN: ", ": 1 problem(s)", "line 4: seq is 4", "line 3: incomplete"}},
		{"with a changed line", strings.Replace(crash, "read_file", "send_mail", 1), nil, 2, 0, []string{"BROKEN: ", "line 2: the hash does not match", "line 4: incomplete"}},
		{"no event", cut[:20], nil, 2, 0, []string{"BROKEN: ", "no events", "line 1: incomplete"}},
	} {
		p := filepath.Join(t.TempDir(), "audit.log")
		if err := os.WriteFile(p, []byte(tt.log), 0o600); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runCLI(append(append([]string{"audit", "verify"}, tt.args...), p)...)
		if code != tt.code || strings.Count(stdout, "\n") != tt.stdout || strings.Contains(stdout, "OK") {
			t.Errorf("%s: code %d, stdout %q, stderr %q", tt.name, code, stdout, stderr)
		}
		for _, want := range tt.want {
			if !strings.Contains(stderr, want) {
				t.Errorf("%s: %q is not in %q", tt.name, want, stderr)
			}
		}
		if tt.code == 3 {
			if code := run([]string{"audit", "verify", p}, &failAfter{0}, &bytes.Buffer{}); code != 1 {
				t.Errorf("%s: code %d when the result cannot be written, want 1", tt.name, code)
			}
		}
	}
}

// failAfter fails the writes after the first n.
type failAfter struct{ n int }

func (w *failAfter) Write(p []byte) (int, error) {
	if w.n--; w.n < 0 {
		return 0, errors.New("closed")
	}
	return len(p), nil
}

func TestAuditVerifyWriteError(t *testing.T) {
	path := writeAudit(t)
	for n := range 3 {
		if code := run([]string{"audit", "verify", path}, &failAfter{n}, &bytes.Buffer{}); code != 1 {
			t.Errorf("after %d writes: code %d, want 1", n, code)
		}
	}
}
