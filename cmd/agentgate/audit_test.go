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

// writeAudit writes two chains of three events and returns the path.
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
	if code != 0 || stderr != "" || !strings.HasPrefix(stdout, "OK: "+path+": 6 event(s) in 2 chain(s)\n") {
		t.Fatalf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	last := regexp.MustCompile(`(?m)^  c-[0-9a-f]{32} events=3 last=(sha256:[0-9a-f]{64})$`).FindAllStringSubmatch(stdout, -1)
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
	edited := write(strings.Replace(string(data), lines[4], strings.Replace(lines[4], "read_file", "send_mail", 1), 1))
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"edited line", []string{edited}, 2, "\n  line 5: the hash does not match"},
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
