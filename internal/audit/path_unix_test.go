// SPDX-License-Identifier: Apache-2.0

//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// TestLogFileMoved moves the log away under a running gateway, as a rotation
// tool or an attacker can. No call is forwarded until the same file is back.
func TestLogFileMoved(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name       string
		move, back func(path, spare string) error // spare is a second name of the log
		want       string
	}{
		{"renamed",
			func(path, _ string) error { return os.Rename(path, path+".1") },
			func(path, _ string) error { return os.Rename(path+".1", path) }, "renamed or deleted"},
		{"deleted",
			func(path, _ string) error { return os.Remove(path) },
			func(path, spare string) error { return os.Link(spare, path) }, "renamed or deleted"},
		{"replaced by an empty file",
			func(path, _ string) error {
				if err := os.Remove(path); err != nil {
					return err
				}
				return os.WriteFile(path, nil, 0o600)
			},
			func(path, spare string) error {
				if err := os.Remove(path); err != nil {
					return err
				}
				return os.Link(spare, path)
			}, "it was replaced"},
		{"replaced by a link to it",
			func(path, _ string) error {
				if err := os.Rename(path, path+".1"); err != nil {
					return err
				}
				return os.Symlink(path+".1", path)
			},
			func(path, _ string) error { return os.Rename(path+".1", path) }, "it was replaced"},
		{"directory renamed",
			func(path, _ string) error { return os.Rename(filepath.Dir(path), filepath.Dir(path)+".1") },
			func(path, _ string) error { return os.Rename(filepath.Dir(path)+".1", filepath.Dir(path)) }, "renamed or deleted"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path, spare := filepath.Join(dir, "logs", "audit.log"), filepath.Join(dir, "spare")
			must(os.Mkdir(filepath.Dir(path), 0o700))
			var logs bytes.Buffer
			opts := testOptions()
			opts.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			r, err := OpenFile(path, opts)
			must(err)
			defer func() { _ = r.Close() }()
			must(os.Link(path, spare))

			forwarded := 0
			fwd := pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
				forwarded++
				return json.RawMessage(`{}`), nil
			})
			p := newTestPipeline(t, pipeline.Options{}, r)
			run := func() pipeline.Decision { return p.Run(context.Background(), testCall("read"), fwd).Decision }
			if d := run(); d.Verdict != pipeline.VerdictAllow {
				t.Fatalf("before: %v", d)
			}
			before := readFile(t, spare)

			must(tt.move(path, spare))
			for range 3 {
				if d := run(); d.RuleID != "audit.unavailable" {
					t.Fatalf("while the file is away: %v", d)
				}
			}
			if err := r.Ready(context.Background()); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Ready = %v, want %q", err, tt.want)
			}
			if got := logs.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, tt.want) || !strings.Contains(got, path) {
				t.Errorf("the gateway's log = %s", got)
			}
			if readFile(t, spare) != before {
				t.Error("an event was written to the file that is away")
			}

			must(tt.back(path, spare))
			if d := run(); d.RuleID != "audit.unavailable" { // its event shows that the log works
				t.Errorf("first call after the file came back: %v", d)
			}
			if d := run(); d.Verdict != pipeline.VerdictAllow || forwarded != 2 {
				t.Errorf("second call after the file came back: %v, %d forwarded", d, forwarded)
			}
			wantCalls(t, readFile(t, path), 3, 1)
			if m := decode(t, callLines(readFile(t, path))[1]); m["events_lost"] != 3.0 {
				t.Errorf("events_lost = %v, want 3", m["events_lost"])
			}
		})
	}
}

// TestLogFileMovedDuringCall: a call that is at the MCP server when the log
// goes away is denied, and its event is not written to the moved file.
func TestLogFileMovedDuringCall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	p := newTestPipeline(t, pipeline.Options{}, openTestFile(t, path))
	out := p.Run(context.Background(), testCall("read"), pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
		return json.RawMessage(`{}`), os.Rename(path, path+".1")
	}))
	if out.Decision.RuleID != "audit.unavailable" || out.Result != nil {
		t.Errorf("outcome = %v", out)
	}
	wantCalls(t, readFile(t, path+".1"), 0, 1)
}

// TestTruncatedLog fixes what docs/audit.md says about copytruncate: the file
// is the same one, so the gateway goes on, and the chain in it has no start.
func TestTruncatedLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	r := openTestFile(t, path)
	record(t, r, "a")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	record(t, r, "b")
	log := readFile(t, path)
	if strings.HasPrefix(log, "\x00") {
		t.Error("the file has a hole: it was not opened for appending")
	}
	wantProblem(t, log, 1, "starts with seq 3")
}
