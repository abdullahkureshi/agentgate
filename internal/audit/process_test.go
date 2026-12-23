// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// childFile makes the test binary append to this file until it is killed or
// has written childEvents events.
const (
	childFile   = "AGENTGATE_TEST_AUDIT_FILE"
	childEvents = "AGENTGATE_TEST_AUDIT_EVENTS"
)

// TestChildProcess is not a test. The tests below start it as a process.
func TestChildProcess(t *testing.T) {
	path := os.Getenv(childFile)
	if path == "" {
		t.Skip("only runs as a child process")
	}
	var n int
	if _, err := fmt.Sscan(os.Getenv(childEvents), &n); err != nil {
		t.Fatal(err)
	}
	r := openTestFile(t, path)
	for i := 0; n == 0 || i < n; i++ {
		record(t, r, "child")
	}
}

func startChild(t *testing.T, path string, events int) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestChildProcess$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), childFile+"="+path, fmt.Sprintf("%s=%d", childEvents, events))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// TestProcesses: several processes append to one file at the same time. No
// line is lost, mixed or overwritten.
func TestProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	const processes, events = 4, 300
	var children []*exec.Cmd
	for range processes {
		children = append(children, startChild(t, path, events))
	}
	for _, c := range children {
		if err := c.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	rep := wantCalls(t, readFile(t, path), processes*events, processes)
	for _, c := range rep.Chains {
		if c.Events != events+1 {
			t.Errorf("%s has %d events", c.ID, c.Events)
		}
	}
}

// TestKilledProcess kills a process while it writes and starts again. At most
// the line it was writing is reported, and the new chain is intact.
func TestKilledProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	for range 3 {
		size := func() int64 {
			fi, err := os.Stat(path)
			if err != nil {
				return 0
			}
			return fi.Size()
		}
		before := size()
		c := startChild(t, path, 0)
		for deadline := time.Now().Add(30 * time.Second); size() < before+20_000; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				_ = c.Process.Kill()
				t.Fatal("the child writes nothing")
			}
		}
		if err := c.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		_ = c.Wait()
	}
	r := openTestFile(t, path)
	record(t, r, "after")
	rep := verify(t, readFile(t, path))
	if len(rep.Chains) != 4 || rep.ProblemCount > 3 || rep.Chains[3].ID != r.chain.id || rep.Chains[3].Events != 2 {
		t.Errorf("%d chains, problems %v", len(rep.Chains), rep.Problems)
	}
	for _, p := range rep.Problems {
		if !strings.Contains(p.Reason, "a write was cut off") {
			t.Errorf("line %d: %s", p.Line, p.Reason)
		}
	}
}

// TestFileChangedWhileOpen fixes what docs/audit.md says about a file that is
// emptied or renamed under a running gateway: the first is visible in the log,
// the second goes on in the renamed file.
func TestFileChangedWhileOpen(t *testing.T) {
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

	if runtime.GOOS == "windows" {
		return // renaming an open file depends on how it was opened
	}
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := r.Record(context.Background(), testCall("c"), allowed()); err != nil {
		t.Fatal(err)
	}
	if n := len(callLines(readFile(t, path+".1"))); n != 2 {
		t.Errorf("%d lines in the renamed file", n)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("a new file: %v", err)
	}
}
