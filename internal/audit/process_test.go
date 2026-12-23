// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

func childCommand(path string, events int) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestChildProcess$") // #nosec G204 -- the test binary itself
	cmd.Env = append(os.Environ(), childFile+"="+path, fmt.Sprintf("%s=%d", childEvents, events))
	return cmd
}

func startChild(t *testing.T, path string, events int) *exec.Cmd {
	t.Helper()
	cmd := childCommand(path, events)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// TestOneProcess: while one process writes to a file, the start of another one
// fails and leaves no trace in the file. When several start together, one wins.
// Two processes on one file could damage each other's events: a write of one
// that is cut off, and then a line of the other in the same line.
func TestOneProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	const events = 20
	r := openTestFile(t, path)
	for range 2 {
		record(t, r, "parent")
		out, err := childCommand(path, events).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "in use by another process") {
			t.Fatalf("a second process on the file: %v\n%s", err, out)
		}
	}
	record(t, r, "parent")
	wantCalls(t, readFile(t, path), 3, 1)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	var children []*exec.Cmd
	for range 4 {
		children = append(children, startChild(t, path, events))
	}
	started := 0
	for _, c := range children {
		if c.Wait() == nil {
			started++
		}
	}
	if started == 0 {
		t.Fatal("no process could open the file after it was closed")
	}
	wantCalls(t, readFile(t, path), uint64(3+started*events), 1+started) // #nosec G115 -- small numbers
}

// TestKilledProcess kills a process while it writes and starts again. The lock
// ends with the process, at most the line it was writing is reported, and the
// new chain is intact.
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
