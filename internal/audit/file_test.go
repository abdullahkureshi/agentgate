// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func openTestFile(t *testing.T, path string) *Recorder {
	t.Helper()
	r, err := OpenFile(path, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestRestart: every start appends a new chain and keeps what is there.
func TestRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	for range 3 {
		r := openTestFile(t, path)
		record(t, r, "a")
		record(t, r, "b")
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if r.Record(context.Background(), testCall("c"), allowed()) == nil || r.Ready(context.Background()) == nil {
			t.Fatal("a closed file was accepted")
		}
	}
	rep := wantCalls(t, readFile(t, path), 6, 3)
	if rep.Chains[0].ID == rep.Chains[1].ID || rep.Chains[0].Events != 3 {
		t.Errorf("chains = %+v", rep.Chains)
	}
	if fi, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, %v", fi.Mode(), err)
	}
}

// TestRestartAfterCrash: the rest of a cut-off line does not damage the next
// event, and a complete line without its line feed is still an event.
func TestRestartAfterCrash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	lines := testLog(t, 2)
	for _, tt := range []struct {
		content string
		valid   bool
	}{{lines[0] + "\n" + lines[1], true}, {lines[0] + "\n" + lines[1][:50], false}} {
		if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
			t.Fatal(err)
		}
		r := openTestFile(t, path)
		record(t, r, "x")
		record(t, r, "x")
		_ = r.Close()
		if tt.valid {
			wantCalls(t, readFile(t, path), 3, 2)
		} else if rep := wantProblem(t, readFile(t, path), 2, "not a complete"); rep.ProblemCount != 1 || rep.Events != 4 {
			t.Errorf("report = %+v", rep)
		}
	}
}

// TestTwoWriters: two recorders on one file mix their lines, not their chains.
func TestTwoWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a, b := openTestFile(t, path), openTestFile(t, path)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			_ = a.Record(context.Background(), testCall("a"), allowed())
		}
	}()
	for range 200 {
		record(t, b, "b")
	}
	<-done
	wantCalls(t, readFile(t, path), 400, 2)
}

func TestOpenFileRefuses(t *testing.T) {
	dir := t.TempDir()
	refuse := func(path, want string) {
		t.Helper()
		r, err := OpenFile(path, testOptions())
		if err == nil {
			_ = r.Close()
			t.Fatalf("%s was accepted", path)
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q", err, want)
		}
	}
	refuse(dir, "not a regular file")
	refuse(filepath.Join(dir, "missing", "audit.log"), "")
	if _, err := os.Stat(filepath.Join(dir, "missing")); err == nil {
		t.Error("the directory was created")
	}
	path := filepath.Join(dir, "mode.log")
	if _, err := OpenFile(path, Options{Mode: 9, Logger: quiet()}); err == nil {
		t.Error("unknown mode accepted")
	}

	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Logf("no symbolic links here: %v", err)
	} else {
		refuse(link, "symbolic link")
		if _, err := os.Stat(target); err == nil {
			t.Error("the target of the link was created")
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o620); err != nil { // #nosec G302 -- the wrong mode is the test.
			t.Fatal(err)
		}
		refuse(path, "can be written by the group")
	}
}

type fakeInfo struct {
	os.FileInfo
	mode os.FileMode
}

func (f fakeInfo) Mode() os.FileMode { return f.mode }

// TestCheckLog covers the kinds of file that not every system can create.
func TestCheckLog(t *testing.T) {
	for mode, ok := range map[os.FileMode]bool{
		0o600: true, 0o640: true, os.ModeSymlink | 0o600: false, os.ModeNamedPipe | 0o600: false, os.ModeDevice | 0o600: false,
		0o660: runtime.GOOS == "windows", 0o602: runtime.GOOS == "windows",
	} {
		if err := checkLog("x", fakeInfo{mode: mode}); (err == nil) != ok {
			t.Errorf("mode %v: %v", mode, err)
		}
	}
}
