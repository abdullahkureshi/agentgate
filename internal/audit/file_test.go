// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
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
		} else {
			wantIncomplete(t, readFile(t, path), 4, 2)
		}
	}
}

// TestOneWriter: a file has one recorder at a time. The one that is refused
// changes nothing, the file can be read meanwhile, and Close ends the lock.
func TestOneWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	a := openTestFile(t, path)
	for range 3 {
		record(t, a, "a")
		if b, err := OpenFile(path, testOptions()); err == nil || b != nil || !strings.Contains(err.Error(), "in use by another process") {
			t.Fatalf("second recorder: %v, %v", b, err)
		}
	}
	wantCalls(t, readFile(t, path), 3, 1)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	record(t, openTestFile(t, path), "b")
	wantCalls(t, readFile(t, path), 4, 2)
}

// TestOptionsBeforeFile: wrong options do not create a file.
func TestOptionsBeforeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	if _, err := OpenFile(path, Options{Mode: 9, Logger: quiet()}); err == nil {
		t.Fatal("unknown mode accepted")
	}
	if _, err := os.Lstat(path); err == nil {
		t.Error("the file was created before the options were checked")
	}
}

// TestFileBrokenFromTheStart: a file that does not take the first event, for
// example on a full disk, gives no recorder. It is closed again, so the next
// start can use it, and what was cut off does not damage the next chain.
func TestFileBrokenFromTheStart(t *testing.T) {
	full := errors.New("no space left on device")
	path := filepath.Join(t.TempDir(), "audit.log")
	for i, limit := range []int{0, 100, 0} {
		r, err := openFile(path, testOptions(), func(f *os.File) io.Writer { return &fullDisk{f, limit, full} })
		if r != nil || !errors.Is(err, full) {
			t.Fatalf("start %d: %v, %v", i, r, err)
		}
	}
	r := openTestFile(t, path)
	record(t, r, "a")
	wantIncomplete(t, readFile(t, path), 2, 1)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	block := make(chan struct{})
	if r, err := openFile(path, testOptions(), func(*os.File) io.Writer { return &fakeSink{block: block} }); r != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a write that hangs: %v, %v", r, err)
	}
	close(block)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) { // it is closed in the background
		r, err := OpenFile(path, testOptions())
		if err == nil {
			_ = r.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
}

// fullDisk writes only the first bytes of each event.
type fullDisk struct {
	f     *os.File
	limit int
	err   error
}

func (d *fullDisk) Write(p []byte) (int, error) {
	n, err := d.f.Write(p[:d.limit])
	return n, errors.Join(err, d.err)
}

// TestCheckPath: only the open file itself is the log.
func TestCheckPath(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "audit.log"), filepath.Join(dir, "other.log")
	for _, p := range []string{path, other} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkPath(path, f); err != nil {
		t.Errorf("the open file: %v", err)
	}
	if err := checkPath(other, f); err == nil || !strings.Contains(err.Error(), "it was replaced") {
		t.Errorf("another file: %v", err)
	}
	if err := checkPath(filepath.Join(dir, "missing.log"), f); err == nil || !strings.Contains(err.Error(), "renamed or deleted") {
		t.Errorf("a missing file: %v", err)
	}
	if err := checkPath("a\x00b", f); err == nil || !strings.Contains(err.Error(), "cannot check") {
		t.Errorf("a path that cannot be read: %v", err)
	}
	_ = f.Close()
	if err := checkPath(path, f); err == nil {
		t.Error("a closed file was accepted")
	}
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
		path := filepath.Join(dir, "mode.log")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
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
