// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"os"
	"path/filepath"
	"testing"
)

// TestFileIsProtectedWhileOpen: Windows refuses every change of the open file,
// so the recorder does not have to look for one.
func TestFileIsProtectedWhileOpen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit.log")
	r := openTestFile(t, path)
	record(t, r, "a")
	for name, change := range map[string]func() error{
		"rename":           func() error { return os.Rename(path, path+".1") },
		"delete":           func() error { return os.Remove(path) },
		"empty":            func() error { return os.Truncate(path, 0) },
		"write":            func() error { return os.WriteFile(path, []byte("x"), 0o600) },
		"rename directory": func() error { return os.Rename(dir, dir+".1") },
		"replace": func() error {
			other := filepath.Join(t.TempDir(), "other.log")
			if err := os.WriteFile(other, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return os.Rename(other, path)
		},
	} {
		if err := change(); err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
	record(t, r, "b")
	wantCalls(t, readFile(t, path), 2, 1)
}
