// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStartRefusesBatchFiles: Windows would run them with cmd.exe, which gives
// arguments another meaning. Go finds a batch file also without its extension.
func TestStartRefusesBatchFiles(t *testing.T) {
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	for _, name := range []string{"one.cmd", "two.bat"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("@echo x > \"%~dp0ran\"\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"one.cmd", "one", "ONE.CMD", "two", "two.bat.", "two.bat ", "two.bat. ."} {
		p, err := Start(Command{Path: filepath.Join(dir, name), Dir: dir, Env: os.Environ()}, ProcessOptions{Logger: slog.New(slog.DiscardHandler)})
		if err == nil {
			p.Stop(nil)
			t.Errorf("%q was started", name)
		} else if !strings.Contains(err.Error(), "batch") {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("a batch file has run")
	}
}

func TestResumeWithoutProcess(t *testing.T) {
	if err := resume(0xFFFFFFFE); err == nil {
		t.Error("resume found a thread of a process that does not exist")
	}
}
