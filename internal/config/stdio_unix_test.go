// SPDX-License-Identifier: Apache-2.0

//go:build unix

package config

import (
	"os"
	"strings"
	"testing"
)

// TestLoadStdioWritableFile: whoever can write the file chooses the program that
// the gateway starts.
func TestLoadStdioWritableFile(t *testing.T) {
	path := writeFile(t, minimal)
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o644: true, 0o664: true, 0o646: false, 0o666: false} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		_, _, err := LoadStdio(path, "")
		if ok != (err == nil) {
			t.Errorf("mode %04o: %v", mode, err)
		}
		if !ok && !strings.Contains(mustValidationError(t, err).Error(), "everyone can write the file") {
			t.Errorf("mode %04o: %v", mode, err)
		}
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Errorf("Load, for config validate: %v", err)
	}
}
