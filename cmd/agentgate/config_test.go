// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigValidate(t *testing.T) {
	example := filepath.Join("..", "..", "examples", "gateway.yaml")
	invalid := writeConfig(t, "mode: block\nupstreams:\n  - { name: a, transport: http }\n")
	missing := filepath.Join(t.TempDir(), "absent.yaml")

	tests := []struct {
		name       string
		args       []string
		code       int
		wantStdout string
		wantStderr []string
	}{
		{name: "valid example", args: []string{"config", "validate", example}, code: 0, wantStdout: "OK: " + example + " is valid\n"},
		{name: "invalid file", args: []string{"config", "validate", invalid}, code: 2, wantStderr: []string{"invalid configuration", `mode: must be one of "enforce", "shadow"`}},
		{name: "missing file", args: []string{"config", "validate", missing}, code: 1, wantStderr: []string{"config:", "absent.yaml"}},
		{name: "no subcommand", args: []string{"config"}, code: 2, wantStderr: []string{"usage: agentgate config validate <file>"}},
		{name: "unknown subcommand", args: []string{"config", "show"}, code: 2, wantStderr: []string{"usage: agentgate config validate <file>"}},
		{name: "no file", args: []string{"config", "validate"}, code: 2, wantStderr: []string{"usage: agentgate config validate <file>"}},
		{name: "two files", args: []string{"config", "validate", example, example}, code: 2, wantStderr: []string{"usage: agentgate config validate <file>"}},
		{name: "unknown flag", args: []string{"config", "validate", "--strict", example}, code: 2, wantStderr: []string{"usage: agentgate config validate <file>"}},
		{name: "help", args: []string{"config", "validate", "--help"}, code: 0, wantStderr: []string{"usage: agentgate config validate <file>"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.code {
				t.Errorf("exit code = %d, want %d; stderr: %s", code, tt.code, stderr.String())
			}
			if got := stdout.String(); got != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tt.wantStdout)
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
				}
			}
			if tt.wantStderr == nil && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
		})
	}
}

func TestConfigValidateWriteError(t *testing.T) {
	var stderr bytes.Buffer
	example := filepath.Join("..", "..", "examples", "gateway.yaml")
	if code := run([]string{"config", "validate", example}, failingWriter{}, &stderr); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
}

func TestUsageListsCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	run([]string{"--help"}, &stdout, &stderr)
	if !strings.Contains(stderr.String(), "config validate <file>") {
		t.Errorf("usage = %q, want the config command listed", stderr.String())
	}
}
