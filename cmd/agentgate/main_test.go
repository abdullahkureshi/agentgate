// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestRunVersion(t *testing.T) {
	original := version
	t.Cleanup(func() { version = original })
	version = "v1.2.3-test"

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr: %s", code, stderr.String())
	}
	if got, want := stdout.String(), "agentgate v1.2.3-test\n"; got != want {
		t.Errorf("stdout = %q, want %q", got, want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunWithoutVersion(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
	}{
		{name: "no arguments", args: nil, code: 2},
		{name: "unknown flag", args: []string{"--unknown"}, code: 2},
		{name: "help", args: []string{"--help"}, code: 0},
		{name: "extra argument", args: []string{"--version", "extra"}, code: 2},
		{name: "positional argument only", args: []string{"serve"}, code: 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(tt.args, &stdout, &stderr); code != tt.code {
				t.Errorf("exit code = %d, want %d", code, tt.code)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), "Usage of agentgate") {
				t.Errorf("stderr = %q, want usage text", stderr.String())
			}
		})
	}
}

func TestRunVersionWriteError(t *testing.T) {
	var stderr bytes.Buffer
	if code := run([]string{"--version"}, failingWriter{}, &stderr); code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
}

func TestRunRejectsExtraArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--version", "serve"}, &stdout, &stderr); code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), `unexpected arguments: ["serve"]`) {
		t.Errorf("stderr = %q, want the unexpected argument named", stderr.String())
	}
}
