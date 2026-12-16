// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSecret is an obviously fake test secret, allowlisted in .gitleaks.toml.
const fakeSecret = "AKIAEXAMPLEEXAMPLE00"

// TestConfigValidateExitCodes checks the documented exit codes: 0 valid,
// 2 invalid content or usage, 1 unreadable file. Output goes to stdout only
// on success and to stderr only on failure.
func TestConfigValidateExitCodes(t *testing.T) {
	const minimal = "upstreams:\n  - { name: a, transport: stdio, command: [x] }\n"
	tests := []struct {
		name       string
		path       string
		env        map[string]string
		code       int
		wantStderr string
	}{
		{name: "minimal", path: writeConfig(t, minimal), code: 0},
		{name: "secret from env", path: writeConfig(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${AGENTGATE_CLI_TOKEN}' }\n"),
			env: map[string]string{"AGENTGATE_CLI_TOKEN": fakeSecret}, code: 0},
		{name: "unset env", path: writeConfig(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${AGENTGATE_CLI_UNSET}' }\n"),
			code: 2, wantStderr: "upstreams[0].token: environment variable AGENTGATE_CLI_UNSET is not set"},
		{name: "empty file", path: writeConfig(t, ""), code: 2, wantStderr: "(root): the file is empty"},
		{name: "yaml syntax", path: writeConfig(t, "upstreams: [\n"), code: 2, wantStderr: "(root): invalid YAML"},
		{name: "two documents", path: writeConfig(t, minimal+"---\n"+minimal), code: 2, wantStderr: "exactly one YAML document"},
		{name: "env in plain field", path: writeConfig(t, minimal+"listen: '${HOST}:8443'\n"), code: 2, wantStderr: "listen: environment references (${...}) are allowed only in secret fields"},
		{name: "fail_open blank reason", path: writeConfig(t, minimal+"fail_open: { enabled: true, reason: ' ', until: '2000-01-01T00:00:00Z' }\n"),
			code: 2, wantStderr: "fail_open.reason: required when fail_open is enabled"},
		{name: "too large", path: writeConfig(t, minimal+"#"+strings.Repeat("x", 1<<20)+"\n"), code: 1, wantStderr: "larger than the limit"},
		{name: "directory", path: t.TempDir(), code: 1},
		{name: "missing", path: filepath.Join(t.TempDir(), "nope.yaml"), code: 1, wantStderr: "nope.yaml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{"config", "validate", tt.path}, &stdout, &stderr)
			if code != tt.code {
				t.Errorf("exit code = %d, want %d; stderr: %s", code, tt.code, stderr.String())
			}
			if tt.code == 0 {
				if stdout.String() != "OK: "+tt.path+" is valid\n" || stderr.Len() != 0 {
					t.Errorf("stdout %q, stderr %q", stdout.String(), stderr.String())
				}
				return
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on failure", stdout.String())
			}
			if stderr.Len() == 0 || !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// TestConfigValidateNeverPrintsSecrets checks both the inline-secret error
// and an invalid file whose secret was expanded from the environment.
func TestConfigValidateNeverPrintsSecrets(t *testing.T) {
	t.Setenv("AGENTGATE_CLI_TOKEN", fakeSecret)
	for _, content := range []string{
		"upstreams:\n  - { name: a, transport: http, url: http://a.test, token: " + fakeSecret + " }\n",
		"upstreams:\n  - { name: a, transport: http, url: 'https://u:" + fakeSecret + "@a.test' }\n",
		"listen: x\nupstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${AGENTGATE_CLI_TOKEN}' }\n  - { name: a, transport: stdio, command: [x], token: '${AGENTGATE_CLI_TOKEN}' }\n",
	} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"config", "validate", writeConfig(t, content)}, &stdout, &stderr); code != 2 {
			t.Errorf("exit code = %d, want 2", code)
		}
		if strings.Contains(stdout.String()+stderr.String(), fakeSecret) {
			t.Errorf("output contains the secret:\n%s%s", stdout.String(), stderr.String())
		}
	}
}
