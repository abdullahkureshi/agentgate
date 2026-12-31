// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// withStdio is one stdio upstream with more fields.
func withStdio(fields string) string {
	return "upstreams: [ { name: fs, transport: stdio, command: [x], " + fields + " } ]\n"
}

func TestUpstreamEnvAndCwd(t *testing.T) {
	const http = "upstreams: [ { name: fs, transport: http, url: 'http://a.test', "
	var many strings.Builder
	for i := range 65 {
		fmt.Fprintf(&many, "V%d: '${X}', ", i)
	}
	for content, want := range map[string]string{
		withStdio("env: {}"):                        "",
		withStdio("cwd: /work"):                     "",
		withStdio(`cwd: 'C:\work'`):                 "",
		withStdio(`cwd: 'C:/work'`):                 "",
		withStdio(`cwd: '\\server\share'`):          "",
		withStdio("cwd: work"):                      "upstreams[0].cwd: must be an absolute path",
		withStdio("cwd: ./work"):                    "upstreams[0].cwd: must be an absolute path",
		withStdio(`cwd: 'C:work'`):                  "upstreams[0].cwd: must be an absolute path",
		withStdio(`cwd: "/a\nb"`):                   "upstreams[0].cwd: must be an absolute path without control characters",
		withStdio("cwd: ''"):                        "upstreams[0].cwd: must not be empty",
		withStdio("cwd: '/${X}'"):                   "upstreams[0].cwd: environment references",
		withStdio("env: { TOKEN: hunter2 }"):        "upstreams[0].env.TOKEN: must be an environment variable reference",
		withStdio("env: { TOKEN: { hunter2: 1 } }"): "upstreams[0].env.TOKEN: must be string, not object",
		withStdio("env: { TOKEN: 'x${X}' }"):        "upstreams[0].env.TOKEN: must be an environment variable reference",
		withStdio("env: { 1A: '${X}' }"):            `upstreams[0].env: invalid variable name "1A"`,
		withStdio("env: { 'A=hunter2': '${X}' }"):   "upstreams[0].env: invalid variable name (name not shown",
		withStdio("env: [ '${X}' ]"):                "upstreams[0].env: must be object, not array",
		withStdio("env: { " + many.String() + "}"):  "upstreams[0].env: must have at most 64 field(s)",
		withStdio("env: { A: '${X}' }"):             "upstreams[0].env.A: environment variable X is not set",
		http + "env: {} } ]\n":                      "upstreams[0].env: not allowed when transport is http",
		http + "cwd: /work } ]\n":                   "upstreams[0].cwd: not allowed when transport is http",
	} {
		checkLoad(t, content, want, "hunter2")
	}

	env := map[string]string{"X": fakeSecret, AgentKeyVariable: fakeAgentKey}
	for content, want := range map[string]string{
		withStdio("env: { Path: '${X}', PATH: '${X}' }"):       "upstreams[0].env: two variables have names that differ only in case",
		withStdio("env: { A: '${" + AgentKeyVariable + "}' }"): "upstreams[0].env.A: must not pass the agent key",
	} {
		_, err := testLoader(env).parse("gateway.yaml", []byte(content))
		if msg := mustValidationError(t, err).Error(); !strings.Contains(msg, want) || strings.Contains(msg, fakeSecret) || strings.Contains(msg, fakeAgentKey) {
			t.Errorf("%s: %s", content, msg)
		}
	}

	cfg, err := testLoader(env).parse("gateway.yaml", []byte(withStdio("env: { API_TOKEN: '${X}' }, cwd: /work")))
	if err != nil {
		t.Fatal(err)
	}
	u := cfg.Upstreams[0]
	if u.Env["API_TOKEN"].Value() != fakeSecret || u.Cwd != "/work" {
		t.Errorf("env and cwd are not loaded")
	}
	js, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out := fmt.Sprintf("%v %+v %#v %s", *cfg, *cfg, *cfg, js); strings.Contains(out, fakeSecret) || !strings.Contains(string(js), `"API_TOKEN":"${X}"`) {
		t.Errorf("the value is shown, or the reference is lost: %s", js)
	}
}

func TestMessageLimits(t *testing.T) {
	l := checkLoad(t, minimal, "", "").Limits
	if l.MaxRequestBytes != 1<<20 || l.MaxResponseBytes != 4<<20 || l.MaxConcurrentCalls != 32 || l.Default != nil {
		t.Errorf("defaults = %+v", l)
	}
	l = checkLoad(t, minimal+"limits: { max_request_bytes: 1024, max_response_bytes: 67108864, max_concurrent_calls: 1024 }\n", "", "").Limits
	if l.MaxRequestBytes != 1024 || l.MaxResponseBytes != 64<<20 || l.MaxConcurrentCalls != 1024 {
		t.Errorf("limits = %+v", l)
	}
	for _, c := range []struct {
		field    string
		low, top int
	}{{"max_request_bytes", 1024, 16 << 20}, {"max_response_bytes", 1024, 64 << 20}, {"max_concurrent_calls", 1, 1024}} {
		at := func(n int) string { return fmt.Sprintf("%slimits: { %s: %d }\n", minimal, c.field, n) }
		checkLoad(t, at(c.low), "", "")
		checkLoad(t, at(c.top), "", "")
		checkLoad(t, at(c.low-1), fmt.Sprintf("limits.%s: must be at least %d", c.field, c.low), "")
		checkLoad(t, at(c.top+1), fmt.Sprintf("limits.%s: must be at most %d", c.field, c.top), "")
	}
}

const severalUpstreams = `
upstreams:
  - { name: web, transport: http, url: 'http://a.test', token: '${WEB}' }
  - { name: files, transport: stdio, command: [x], env: { T: '${FILES}' } }
  - { name: github, transport: stdio, command: [y], env: { T: '${GITHUB}' } }
`

// TestLoadStdio: only the variables of the chosen server are read.
func TestLoadStdio(t *testing.T) {
	var read []string
	l := testLoader(nil)
	l.lookupEnv = func(k string) (string, bool) {
		read = append(read, k)
		return fakeSecret, k == "FILES"
	}
	cfg, u, err := l.parseStdio("gateway.yaml", []byte(severalUpstreams), "files")
	if err != nil {
		t.Fatal(err)
	}
	if u.Name != "files" || u.Env["T"].Value() != fakeSecret || len(cfg.Upstreams) != 3 || fmt.Sprint(read) != "[FILES]" {
		t.Errorf("chose %q, read %v", u.Name, read)
	}
	if cfg.Upstreams[2].Env["T"].Value() != "" {
		t.Error("the secret of another server was read")
	}
	// Without --server when there is one stdio upstream.
	if _, u, err = l.parseStdio("gateway.yaml", []byte(minimal), ""); err != nil || u.Name != "fs" {
		t.Errorf("only server: %q, %v", u.Name, err)
	}

	read = nil
	for _, c := range []struct{ content, server, want string }{
		{severalUpstreams, "", "upstreams: several have transport stdio; choose one with --server: files, github"},
		{severalUpstreams, "Files", `upstreams: no upstream has the name "Files" given with --server`},
		{severalUpstreams, "web", "upstreams[0].transport: this version can run only stdio upstreams"},
		{"upstreams: [ { name: web, transport: http, url: 'http://a.test' } ]\n", "", "upstreams: none has transport stdio"},
		{severalUpstreams + "audit: { log_payloads: true }\n", "", "audit.log_payloads: is not supported"},
		{"upstreams: 1\n", "", "upstreams: must be array"},
	} {
		cfg, _, err := l.parseStdio("gateway.yaml", []byte(c.content), c.server)
		if msg := mustValidationError(t, err).Error(); cfg != nil || !strings.Contains(msg, c.want) {
			t.Errorf("server %q: %s\nwant %s", c.server, msg, c.want)
		}
	}
	if read != nil {
		t.Errorf("variables %v were read although no server was chosen", read)
	}
}

func TestLoadStdioFile(t *testing.T) {
	path := writeFile(t, minimal)
	if _, u, err := LoadStdio(path, "fs"); err != nil || u.Name != "fs" {
		t.Errorf("LoadStdio = %q, %v", u.Name, err)
	}
	if _, _, err := LoadStdio(path+".missing", ""); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}
