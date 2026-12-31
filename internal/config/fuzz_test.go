// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// FuzzLoad feeds arbitrary bytes to the parser. It must never panic, must
// return either a valid Config or a ValidationError, and must never put the
// value of an environment variable into an error message.
func FuzzLoad(f *testing.F) {
	if example, err := os.ReadFile(filepath.Join("..", "..", "examples", "gateway.yaml")); err == nil {
		f.Add(example)
	}
	for _, seed := range []string{
		minimal,
		minimal + "approvals: { channel: slack, webhook_url: '${HOOK}', signing_secret: '${SIGN}' }\n",
		"upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\nlisten: x\n",
		minimal + "fail_open: { enabled: true, reason: r, until: '2026-12-17T08:00:00Z' }\n",
		minimal + "limits: { per_tool: { gh/x: { calls_per_minute: 1 } } }\n",
		minimal + "limits: { default: { daily_budget_eur: 1e-400 } }\naudit: { sinks: [otlp] }\n",
		minimal + "audit: { sinks: [file], file: { path: audit.log } }\n",
		minimal + "    env: { API_TOKEN: '${TOK}', api_token: '${AGENTGATE_KEY}' }\n    cwd: /work\n",
		minimal + "audit: { sinks: [file], file: { dir: logs } }\nlimits: { max_request_bytes: 1024, max_concurrent_calls: 1 }\n",
		"a: &a [x]\nb: *a\n",
		withAgents(rule("id: r, agents: ['claude*'], servers: ['*'], tools: ['get_*', Größe], action: deny")),
		minimal + "agents: [ { name: a, key_sha256: [" + fakeAgentKey + "] } ]\n",
		minimal + "agents: { " + fakeAgentKey + ": *" + fakeAgentKey + " }\n",
		minimal + "# " + fakeAgentKey + "\n",
		minimal + "agents: !" + fakeAgentKey + " []\n",
		minimal + "---\n" + minimal,
		"\uFEFF" + minimal,
		"",
	} {
		f.Add([]byte(seed))
	}

	// envSecret is what every environment variable holds. It is distinct
	// from anything in the seeds, so finding it in an error means a leak.
	const envSecret = "ZZENVSECRETVALUEZZ"
	l := defaultLoader()
	l.now = func() time.Time { return testNow }
	l.lookupEnv = func(string) (string, bool) { return envSecret, true }

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxFileSize {
			return
		}
		cfg, err := l.parse("fuzz.yaml", data)
		if err != nil {
			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("error is %T, want *ValidationError: %v", err, err)
			}
			if cfg != nil {
				t.Fatal("config returned together with an error")
			}
			if len(verr.Problems) == 0 {
				t.Fatal("ValidationError without problems")
			}
			for _, p := range verr.Problems {
				if p.Reason == "" {
					t.Fatalf("problem at %q has no reason", p.Path)
				}
			}
			if holdsAgentKey(err.Error()) {
				t.Fatalf("error contains an agent key:\n%v", err)
			}
			if strings.Contains(err.Error(), envSecret) && !strings.Contains(string(data), envSecret) {
				t.Fatalf("error contains an environment value:\n%v", err)
			}
			return
		}
		if holdsAgentKey(string(data)) {
			t.Fatal("valid config from a file with an agent key")
		}
		if cfg.Mode != ModeEnforce && cfg.Mode != ModeShadow {
			t.Fatalf("mode = %q", cfg.Mode)
		}
		if cfg.Access.Default != ActionDeny && cfg.Access.Default != ActionAllow {
			t.Fatalf("access.default = %q", cfg.Access.Default)
		}
		for _, r := range cfg.Access.Rules {
			if r.ID == "" || len(r.Agents) == 0 || len(r.Servers) == 0 || len(r.Tools) == 0 || r.Action != ActionAllow && r.Action != ActionDeny {
				t.Fatalf("incomplete rule accepted: %+v", r)
			}
		}
		for _, a := range cfg.Agents {
			if a.Name == "" || len(a.KeySHA256) == 0 {
				t.Fatalf("incomplete agent accepted: %+v", a)
			}
		}
		if len(cfg.Upstreams) == 0 {
			t.Fatal("valid config without upstreams")
		}
		if !cfg.Detectors.Secrets.Required || !cfg.Detectors.Injection.Required {
			t.Fatal("built-in detector optional in a valid config")
		}
		if hasFile := slices.Contains(cfg.Audit.Sinks, "file"); hasFile != (cfg.Audit.File != nil) || !hasFile && !slices.Contains(cfg.Audit.Sinks, "stdout") {
			t.Fatalf("no primary audit sink: %v", cfg.Audit.Sinks)
		}
		if l := cfg.Limits.Default; l != nil && *l == (Limit{}) {
			t.Fatal("empty default limit accepted")
		}
		if cfg.Approvals != nil && cfg.RequestTimeoutSeconds <= cfg.Approvals.TimeoutSeconds {
			t.Fatal("request timeout not above approval timeout")
		}
		if cfg.FailOpen.Enabled && (strings.TrimSpace(cfg.FailOpen.Reason) == "" || !cfg.FailOpen.Until.After(testNow) || cfg.FailOpen.Until.Sub(testNow) > MaxFailOpenWindow) {
			t.Fatalf("invalid fail_open accepted: %+v", cfg.FailOpen)
		}
	})
}
