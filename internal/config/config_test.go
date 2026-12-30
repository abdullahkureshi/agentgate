// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSecret is an obviously fake test secret, allowlisted in .gitleaks.toml.
const fakeSecret = "AKIAEXAMPLEEXAMPLE00"

// testNow is the fixed startup time used by fail_open tests.
var testNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

// minimal is the smallest valid configuration.
const minimal = `
upstreams:
  - name: fs
    transport: stdio
    command: [mcp-server-filesystem, /workspace]
`

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// testLoader uses a fixed clock and the given environment.
func testLoader(env map[string]string) loader {
	l := defaultLoader()
	l.now = func() time.Time { return testNow }
	l.lookupEnv = func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
	return l
}

func loadString(t *testing.T, content string, env map[string]string) (*Config, error) {
	t.Helper()
	return testLoader(env).load(writeFile(t, content))
}

func mustValidationError(t *testing.T, err error) *ValidationError {
	t.Helper()
	var verr *ValidationError
	if !errors.As(err, &verr) {
		t.Fatalf("error = %v (%T), want *ValidationError", err, err)
	}
	return verr
}

func TestLoadSpecExample(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "examples", "gateway.yaml"))
	if err != nil {
		t.Fatalf("Load(examples/gateway.yaml) error: %v", err)
	}

	if cfg.Listen != "0.0.0.0:8443" || cfg.Mode != ModeEnforce {
		t.Errorf("listen, mode = %q, %q", cfg.Listen, cfg.Mode)
	}
	if len(cfg.Upstreams) != 2 {
		t.Fatalf("upstreams = %d, want 2", len(cfg.Upstreams))
	}
	gh, fs := cfg.Upstreams[0], cfg.Upstreams[1]
	if gh.Name != "github" || gh.Transport != TransportHTTP || gh.URL != "http://github-mcp.mcp.svc:8080/mcp" || gh.PinFile != "pins/github.lock.json" {
		t.Errorf("upstreams[0] = %+v", gh)
	}
	if fs.Name != "filesystem" || fs.Transport != TransportStdio || strings.Join(fs.Command, " ") != "mcp-server-filesystem /workspace" {
		t.Errorf("upstreams[1] = %+v", fs)
	}
	if cfg.Policy == nil || cfg.Policy.Bundle != "git+https://github.com/acme/agent-policies.git//bundle" ||
		cfg.Policy.ReloadInterval() != 30*time.Second || cfg.Policy.Query != DefaultPolicyQuery {
		t.Errorf("policy = %+v", cfg.Policy)
	}
	d := cfg.Detectors
	if !d.Secrets.Enabled || d.Secrets.Action != ActionRedact {
		t.Errorf("detectors.secrets = %+v", d.Secrets)
	}
	if !d.PII.Enabled || d.PII.Action != ActionRedact || strings.Join(d.PII.Entities, ",") != "EMAIL,IBAN,PHONE" {
		t.Errorf("detectors.pii = %+v", d.PII)
	}
	if !d.Injection.Enabled || d.Injection.Threshold != 0.8 || d.Injection.Action != ActionDeny {
		t.Errorf("detectors.injection = %+v", d.Injection)
	}
	if cfg.Limits.Default == nil || cfg.Limits.Default.CallsPerMinute != 60 || cfg.Limits.Default.DailyBudgetEUR != 5 {
		t.Errorf("limits.default = %+v", cfg.Limits.Default)
	}
	if cfg.Approvals == nil || cfg.Approvals.Channel != "slack" || cfg.Approvals.Timeout() != 300*time.Second || cfg.Approvals.OnTimeout != "deny" {
		t.Errorf("approvals = %+v", cfg.Approvals)
	}
	if cfg.RequestTimeout() != 360*time.Second {
		t.Errorf("request timeout = %v, want approvals timeout + 60s", cfg.RequestTimeout())
	}
	if strings.Join(cfg.Audit.Sinks, ",") != "stdout,otlp,syslog" || cfg.Audit.LogPayloads {
		t.Errorf("audit = %+v", cfg.Audit)
	}
	if cfg.FailOpen.Enabled || cfg.FailOpen.Active(time.Now()) {
		t.Errorf("fail_open = %+v, want off", cfg.FailOpen)
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := loadString(t, minimal, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	checks := []struct {
		name      string
		got, want any
	}{
		{"listen", cfg.Listen, DefaultListen},
		{"mode", cfg.Mode, ModeEnforce},
		{"request timeout", cfg.RequestTimeout(), DefaultRequestTimeout},
		{"policy", cfg.Policy == nil, true},
		{"approvals", cfg.Approvals == nil, true},
		{"secrets", cfg.Detectors.Secrets, SecretsDetector{Enabled: true, Required: true, Action: ActionRedact}},
		{"pii enabled", cfg.Detectors.PII.Enabled, false},
		{"pii required", cfg.Detectors.PII.Required, true},
		{"pii entities", strings.Join(cfg.Detectors.PII.Entities, ","), "EMAIL,IBAN,PHONE"},
		{"injection", cfg.Detectors.Injection, InjectionDetector{Enabled: true, Required: true, Threshold: 0.8, Action: ActionDeny, TimeoutMS: 2000}},
		{"ml enabled", cfg.Detectors.ML.Enabled, false},
		{"ml required", cfg.Detectors.ML.Required, true},
		{"ml timeout", cfg.Detectors.ML.Timeout(), DefaultMLTimeout},
		{"limits", cfg.Limits.Default == nil && cfg.Limits.PerAgent == nil && cfg.Limits.PerTool == nil, true},
		{"audit sinks", strings.Join(cfg.Audit.Sinks, ","), "stdout"},
		{"log payloads", cfg.Audit.LogPayloads, false},
		{"fail_open", cfg.FailOpen.Enabled, false},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestLoadExplicitValues(t *testing.T) {
	cfg, err := loadString(t, `
listen: "[::1]:9000"
mode: shadow
request_timeout_seconds: 700
upstreams:
  - name: api
    transport: http
    url: https://mcp.example.test/mcp
policy:
  bundle: ./bundle
  reload_seconds: 5
  query: data.custom.decision
detectors:
  secrets: { enabled: false, action: deny }
  pii: { enabled: true, required: false, entities: [EMAIL] }
  injection: { threshold: 0, timeout_ms: 100 }
  ml: { enabled: true, required: true, timeout_ms: 100 }
limits:
  per_agent:
    claude-code: { calls_per_minute: 10 }
  per_tool:
    github/push_files: { daily_budget_eur: 0.5 }
approvals: { channel: webhook, timeout_seconds: 600 }
audit: { sinks: [otlp, stdout], log_payloads: false }
`, nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Mode != ModeShadow || cfg.Listen != "[::1]:9000" || cfg.RequestTimeoutSeconds != 700 {
		t.Errorf("top level = %q %q %d", cfg.Mode, cfg.Listen, cfg.RequestTimeoutSeconds)
	}
	if cfg.Policy.ReloadSeconds != 5 || cfg.Policy.Query != "data.custom.decision" {
		t.Errorf("policy = %+v", cfg.Policy)
	}
	if cfg.Detectors.Secrets.Enabled || cfg.Detectors.Secrets.Action != ActionDeny || !cfg.Detectors.Secrets.Required {
		t.Errorf("secrets = %+v", cfg.Detectors.Secrets)
	}
	if cfg.Detectors.PII.Required || strings.Join(cfg.Detectors.PII.Entities, ",") != "EMAIL" || cfg.Detectors.PII.Action != ActionRedact {
		t.Errorf("pii = %+v", cfg.Detectors.PII)
	}
	if cfg.Detectors.Injection.Threshold != 0 || cfg.Detectors.Injection.Timeout() != 100*time.Millisecond || cfg.Detectors.ML.TimeoutMS != 100 || !cfg.Detectors.ML.Required {
		t.Errorf("injection, ml = %+v %+v", cfg.Detectors.Injection, cfg.Detectors.ML)
	}
	if cfg.Limits.PerAgent["claude-code"].CallsPerMinute != 10 || cfg.Limits.PerTool["github/push_files"].DailyBudgetEUR != 0.5 {
		t.Errorf("limits = %+v", cfg.Limits)
	}
	if cfg.Approvals.Channel != "webhook" || cfg.Approvals.OnTimeout != "deny" {
		t.Errorf("approvals = %+v", cfg.Approvals)
	}
	if cfg.Audit.LogPayloads || strings.Join(cfg.Audit.Sinks, ",") != "otlp,stdout" {
		t.Errorf("audit = %+v", cfg.Audit)
	}
}

// TestLoadInvalid checks that each invalid file fails with the field path
// and the reason.
func TestLoadInvalid(t *testing.T) {
	const http = "upstreams:\n  - { name: a, transport: http, url: http://a.test/mcp }\n"
	tests := []struct {
		name    string
		content string
		want    []string // each must appear as a problem line "path: reason..."
	}{
		// Structure and types (schema).
		{"unknown top-level key", minimal + "colour: blue\n", []string{`(root): unknown field "colour"`}},
		{"unknown nested key", minimal + "audit: { sink: [stdout] }\n", []string{`audit: unknown field "sink"`}},
		{"unknown upstream key", "upstreams:\n  - { name: a, transport: stdio, command: [x], args: [y] }\n", []string{`upstreams[0]: unknown field "args"`}},
		{"missing upstreams", "mode: enforce\n", []string{`(root): missing required field "upstreams"`}},
		{"empty upstreams", "upstreams: []\n", []string{"upstreams: must have at least 1 item(s)"}},
		{"root is a list", "- a\n", []string{"(root): must be object, not array"}},
		{"root is null", "null\n", []string{"(root): must be object, not null"}},
		{"wrong type", minimal + "request_timeout_seconds: soon\n", []string{"request_timeout_seconds: must be integer, not string"}},
		{"invalid mode", minimal + "mode: block\n", []string{`mode: must be one of "enforce", "shadow"`}},
		{"missing name and transport", "upstreams:\n  - { url: http://a.test }\n", []string{`upstreams[0]: missing required field "name", "transport"`}},
		{"invalid transport", "upstreams:\n  - { name: a, transport: ftp }\n", []string{`upstreams[0].transport: must be one of "http", "stdio"`}},
		{"invalid name", "upstreams:\n  - { name: My Server, transport: stdio, command: [x] }\n", []string{"upstreams[0].name: must match the pattern"}},
		{"url not http", "upstreams:\n  - { name: a, transport: http, url: ftp://a.test }\n", []string{"upstreams[0].url: must be an http:// or https:// URL"}},
		{"empty command", "upstreams:\n  - { name: a, transport: stdio, command: [] }\n", []string{"upstreams[0].command: must have at least 1 item(s)"}},
		{"empty command item", "upstreams:\n  - { name: a, transport: stdio, command: [''] }\n", []string{"upstreams[0].command[0]: must not be empty"}},
		{"threshold above 1", minimal + "detectors: { injection: { threshold: 1.5 } }\n", []string{"detectors.injection.threshold: must be at most 1"}},
		{"threshold below 0", minimal + "detectors: { injection: { threshold: -0.1 } }\n", []string{"detectors.injection.threshold: must be at least 0"}},
		{"action not allowed", minimal + "detectors: { secrets: { action: block } }\n", []string{`detectors.secrets.action: must be one of "allow", "redact", "deny"`}},
		{"pii entity lowercase", minimal + "detectors: { pii: { entities: [email] } }\n", []string{"detectors.pii.entities[0]: must match the pattern"}},
		{"pii entity duplicate", minimal + "detectors: { pii: { entities: [EMAIL, EMAIL] } }\n", []string{"detectors.pii.entities: items 0 and 1 are the same"}},
		{"injection timeout too short", minimal + "detectors: { injection: { timeout_ms: 99 } }\n", []string{"detectors.injection.timeout_ms: must be at least 100"}},
		{"injection timeout too long", minimal + "detectors: { injection: { timeout_ms: 10001 } }\n", []string{"detectors.injection.timeout_ms: must be at most 10000"}},
		{"ml timeout zero", minimal + "detectors: { ml: { timeout_ms: 0 } }\n", []string{"detectors.ml.timeout_ms: must be at least 1"}},
		{"policy without bundle", minimal + "policy: { reload_seconds: 30 }\n", []string{`policy: missing required field "bundle"`}},
		{"policy query", minimal + "policy: { bundle: b, query: 'x; y' }\n", []string{"policy.query: must match the pattern"}},
		{"reload zero", minimal + "policy: { bundle: b, reload_seconds: 0 }\n", []string{"policy.reload_seconds: must be at least 1"}},
		{"on_timeout allow", minimal + "approvals: { channel: slack, on_timeout: allow }\n", []string{`approvals.on_timeout: must be one of "deny"`}},
		{"approvals without channel", minimal + "approvals: { timeout_seconds: 10 }\n", []string{`approvals: missing required field "channel"`}},
		{"unknown sink", minimal + "audit: { sinks: [kafka] }\n", []string{`audit.sinks[0]: must be one of "stdout", "file", "otlp", "syslog"`}},
		{"empty limit", minimal + "limits: { default: {} }\n", []string{"limits.default: must have at least 1 field(s)"}},
		{"negative budget", minimal + "limits: { default: { daily_budget_eur: -1 } }\n", []string{"limits.default.daily_budget_eur: must be greater than 0"}},
		{"bad agent key", minimal + "limits: { per_agent: { '-x': { calls_per_minute: 1 } } }\n", []string{`limits.per_agent: invalid key "-x"`}},
		{"bad tool key", minimal + "limits: { per_tool: { '-x': { calls_per_minute: 1 } } }\n", []string{`limits.per_tool: invalid key "-x"`}},
		{"until not a date", minimal + "fail_open: { until: tomorrow }\n", []string{"fail_open.until: must be a valid date-time"}},

		// Environment references and secrets.
		{"env reference in plain field", "upstreams:\n  - { name: a, transport: http, url: 'http://${HOST}/mcp' }\n", []string{"upstreams[0].url: environment references (${...}) are allowed only in secret fields"}},
		{"env reference in command", "upstreams:\n  - { name: a, transport: stdio, command: ['${BIN}'] }\n", []string{"upstreams[0].command[0]: environment references (${...}) are allowed only in secret fields"}},
		{"env reference in key", minimal + "limits: { per_tool: { '${X}': { calls_per_minute: 1 } } }\n", []string{"limits.per_tool: environment references (${...}) are not allowed in keys"}},
		{"inline secret", "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: plain-text-token }\n", []string{"upstreams[0].token: must be an environment variable reference ${ENV_NAME}"}},
		{"secret with extra text", minimal + "approvals: { channel: slack, signing_secret: 'x${KEY}' }\n", []string{"approvals.signing_secret: must be an environment variable reference"}},
		{"lowercase env name", minimal + "approvals: { channel: slack, webhook_url: '${hook}' }\n", []string{"approvals.webhook_url: must be an environment variable reference"}},
		{"missing env var", "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${NOT_SET}' }\n", []string{"upstreams[0].token: environment variable NOT_SET is not set"}},
		{"empty env var", "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${EMPTY}' }\n", []string{"upstreams[0].token: environment variable EMPTY is empty"}},

		// YAML.
		{"yaml syntax", "upstreams: [\n", []string{"(root): invalid YAML"}},
		{"empty file", "", []string{"(root): the file is empty"}},
		{"comments only", "# nothing\n", []string{"(root): the file is empty"}},
		{"two documents", minimal + "---\n" + minimal, []string{"(root): the file must contain exactly one YAML document"}},
		{"anchor", "upstreams:\n  - &u { name: a, transport: stdio, command: [x] }\n  - *u\n", []string{"upstreams[0]: YAML anchors and aliases are not supported"}},
		{"merge key", "base: &b { x: 1 }\nupstreams:\n  - { <<: *b, name: a }\n", []string{"base: YAML anchors and aliases are not supported", "upstreams[0]: YAML merge keys (<<) are not supported"}},
		{"duplicate key", minimal + "mode: enforce\nmode: shadow\n", []string{"mode: duplicate key"}},
		{"non-string key", minimal + "1: x\n", []string{"(root): mapping keys must be strings"}},
		{"integer overflow", minimal + "request_timeout_seconds: !!int 99999999999999999999\n", []string{"request_timeout_seconds: integer out of range"}},
		{"huge number", minimal + "request_timeout_seconds: 99999999999999999999\n", []string{"request_timeout_seconds: must be"}},
		{"not finite", minimal + "detectors: { injection: { threshold: .nan } }\n", []string{"detectors.injection.threshold: must be a finite number"}},
		{"custom tag", minimal + "listen: !host x\n", []string{"listen: unsupported YAML tag"}},
		{"binary tag", minimal + "listen: !!binary aGVsbG8=\n", []string{"listen: unsupported YAML tag"}},
		{"bad bool", minimal + "audit: { log_payloads: !!bool maybe }\n", []string{"audit.log_payloads: invalid boolean"}},

		// Cross-field checks.
		{"duplicate upstream names", "upstreams:\n  - { name: a, transport: stdio, command: [x] }\n  - { name: a, transport: stdio, command: [y] }\n", []string{`upstreams[1].name: duplicate upstream name "a" (also used by upstreams[0])`}},
		{"http without url", "upstreams:\n  - { name: a, transport: http }\n", []string{"upstreams[0].url: required when transport is http"}},
		{"http with command", "upstreams:\n  - { name: a, transport: http, url: http://a.test, command: [x] }\n", []string{"upstreams[0].command: not allowed when transport is http"}},
		{"stdio without command", "upstreams:\n  - { name: a, transport: stdio }\n", []string{"upstreams[0].command: required when transport is stdio"}},
		{"stdio with url", "upstreams:\n  - { name: a, transport: stdio, command: [x], url: http://a.test }\n", []string{"upstreams[0].url: not allowed when transport is stdio"}},
		{"stdio with token", "upstreams:\n  - { name: a, transport: stdio, command: [x], token: '${TOKEN}' }\n", []string{"upstreams[0].token: not allowed when transport is stdio"}},
		{"url without host", "upstreams:\n  - { name: a, transport: http, url: 'http:///mcp' }\n", []string{"upstreams[0].url: must include a host"}},
		{"url unparsable", "upstreams:\n  - { name: a, transport: http, url: 'http://a b.test:x/' }\n", []string{"upstreams[0].url: is not a valid URL"}},
		{"url with credentials", "upstreams:\n  - { name: a, transport: http, url: 'https://user:pw@a.test/mcp' }\n", []string{"upstreams[0].url: must not contain credentials"}},
		{"bundle with credentials", minimal + "policy: { bundle: 'git+https://user:pw@git.test/p.git//b' }\n", []string{"policy.bundle: must not contain credentials"}},
		{"listen without port", minimal + "listen: localhost\n", []string{"listen: must be host:port"}},
		{"listen bad port", minimal + "listen: ':99999'\n", []string{"listen: port must be a number from 1 to 65535"}},
		{"secrets optional", minimal + "detectors: { secrets: { required: false } }\n", []string{"detectors.secrets.required: built-in detectors cannot be optional"}},
		{"injection optional", minimal + "detectors: { injection: { required: false } }\n", []string{"detectors.injection.required: built-in detectors cannot be optional"}},
		{"request timeout not above approval timeout", minimal + "request_timeout_seconds: 300\napprovals: { channel: slack }\n", []string{"request_timeout_seconds: must be longer than approvals.timeout_seconds (300)"}},
		{"valid http then invalid", http + "listen: x\n", []string{"listen: must be host:port"}},
	}

	env := map[string]string{"EMPTY": "", "TOKEN": fakeSecret}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadString(t, tt.content, env)
			verr := mustValidationError(t, err)
			if len(verr.Problems) == 0 {
				t.Fatal("no problems listed")
			}
			msg := err.Error()
			for _, want := range tt.want {
				found := false
				for _, p := range verr.Problems {
					if p.Reason == "" {
						t.Errorf("problem at %q has no reason", p.Path)
					}
					if strings.HasPrefix(p.String(), want) {
						found = true
					}
				}
				if !found {
					t.Errorf("no problem starting with %q in:\n%s", want, msg)
				}
				if !strings.Contains(msg, want) {
					t.Errorf("Error() does not contain %q:\n%s", want, msg)
				}
			}
		})
	}
}

func TestLoadAggregatesProblems(t *testing.T) {
	_, err := loadString(t, `
mode: block
colour: blue
upstreams:
  - { name: a, transport: ftp }
detectors: { injection: { threshold: 2 } }
`, nil)
	verr := mustValidationError(t, err)
	want := []string{
		`(root): unknown field "colour"`,
		"detectors.injection.threshold: must be at most 1",
		`mode: must be one of "enforce", "shadow"`,
		`upstreams[0].transport: must be one of "http", "stdio"`,
	}
	if len(verr.Problems) != len(want) {
		t.Fatalf("got %d problems, want %d:\n%v", len(verr.Problems), len(want), err)
	}
	for i, w := range want {
		if got := verr.Problems[i].String(); got != w {
			t.Errorf("problem %d = %q, want %q", i, got, w)
		}
	}
	if !strings.HasPrefix(err.Error(), "invalid configuration ") || !strings.Contains(err.Error(), ": 4 problems\n  ") {
		t.Errorf("Error() = %q", err.Error())
	}
}

func TestLoadCrossFieldProblemsAggregated(t *testing.T) {
	_, err := loadString(t, `
listen: nowhere
upstreams:
  - { name: a, transport: http }
  - { name: a, transport: stdio }
fail_open: { enabled: true }
`, nil)
	verr := mustValidationError(t, err)
	want := []string{
		"fail_open.reason: required when fail_open is enabled",
		"fail_open.until: required when fail_open is enabled",
		"listen: must be host:port, for example 127.0.0.1:8443",
		"upstreams[0].url: required when transport is http",
		"upstreams[1].command: required when transport is stdio",
		`upstreams[1].name: duplicate upstream name "a" (also used by upstreams[0])`,
	}
	if len(verr.Problems) != len(want) {
		t.Fatalf("got %d problems, want %d:\n%v", len(verr.Problems), len(want), err)
	}
	for i, w := range want {
		if got := verr.Problems[i].String(); got != w {
			t.Errorf("problem %d = %q, want %q", i, got, w)
		}
	}
}

func TestSecretExpansion(t *testing.T) {
	cfg, err := loadString(t, `
upstreams:
  - { name: gh, transport: http, url: https://gh.test/mcp, token: '${GH_TOKEN}' }
  - { name: other, transport: http, url: https://other.test/mcp }
approvals:
  channel: slack
  webhook_url: ${SLACK_WEBHOOK}
  signing_secret: ${SLACK_SIGNING}
`, map[string]string{"GH_TOKEN": fakeSecret, "SLACK_WEBHOOK": "https://hooks.example.test/x", "SLACK_SIGNING": "fake-signing-key"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	tok := cfg.Upstreams[0].Token
	if tok.Value() != fakeSecret || tok.Env() != "GH_TOKEN" || !tok.IsSet() {
		t.Errorf("token: env %q, set %v, value matches %v", tok.Env(), tok.IsSet(), tok.Value() == fakeSecret)
	}
	if cfg.Upstreams[1].Token.IsSet() || cfg.Upstreams[1].Token.Value() != "" {
		t.Error("unset token reports a value")
	}
	if cfg.Approvals.WebhookURL.Value() != "https://hooks.example.test/x" || cfg.Approvals.SigningSecret.Value() != "fake-signing-key" {
		t.Error("approval secrets not expanded")
	}

	// The value must not leak through any of the usual ways a config is
	// printed, marshalled or logged.
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "token", tok, "upstream", cfg.Upstreams[0])
	js, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{
		"%v":     fmt.Sprintf("%v", cfg),
		"%+v":    fmt.Sprintf("%+v", *cfg),
		"%#v":    fmt.Sprintf("%#v", *cfg),
		"String": tok.String(),
		"json":   string(js),
		"slog":   logs.String(),
	}
	for name, out := range outputs {
		for _, secret := range []string{fakeSecret, "fake-signing-key", "hooks.example.test"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s output contains a secret value: %s", name, out)
			}
		}
	}
	if !strings.Contains(string(js), `"token":"${GH_TOKEN}"`) {
		t.Errorf("json = %s, want the reference", js)
	}
	if tok.String() != "[REDACTED]" || tok.GoString() != "[REDACTED]" {
		t.Errorf("String, GoString = %q, %q", tok.String(), tok.GoString())
	}
}

func TestLoadReadsProcessEnvironment(t *testing.T) {
	t.Setenv("AGENTGATE_TEST_TOKEN", fakeSecret)
	path := writeFile(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${AGENTGATE_TEST_TOKEN}' }\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Upstreams[0].Token.Value() != fakeSecret {
		t.Error("token not read from the process environment")
	}
}

// TestSecretValuesNeverInErrors puts a secret value where it does not belong
// and checks that no error message repeats it.
func TestSecretValuesNeverInErrors(t *testing.T) {
	tests := []struct {
		name    string
		content string
		env     map[string]string
	}{
		{"inline in secret field", "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: " + fakeSecret + " }\n", nil},
		{"inline in approvals", minimal + "approvals: { channel: slack, signing_secret: " + fakeSecret + " }\n", nil},
		{"credentials in upstream url", "upstreams:\n  - { name: a, transport: http, url: 'https://u:" + fakeSecret + "@a.test' }\n", nil},
		{"credentials in bundle", minimal + "policy: { bundle: 'https://u:" + fakeSecret + "@git.test/b' }\n", nil},
		{"secret as wrong type", minimal + "request_timeout_seconds: " + fakeSecret + "\n", nil},
		{"secret in enum field", minimal + "mode: " + fakeSecret + "\n", nil},
		{"secret in pattern field", "upstreams:\n  - { name: " + fakeSecret + ", transport: stdio, command: [x] }\n", nil},
		{"secret in date field", minimal + "fail_open: { until: " + fakeSecret + " }\n", nil},
		{"expanded secret with other errors", "listen: x\nupstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\n  - { name: a, transport: stdio, command: [x], token: '${TOK}' }\n",
			map[string]string{"TOK": fakeSecret}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadString(t, tt.content, tt.env)
			if err == nil {
				t.Fatal("load succeeded, want an error")
			}
			if strings.Contains(err.Error(), fakeSecret) {
				t.Errorf("error repeats the secret value:\n%v", err)
			}
		})
	}
}

func TestFailOpen(t *testing.T) {
	tests := []struct {
		name    string
		block   string
		wantErr []string
		active  bool
	}{
		{name: "absent", block: "", active: false},
		{name: "disabled ignores other fields", block: "fail_open: { enabled: false, until: '2020-01-01T00:00:00Z' }", active: false},
		{name: "valid", block: "fail_open: { enabled: true, reason: 'INC-1: PII sidecar outage', until: '2026-12-17T08:00:00Z' }", active: true},
		{name: "exactly seven days", block: "fail_open: { enabled: true, reason: r, until: '2026-12-23T12:00:00Z' }", active: true},
		{name: "unquoted timestamp", block: "fail_open: { enabled: true, reason: r, until: 2026-12-17T08:00:00Z }", active: true},
		{name: "missing reason", block: "fail_open: { enabled: true, until: '2026-12-17T08:00:00Z' }", wantErr: []string{"fail_open.reason: required when fail_open is enabled"}},
		{name: "blank reason", block: "fail_open: { enabled: true, reason: '  ', until: '2026-12-17T08:00:00Z' }", wantErr: []string{"fail_open.reason: required when fail_open is enabled"}},
		{name: "missing until", block: "fail_open: { enabled: true, reason: r }", wantErr: []string{"fail_open.until: required when fail_open is enabled"}},
		{name: "expired", block: "fail_open: { enabled: true, reason: r, until: '2026-12-16T11:59:59Z' }", wantErr: []string{"fail_open.until: is in the past"}},
		{name: "more than seven days", block: "fail_open: { enabled: true, reason: r, until: '2026-12-23T12:00:01Z' }", wantErr: []string{"fail_open.until: must be at most 7 days after startup"}},
		{name: "invalid date", block: "fail_open: { enabled: true, reason: r, until: '2026-13-01T00:00:00Z' }", wantErr: []string{"fail_open.until: must be a valid date-time"}},
		{name: "unknown key", block: "fail_open: { enabled: true, reason: r, expires: '2026-12-17T08:00:00Z' }", wantErr: []string{`fail_open: unknown field "expires"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadString(t, minimal+tt.block+"\n", nil)
			if len(tt.wantErr) > 0 {
				verr := mustValidationError(t, err)
				for _, w := range tt.wantErr {
					if !strings.Contains(verr.Error(), w) {
						t.Errorf("error %q does not contain %q", verr.Error(), w)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if got := cfg.FailOpen.Active(testNow); got != tt.active {
				t.Errorf("Active = %v, want %v", got, tt.active)
			}
			if cfg.FailOpen.Active(cfg.FailOpen.Until) {
				t.Error("fail_open still active at its expiry time")
			}
		})
	}
}

func TestFileErrors(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		_, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want not exist", err)
		}
		var verr *ValidationError
		if errors.As(err, &verr) {
			t.Error("a missing file is not a validation error")
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := Load(t.TempDir()); err == nil {
			t.Fatal("loading a directory succeeded")
		}
	})
	t.Run("too large", func(t *testing.T) {
		path := writeFile(t, minimal+"# "+strings.Repeat("x", MaxFileSize)+"\n")
		_, err := Load(path)
		if err == nil || !strings.Contains(err.Error(), "larger than the limit of 1048576 bytes") {
			t.Fatalf("error = %v, want size limit", err)
		}
	})
	t.Run("exactly at the limit", func(t *testing.T) {
		l := testLoader(nil)
		l.maxSize = int64(len(minimal))
		if _, err := l.load(writeFile(t, minimal)); err != nil {
			t.Fatalf("load: %v", err)
		}
		l.maxSize--
		if _, err := l.load(writeFile(t, minimal)); err == nil {
			t.Fatal("file one byte over the limit loaded")
		}
	})
}

// TestValidateSemanticsDirect covers checks that the schema already enforces
// for files, as defence in depth for a Config built in code.
func TestValidateSemanticsDirect(t *testing.T) {
	cfg := defaults()
	cfg.Mode = "audit"
	cfg.Upstreams = []Upstream{{Name: "a", Transport: "grpc"}}
	cfg.Detectors.Injection.Threshold = 1.5
	cfg.Detectors.Injection.TimeoutMS = 0
	cfg.Detectors.PII.Action = "block"
	cfg.Approvals = &Approvals{Channel: "slack", TimeoutSeconds: 10, OnTimeout: "allow"}
	cfg.RequestTimeoutSeconds = 60

	var errs errorList
	validateSemantics(&cfg, testNow, &errs)
	got := errs.asError("code").Error()
	for _, want := range []string{
		`mode: must be "enforce" or "shadow"`,
		`upstreams[0].transport: must be "http" or "stdio"`,
		"detectors.injection.threshold: must be from 0 to 1",
		"detectors.injection.timeout_ms: must be from 100 to 10000",
		`detectors.pii.action: must be "allow", "redact" or "deny"`,
		`approvals.on_timeout: must be "deny"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "request_timeout_seconds") {
		t.Errorf("request timeout 60 > approval timeout 10 reported:\n%s", got)
	}
}

func TestSecretType(t *testing.T) {
	var unset Secret
	if unset.String() != "" || unset.IsSet() {
		t.Errorf("unset secret: String %q, IsSet %v", unset.String(), unset.IsSet())
	}
	if b, err := unset.MarshalJSON(); err != nil || string(b) != `""` {
		t.Errorf("unset MarshalJSON = %s, %v", b, err)
	}
	if v := unset.LogValue(); v.String() != "" {
		t.Errorf("unset LogValue = %q", v.String())
	}
	var s Secret
	for _, in := range []string{`42`, `"plain"`, `"${lower}"`, `"${A}${B}"`} {
		err := s.UnmarshalJSON([]byte(in))
		if !errors.Is(err, errInlineSecret) {
			t.Errorf("UnmarshalJSON(%s) = %v, want errInlineSecret", in, err)
		}
	}
	if err := s.UnmarshalJSON([]byte(`"${MY_SECRET_1}"`)); err != nil || s.Env() != "MY_SECRET_1" || s.Value() != "" {
		t.Errorf("UnmarshalJSON valid reference: env %q, err %v", s.Env(), err)
	}
}

func TestErrorFormatting(t *testing.T) {
	single := (&ValidationError{File: "g.yaml", Problems: []FieldError{{Reason: "the file is empty"}}}).Error()
	if single != "invalid configuration g.yaml: 1 problem\n  (root): the file is empty" {
		t.Errorf("single = %q", single)
	}
	paths := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{"upstreams", "1", "url"}, "upstreams[1].url"},
		{[]string{"limits", "per_tool", "github/push_files"}, `limits.per_tool["github/push_files"]`},
		{[]string{"a", ""}, `a[""]`},
	}
	for _, p := range paths {
		if got := formatPath(p.in); got != p.want {
			t.Errorf("formatPath(%q) = %q, want %q", p.in, got, p.want)
		}
	}
	var l errorList
	l.add([]string{"b"}, "x")
	l.add([]string{"a"}, "y")
	l.add([]string{"b"}, "x")
	if got := l.asError("f").Problems; len(got) != 2 || got[0].Path != "a" {
		t.Errorf("asError = %+v, want sorted and deduplicated", got)
	}
}

func TestSchemaHelpers(t *testing.T) {
	if _, err := compileSchema([]byte("{")); err == nil {
		t.Error("compileSchema accepted invalid JSON")
	}
	if _, err := compileSchema([]byte(`{"type": 5}`)); err == nil {
		t.Error("compileSchema accepted an invalid schema")
	}
	if got := schemaProblems(errors.New("boom")); len(got) != 1 || got[0].Reason != "schema validation failed" {
		t.Errorf("schemaProblems(non-schema error) = %+v", got)
	}
	if got := schemaProblems(nil); got != nil {
		t.Errorf("schemaProblems(nil) = %+v", got)
	}
	// Keywords without a dedicated message fall back to the keyword name.
	sch, err := compileSchema([]byte(`{"type": "integer", "multipleOf": 2, "maxLength": 1}`))
	if err != nil {
		t.Fatal(err)
	}
	got := schemaProblems(sch.Validate(json.Number("3")))
	if len(got) != 1 || got[0].Reason != "does not match the schema (multipleOf)" {
		t.Errorf("fallback = %+v", got)
	}
	if got := patternReason("^x$"); got != "must match the pattern ^x$" {
		t.Errorf("patternReason = %q", got)
	}
}
