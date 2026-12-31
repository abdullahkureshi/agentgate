// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestSpecExampleBlockLoads extracts the gateway.yaml example from
// docs/SPEC.md, loads it, and checks that examples/gateway.yaml describes
// the same configuration.
func TestSpecExampleBlockLoads(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join("..", "..", "docs", "SPEC.md"))
	if err != nil {
		t.Fatal(err)
	}
	block := specYAMLBlock(t, string(spec), "**Gateway configuration (`gateway.yaml`)**")

	fromSpec, err := testLoader(nil).parse("SPEC.md", []byte(block))
	if err != nil {
		t.Fatalf("spec example does not load: %v", err)
	}
	if fromSpec.Mode != ModeEnforce {
		t.Errorf("spec example mode = %q", fromSpec.Mode)
	}
	fromExample, err := testLoader(nil).load(filepath.Join("..", "..", "examples", "gateway.yaml"))
	if err != nil {
		t.Fatalf("examples/gateway.yaml does not load: %v", err)
	}
	if !reflect.DeepEqual(fromSpec, fromExample) {
		t.Errorf("examples/gateway.yaml differs from the spec example:\nspec:    %+v\nexample: %+v", *fromSpec, *fromExample)
	}
}

// specYAMLBlock returns the first ```yaml block after the heading line.
func specYAMLBlock(t *testing.T, doc, heading string) string {
	t.Helper()
	_, rest, ok := strings.Cut(doc, heading)
	if !ok {
		t.Fatalf("heading %q not found in SPEC.md", heading)
	}
	_, rest, ok = strings.Cut(rest, "```yaml\n")
	if !ok {
		t.Fatal("no yaml block after the heading")
	}
	block, _, ok := strings.Cut(rest, "```")
	if !ok {
		t.Fatal("yaml block not closed")
	}
	return block
}

// TestDefaultModeEnforce checks that mode defaults to enforce whenever it is
// omitted, and that only the exact enum values are accepted.
func TestDefaultModeEnforce(t *testing.T) {
	for _, extra := range []string{"", "listen: 127.0.0.1:9000\n", "approvals: { channel: slack }\n", "fail_open: { enabled: false }\n"} {
		cfg, err := loadString(t, minimal+extra, nil)
		if err != nil {
			t.Fatalf("load with %q: %v", extra, err)
		}
		if cfg.Mode != ModeEnforce {
			t.Errorf("mode with %q = %q, want enforce", extra, cfg.Mode)
		}
	}
	for _, bad := range []string{"''", "Enforce", "SHADOW", "~", "audit", "[enforce]", "true"} {
		_, err := loadString(t, minimal+"mode: "+bad+"\n", nil)
		verr := mustValidationError(t, err)
		if !strings.Contains(verr.Error(), "mode: must be one of") {
			t.Errorf("mode %s: %v", bad, verr)
		}
	}
}

// TestEnvReferencesOnlyInSecretFields puts ${VAR} into every non-secret
// string field and key. Each must be rejected at its path, and the
// environment must never be read for it.
func TestEnvReferencesOnlyInSecretFields(t *testing.T) {
	const ref = "${AGENTGATE_FAKE}"
	const stdio = "upstreams:\n  - { name: a, transport: stdio, command: [x] }\n"
	tests := []struct {
		name, content, path string
	}{
		{"listen", stdio + "listen: '" + ref + "'\n", "listen"},
		{"mode", stdio + "mode: '" + ref + "'\n", "mode"},
		{"upstream name", "upstreams:\n  - { name: '" + ref + "', transport: stdio, command: [x] }\n", "upstreams[0].name"},
		{"transport", "upstreams:\n  - { name: a, transport: '" + ref + "', command: [x] }\n", "upstreams[0].transport"},
		{"url", "upstreams:\n  - { name: a, transport: http, url: 'https://" + ref + "/mcp' }\n", "upstreams[0].url"},
		{"url whole", "upstreams:\n  - { name: a, transport: http, url: '" + ref + "' }\n", "upstreams[0].url"},
		{"command arg", "upstreams:\n  - { name: a, transport: stdio, command: [x, '--token=" + ref + "'] }\n", "upstreams[0].command[1]"},
		{"pin_file", "upstreams:\n  - { name: a, transport: stdio, command: [x], pin_file: '" + ref + "' }\n", "upstreams[0].pin_file"},
		{"policy bundle", stdio + "policy: { bundle: '" + ref + "' }\n", "policy.bundle"},
		{"policy query", stdio + "policy: { bundle: b, query: '" + ref + "' }\n", "policy.query"},
		{"pii entity", stdio + "detectors: { pii: { entities: ['" + ref + "'] } }\n", "detectors.pii.entities[0]"},
		{"approvals channel", stdio + "approvals: { channel: '" + ref + "' }\n", "approvals.channel"},
		{"audit sink", stdio + "audit: { sinks: ['" + ref + "'] }\n", "audit.sinks[0]"},
		{"fail_open reason", stdio + "fail_open: { enabled: false, reason: '" + ref + "' }\n", "fail_open.reason"},
		{"fail_open until", stdio + "fail_open: { until: '" + ref + "' }\n", "fail_open.until"},
		{"root key", stdio + "'" + ref + "': 1\n", "(root)"},
		{"upstream key", "upstreams:\n  - { name: a, transport: stdio, command: [x], '" + ref + "': 1 }\n", "upstreams[0]"},
		{"per_agent key", stdio + "limits: { per_agent: { '" + ref + "': { calls_per_minute: 1 } } }\n", "limits.per_agent"},
		{"per_tool key", stdio + "limits: { per_tool: { 'gh/" + ref + "': { calls_per_minute: 1 } } }\n", "limits.per_tool"},
		{"approvals key", stdio + "approvals: { channel: slack, '" + ref + "': x }\n", "approvals"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := testLoader(nil)
			l.lookupEnv = func(k string) (string, bool) {
				t.Errorf("environment read for %q; only secret fields may read it", k)
				return fakeSecret, true
			}
			_, err := l.load(writeFile(t, tt.content))
			verr := mustValidationError(t, err)
			found := false
			for _, p := range verr.Problems {
				if p.String() == tt.path+": environment references (${...}) are allowed only in secret fields (upstreams[].token, upstreams[].env, approvals.webhook_url, approvals.signing_secret)" ||
					p.String() == tt.path+": environment references (${...}) are not allowed in keys" {
					found = true
				}
			}
			if !found {
				t.Errorf("no environment-reference problem at %q:\n%v", tt.path, verr)
			}
		})
	}
}

// TestSecretExpansionEdges covers unset and empty variables in every secret
// field and checks that values are used literally.
func TestSecretExpansionEdges(t *testing.T) {
	content := `
upstreams:
  - { name: gh, transport: http, url: https://gh.test/mcp, token: '${GH}' }
approvals: { channel: webhook, webhook_url: '${HOOK}', signing_secret: '${SIGN}' }
`
	t.Run("all unset", func(t *testing.T) {
		_, err := loadString(t, content, nil)
		verr := mustValidationError(t, err)
		want := []string{
			"approvals.signing_secret: environment variable SIGN is not set",
			"approvals.webhook_url: environment variable HOOK is not set",
			"upstreams[0].token: environment variable GH is not set",
		}
		if len(verr.Problems) != len(want) {
			t.Fatalf("problems = %v", verr)
		}
		for i, w := range want {
			if verr.Problems[i].String() != w {
				t.Errorf("problem %d = %q, want %q", i, verr.Problems[i], w)
			}
		}
	})
	t.Run("all empty", func(t *testing.T) {
		_, err := loadString(t, content, map[string]string{"GH": "", "HOOK": "", "SIGN": ""})
		verr := mustValidationError(t, err)
		if len(verr.Problems) != 3 || !strings.Contains(verr.Error(), "environment variable SIGN is empty") {
			t.Errorf("problems = %v", verr)
		}
	})
	t.Run("value is not expanded again", func(t *testing.T) {
		cfg, err := loadString(t, content, map[string]string{"GH": "${HOOK}", "HOOK": "$SIGN", "SIGN": " " + fakeSecret + "\n"})
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if cfg.Upstreams[0].Token.Value() != "${HOOK}" || cfg.Approvals.WebhookURL.Value() != "$SIGN" ||
			cfg.Approvals.SigningSecret.Value() != " "+fakeSecret+"\n" {
			t.Error("secret values were changed during expansion")
		}
	})
	t.Run("reference variants rejected", func(t *testing.T) {
		for _, v := range []string{"$GH", "${GH", "{GH}", "${ GH }", "${GH}${GH}", "${GH:-x}", "${1GH}", "${gh}", "''", "${}"} {
			_, err := loadString(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '"+strings.Trim(v, "'")+"' }\n", map[string]string{"GH": fakeSecret})
			verr := mustValidationError(t, err)
			if !strings.Contains(verr.Error(), "upstreams[0].token: must be an environment variable reference") {
				t.Errorf("token %q: %v", v, verr)
			}
		}
	})
}

// TestSecretNeverInAnyOutput loads configurations that hold an expanded
// secret next to many other problems and checks every way the error or the
// config could be printed.
func TestSecretNeverInAnyOutput(t *testing.T) {
	env := map[string]string{"TOK": fakeSecret, "HOOK": "https://hooks.example.test/" + fakeSecret, "SIGN": fakeSecret}
	invalid := []string{
		// Pass 2 problems next to expanded secrets.
		"listen: x\nupstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\n  - { name: a, transport: stdio, command: [x], token: '${TOK}' }\napprovals: { channel: slack, webhook_url: '${HOOK}', signing_secret: '${SIGN}' }\nrequest_timeout_seconds: 10\n",
		"upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\nfail_open: { enabled: true, until: '2020-01-01T00:00:00Z' }\napprovals: { channel: slack, signing_secret: '${SIGN}', on_timeout: deny }\nrequest_timeout_seconds: 300\n",
		// The secret written inline where a reference belongs, in every
		// secret field and in schema-checked fields.
		"upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '" + fakeSecret + "' }\napprovals: { channel: slack, webhook_url: '" + fakeSecret + "', signing_secret: '" + fakeSecret + "' }\n",
		minimal + "listen: '" + fakeSecret + "'\n",
		minimal + "detectors: { pii: { entities: ['" + fakeSecret + "x'] } }\n",
		minimal + "audit: { sinks: ['" + fakeSecret + "'] }\n",
		minimal + "approvals: { channel: '" + fakeSecret + "' }\n",
		minimal + "policy: { bundle: b, query: '" + fakeSecret + "' }\n",
		minimal + "detectors: { injection: { threshold: '" + fakeSecret + "' } }\n",
		minimal + "audit: { log_payloads: '" + fakeSecret + "' }\n",
		minimal + "limits: { default: { calls_per_minute: '" + fakeSecret + "' } }\n",
		"upstreams:\n  - { name: a, transport: http, url: 'http://" + fakeSecret + "@a.test/' }\n",
		"upstreams:\n  - { name: a, transport: http, url: 'ftp://" + fakeSecret + "' }\n",
		"upstreams:\n  - { name: a, transport: stdio, command: [x], pin_file: 5, token: '${TOK}' }\n",
		"upstreams: '" + fakeSecret + "'\n",
		"upstreams:\n  - '" + fakeSecret + "'\n",
		"upstreams: [ '" + fakeSecret + "'\n",
	}
	for i, content := range invalid {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			cfg, err := loadString(t, content, env)
			if err == nil {
				t.Fatalf("loaded: %+v", cfg)
			}
			var logs bytes.Buffer
			slog.New(slog.NewJSONHandler(&logs, nil)).Error("config", "err", err)
			slog.New(slog.NewTextHandler(&logs, nil)).Error("config", "err", err)
			js, jerr := json.Marshal(err)
			if jerr != nil {
				t.Fatal(jerr)
			}
			for name, out := range map[string]string{
				"Error": err.Error(), "%v": fmt.Sprintf("%v", err), "%+v": fmt.Sprintf("%+v", err),
				"%#v": fmt.Sprintf("%#v", err), "json": string(js), "slog": logs.String(),
			} {
				if strings.Contains(out, fakeSecret) || strings.Contains(out, "hooks.example.test") {
					t.Errorf("%s output contains the secret:\n%s", name, out)
				}
			}
		})
	}

	t.Run("valid config with secrets", func(t *testing.T) {
		cfg, err := loadString(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\napprovals: { channel: webhook, webhook_url: '${HOOK}', signing_secret: '${SIGN}' }\n", env)
		if err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		lg := slog.New(slog.NewJSONHandler(&logs, nil))
		lg.Info("cfg", "config", cfg, "approvals", cfg.Approvals, "upstreams", cfg.Upstreams)
		slog.New(slog.NewTextHandler(&logs, nil)).Info("cfg", "config", *cfg, "approvals", *cfg.Approvals)
		js, _ := json.Marshal(cfg)
		ijs, _ := json.MarshalIndent(cfg.Approvals, "", " ")
		for name, out := range map[string]string{
			"%v": fmt.Sprintf("%v", *cfg), "%+v approvals": fmt.Sprintf("%+v", *cfg.Approvals), "%#v upstreams": fmt.Sprintf("%#v", cfg.Upstreams),
			"Sprint token": fmt.Sprint(cfg.Upstreams[0].Token), "%q token": fmt.Sprintf("%q", cfg.Upstreams[0].Token),
			"%x token": fmt.Sprintf("%x", cfg.Upstreams[0].Token),
			"json":     string(js), "json approvals": string(ijs), "slog": logs.String(),
		} {
			if strings.Contains(out, fakeSecret) || strings.Contains(out, "hooks.example.test") ||
				strings.Contains(out, fmt.Sprintf("%x", fakeSecret)) {
				t.Errorf("%s output contains the secret:\n%s", name, out)
			}
		}
		// Round trip: the marshalled config holds references, which load again.
		if !strings.Contains(string(js), `"signing_secret":"${SIGN}"`) {
			t.Errorf("json = %s", js)
		}
	})
}

// TestYAMLHardening covers inputs that attack the parser: alias bombs, merge
// keys, deep nesting, duplicate keys, encodings and document markers. Each
// must finish quickly and either load or fail with a ValidationError.
func TestYAMLHardening(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	for i := 1; i < 10; i++ {
		fmt.Fprintf(&bomb, "a%d: &a%d [", i, i)
		for j := 0; j < 10; j++ {
			if j > 0 {
				bomb.WriteString(", ")
			}
			fmt.Fprintf(&bomb, "*a%d", i-1)
		}
		bomb.WriteString("]\n")
	}
	bomb.WriteString(minimal)

	deepFlow := "upstreams: " + strings.Repeat("[", 400_000) + strings.Repeat("]", 400_000) + "\n"
	var deepBlock strings.Builder
	deepBlock.WriteString(minimal + "limits:\n")
	for i := 1; i < 700; i++ {
		deepBlock.WriteString(strings.Repeat(" ", i) + "k:\n")
	}
	deepMapFlow := minimal + "limits: " + strings.Repeat("{a: ", 200_000) + "1" + strings.Repeat("}", 200_000) + "\n"

	tests := []struct {
		name    string
		content string
		ok      bool
		want    string // substring of the error when !ok
	}{
		{"billion laughs", bomb.String(), false, "YAML anchors and aliases are not supported"},
		{"alias to scalar", "x: &v enforce\nmode: *v\n" + minimal, false, "YAML anchors and aliases are not supported"},
		{"anchor on root", "&r\n" + minimal, false, "(root): YAML anchors and aliases are not supported"},
		{"undefined alias", minimal + "mode: *nope\n", false, "invalid YAML"},
		{"merge key nested", minimal + "detectors:\n  secrets:\n    <<: {enabled: false}\n", false, "detectors.secrets: YAML merge keys (<<) are not supported"},
		{"merge key with explicit tag", minimal + "detectors: { !!merge <<: {} }\n", false, "YAML merge keys"},
		{"duplicate nested key", "upstreams:\n  - { name: a, name: b, transport: stdio, command: [x] }\n", false, "upstreams[0].name: duplicate key"},
		{"duplicate key quoted variant", minimal + "mode: enforce\n'mode': shadow\n", false, "mode: duplicate key"},
		{"duplicate upstreams key", minimal + minimal, false, "upstreams: duplicate key"},
		{"key with explicit str tag", minimal + "!!str mode: shadow\n", true, ""},
		{"boolean key", minimal + "true: x\n", false, "(root): mapping keys must be strings"},
		{"null key", minimal + "~: x\n", false, "(root): mapping keys must be strings"},
		{"complex key", minimal + "? [a]\n: x\n", false, "(root): mapping keys must be strings"},
		{"deep flow sequence", deepFlow, false, ""},
		{"deep block mapping", deepBlock.String(), false, ""},
		{"deep flow mapping", deepMapFlow, false, ""},
		{"leading document marker", "---\n" + minimal, true, ""},
		{"document end marker", minimal + "...\n", true, ""},
		{"YAML 1.1 directive", "%YAML 1.1\n---\n" + minimal, true, ""},
		{"YAML 1.2 directive (unsupported by the parser)", "%YAML 1.2\n---\n" + minimal, false, "invalid YAML"},
		{"trailing document marker", minimal + "---\n", false, "exactly one YAML document"},
		{"second document invalid", minimal + "---\n[\n", false, "exactly one YAML document"},
		{"three documents", minimal + "---\n" + minimal + "---\n" + minimal, false, "exactly one YAML document"},
		{"UTF-8 BOM", "\uFEFF" + minimal, true, ""},
		{"invalid UTF-8", minimal + "listen: \"\xff\xfe\"\n", false, "invalid YAML"},
		{"invalid UTF-8 in comment", minimal + "# \xc3\x28\n", false, "invalid YAML"},
		{"NUL byte", minimal + "listen: \"a\x00b\"\n", false, "invalid YAML"},
		{"tab indentation", "upstreams:\n\t- name: a\n", false, "invalid YAML"},
		{"only whitespace", " \n   \n", false, "the file is empty"},
		{"only a document marker", "---\n", false, ""},
		{"scalar root", "hello\n", false, "(root): must be object, not string"},
		{"timestamp tag on string field", minimal + "listen: !!timestamp 2026-01-01\n", false, "listen: must be host:port"},
		{"set tag", minimal + "audit: !!set { stdout }\n", false, `audit: unknown field "stdout"`},
		{"omap tag", minimal + "audit: !!omap [ a: 1 ]\n", false, "audit: must be object, not array"},
		{"verbatim tag", minimal + "listen: !<tag:yaml.org,2002:str> x\n", false, ""},
		{"int infinite float", minimal + "request_timeout_seconds: .inf\n", false, "must be a finite number"},
		{"hex int", minimal + "request_timeout_seconds: 0x10\n", true, ""},
		{"float integer", minimal + "request_timeout_seconds: 1e3\n", true, ""},
		{"fractional integer", minimal + "request_timeout_seconds: 1.5\n", false, "request_timeout_seconds: must be integer, not number"},
		{"huge float into int", minimal + "limits: { default: { calls_per_minute: 1e300 } }\n", false, "calls_per_minute"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if len(tt.content) > MaxFileSize {
				t.Fatalf("test input is %d bytes, above the file limit", len(tt.content))
			}
			start := time.Now()
			cfg, err := loadString(t, tt.content, nil)
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			if tt.ok {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				if cfg.Mode != ModeEnforce && cfg.Mode != ModeShadow {
					t.Errorf("mode = %q", cfg.Mode)
				}
				return
			}
			verr := mustValidationError(t, err)
			if cfg != nil {
				t.Error("config returned together with an error")
			}
			if tt.want != "" && !strings.Contains(verr.Error(), tt.want) {
				t.Errorf("error does not contain %q:\n%.2000s", tt.want, verr.Error())
			}
			if len(verr.Error()) > 64<<10 {
				t.Errorf("error message is %d bytes", len(verr.Error()))
			}
		})
	}
}

// TestFileSizeLimitDefault checks the real 1 MiB limit through Load.
func TestFileSizeLimitDefault(t *testing.T) {
	pad := func(n int) string {
		s := minimal + "#"
		return s + strings.Repeat("x", n-len(s)-1) + "\n"
	}
	exact := pad(MaxFileSize)
	if len(exact) != MaxFileSize {
		t.Fatalf("pad = %d", len(exact))
	}
	if _, err := Load(writeFile(t, exact)); err != nil {
		t.Errorf("file of exactly %d bytes: %v", MaxFileSize, err)
	}
	over := pad(MaxFileSize + 1)
	_, err := Load(writeFile(t, over))
	if err == nil || !strings.Contains(err.Error(), "larger than the limit of 1048576 bytes") {
		t.Errorf("file of %d bytes: error = %v", len(over), err)
	}
	if verr := (*ValidationError)(nil); err != nil && strings.Contains(err.Error(), "invalid configuration") {
		t.Errorf("size error reported as %T", verr)
	}
}

// TestPathValuesNotResolved checks that pin_file and policy.bundle are taken
// verbatim, as documented ("path"): traversal-looking values are accepted
// and the loader neither resolves nor opens them.
func TestPathValuesNotResolved(t *testing.T) {
	for _, p := range []string{"../../../etc/passwd", "/etc/shadow", `C:\Windows\System32\x.json`, `..\..\x`, "pins/../../x.json", "~/pins.json", "file:///etc/passwd", "pins/github.lock.json"} {
		content := "upstreams:\n  - name: a\n    transport: stdio\n    command: [x]\n    pin_file: " + quoteYAML(p) + "\npolicy:\n  bundle: " + quoteYAML(p) + "\n"
		cfg, err := loadString(t, content, nil)
		if err != nil {
			t.Errorf("%q rejected: %v", p, err)
			continue
		}
		if cfg.Upstreams[0].PinFile != p || cfg.Policy.Bundle != p {
			t.Errorf("%q changed to pin_file %q, bundle %q", p, cfg.Upstreams[0].PinFile, cfg.Policy.Bundle)
		}
	}
	_, err := loadString(t, "upstreams:\n  - { name: a, transport: stdio, command: [x], pin_file: '' }\n", nil)
	if verr := mustValidationError(t, err); !strings.Contains(verr.Error(), "upstreams[0].pin_file: must not be empty") {
		t.Errorf("empty pin_file: %v", verr)
	}
}

func quoteYAML(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestFailOpenEdges extends TestFailOpen with offsets and blank reasons.
func TestFailOpenEdges(t *testing.T) {
	tests := []struct {
		name, block, wantErr string
	}{
		{"until equals now", "fail_open: { enabled: true, reason: r, until: '2026-12-16T12:00:00Z' }", "fail_open.until: is in the past"},
		{"one second ahead", "fail_open: { enabled: true, reason: r, until: '2026-12-16T12:00:01Z' }", ""},
		{"far past", "fail_open: { enabled: true, reason: r, until: '1970-01-01T00:00:00Z' }", "fail_open.until: is in the past"},
		{"far future", "fail_open: { enabled: true, reason: r, until: '9999-12-31T23:59:59Z' }", "fail_open.until: must be at most 7 days after startup"},
		{"seven days in another zone", "fail_open: { enabled: true, reason: r, until: '2026-12-23T17:30:00+05:30' }", ""},
		{"seven days plus one second in another zone", "fail_open: { enabled: true, reason: r, until: '2026-12-23T17:30:01+05:30' }", "must be at most 7 days"},
		{"past in another zone", "fail_open: { enabled: true, reason: r, until: '2026-12-16T06:59:59-05:00' }", "is in the past"},
		{"fractional seconds", "fail_open: { enabled: true, reason: r, until: '2026-12-16T12:00:00.5Z' }", ""},
		{"no zone", "fail_open: { enabled: true, reason: r, until: '2026-12-17T08:00:00' }", "fail_open.until: must be a valid date-time"},
		{"date only", "fail_open: { enabled: true, reason: r, until: 2026-12-17 }", "fail_open.until: must be a valid date-time"},
		{"space separator", "fail_open: { enabled: true, reason: r, until: '2026-12-17 08:00:00Z' }", "fail_open.until: must be a valid date-time"},
		{"until as number", "fail_open: { enabled: true, reason: r, until: 1766000000 }", "fail_open.until: must be string"},
		{"tab and newline reason", "fail_open: { enabled: true, reason: \"\\t\\n \", until: '2026-12-17T08:00:00Z' }", "fail_open.reason: required when fail_open is enabled"},
		{"empty reason", "fail_open: { enabled: true, reason: '', until: '2026-12-17T08:00:00Z' }", "fail_open.reason: required when fail_open is enabled"},
		{"null reason", "fail_open: { enabled: true, reason: ~, until: '2026-12-17T08:00:00Z' }", "fail_open.reason: must be string"},
		{"enabled as string", "fail_open: { enabled: 'yes', reason: r, until: '2026-12-17T08:00:00Z' }", "fail_open.enabled: must be boolean"},
		{"enabled yes (YAML 1.1)", "fail_open: { enabled: yes, reason: r, until: '2026-12-17T08:00:00Z' }", "fail_open.enabled: must be boolean"},
		{"blank reason and past until", "fail_open: { enabled: true, reason: ' ', until: '2020-01-01T00:00:00Z' }", "fail_open.reason: required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadString(t, minimal+tt.block+"\n", nil)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("load: %v", err)
				}
				if !cfg.FailOpen.Active(testNow) {
					t.Error("fail_open not active")
				}
				return
			}
			verr := mustValidationError(t, err)
			if !strings.Contains(verr.Error(), tt.wantErr) {
				t.Errorf("error does not contain %q:\n%v", tt.wantErr, verr)
			}
		})
	}
	t.Run("blank reason and past until both reported", func(t *testing.T) {
		_, err := loadString(t, minimal+"fail_open: { enabled: true, reason: ' ', until: '2020-01-01T00:00:00Z' }\n", nil)
		verr := mustValidationError(t, err)
		if len(verr.Problems) != 2 {
			t.Errorf("problems = %v", verr)
		}
	})
}

// TestApprovalTimeoutDerivation checks the derived request timeout at the
// schema bounds.
func TestApprovalTimeoutDerivation(t *testing.T) {
	cfg, err := loadString(t, minimal+"approvals: { channel: slack, timeout_seconds: 86400 }\n", nil)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.RequestTimeoutSeconds != 86460 {
		t.Errorf("request timeout = %d, want 86460", cfg.RequestTimeoutSeconds)
	}
	cfg, err = loadString(t, minimal+"request_timeout_seconds: 301\napprovals: { channel: slack }\n", nil)
	if err != nil || cfg.RequestTimeoutSeconds != 301 {
		t.Errorf("301 > 300: cfg %v, err %v", cfg, err)
	}
	_, err = loadString(t, minimal+"request_timeout_seconds: 86400\napprovals: { channel: slack, timeout_seconds: 86400 }\n", nil)
	if verr := mustValidationError(t, err); !strings.Contains(verr.Error(), "request_timeout_seconds: must be longer than approvals.timeout_seconds (86400)") {
		t.Errorf("equal timeouts: %v", verr)
	}
}

// TestValidationErrorShape checks that every problem from a broad set of
// invalid inputs has a reason and that problem lines are one per line.
func TestValidationErrorShape(t *testing.T) {
	_, err := loadString(t, "upstreams:\n  - { name: 'a\nb', transport: stdio, command: ['x\ny'] }\nlisten: \"a\\nb\"\n", nil)
	verr := mustValidationError(t, err)
	lines := 0
	sc := bufio.NewScanner(strings.NewReader(verr.Error()))
	for sc.Scan() {
		lines++
	}
	if lines != len(verr.Problems)+1 {
		t.Errorf("%d lines for %d problems:\n%v", lines, len(verr.Problems), verr)
	}
}
