// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/abdullahkureshi/agentgate/schemas"
)

// secretHolder keeps secrets the way a consumer of the package would: in
// unexported fields, where fmt cannot call the methods of Secret.
type secretHolder struct {
	name    string
	token   Secret
	ptr     *Secret
	list    []Secret
	byName  map[string]Secret
	any     any
	nested  struct{ inner Secret }
	ptrList []*Secret
}

func secretShapes(t *testing.T) map[string]any {
	t.Helper()
	cfg, err := loadString(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\napprovals: { channel: slack, signing_secret: '${TOK}' }\n", map[string]string{"TOK": fakeSecret})
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Upstreams[0].Token
	if s.Value() != fakeSecret {
		t.Fatal("token not expanded")
	}
	h := secretHolder{name: "n", token: s, ptr: &s, list: []Secret{s}, byName: map[string]Secret{"k": s}, any: s, ptrList: []*Secret{&s}}
	h.nested.inner = s
	return map[string]any{
		"Secret": s, "*Secret": &s, "[]Secret": []Secret{s}, "[]*Secret": []*Secret{&s}, "[1]Secret": [1]Secret{s},
		"map[string]Secret": map[string]Secret{"k": s}, "map[string]*Secret": map[string]*Secret{"k": &s}, "map[Secret]int": map[Secret]int{s: 1},
		"[]any": []any{s, &s}, "holder": h, "*holder": &h, "[]holder": []secretHolder{h}, "[]*holder": []*secretHolder{&h},
		"map[string]holder": map[string]secretHolder{"k": h}, "map[string][]holder": map[string][]secretHolder{"k": {h}},
		"Config": *cfg, "*Config": cfg, "Upstream": cfg.Upstreams[0], "*Approvals": cfg.Approvals,
	}
}

// checkNoSecret fails when out holds the start of the secret, as text, in
// hexadecimal or as decimal bytes ("65 75 73" is AKI), so truncated output is caught too.
func checkNoSecret(t *testing.T, what, out string) {
	t.Helper()
	start := fakeSecret[:5]
	for _, form := range []string{start, fmt.Sprintf("%x", start), fmt.Sprintf("%X", start), fmt.Sprintf("% x", start), fmt.Sprintf("% X", start), "65 75 73"} {
		if strings.Contains(out, form) {
			t.Errorf("%s reveals the secret: %.300s", what, out)
			return
		}
	}
}

// TestSecretHiddenFromFmt formats a secret, in every shape, with every
// letter as the verb.
func TestSecretHiddenFromFmt(t *testing.T) {
	for shape, v := range secretShapes(t) {
		for _, flags := range []string{"", "+", "#", "-", " ", "0", "+#", "# ", "40", ".5", "-40.8"} {
			for verb := 'A'; verb <= 'z'; verb++ {
				if verb > 'Z' && verb < 'a' {
					continue
				}
				format := "%" + flags + string(verb)
				checkNoSecret(t, shape+" with "+format, fmt.Sprintf(format, v))
			}
		}
		checkNoSecret(t, shape+" with Sprint", fmt.Sprint(v))
		checkNoSecret(t, shape+" with Sprintln", fmt.Sprintln(v))
		for _, format := range []string{"no verb", "%*d", "%.*d", "%[2]d", "%!"} { // misuse prints the argument
			checkNoSecret(t, shape+" with "+format, fmt.Sprintf(format, v))
		}
	}
}

// TestSecretHiddenFromSlog logs a secret, in every shape, through both
// standard handlers.
func TestSecretHiddenFromSlog(t *testing.T) {
	for shape, v := range secretShapes(t) {
		var out bytes.Buffer
		for _, h := range []slog.Handler{slog.NewTextHandler(&out, nil), slog.NewJSONHandler(&out, nil)} {
			log := slog.New(h)
			log.Info("m", "v", v)
			log.With("v", v).WithGroup("g").Info("m", slog.Group("h", slog.Any("v", v)))
			log.Error("m", "err", fmt.Errorf("upstream: %v", v))
		}
		checkNoSecret(t, shape+" in slog", out.String())
	}
}

// TestSecretSemantics: hiding the value does not change how a Secret is
// copied, compared, marshalled or tested for being set.
func TestSecretSemantics(t *testing.T) {
	load := func(value string) Secret {
		t.Helper()
		cfg, err := loadString(t, "upstreams:\n  - { name: a, transport: http, url: http://a.test, token: '${TOK}' }\n", map[string]string{"TOK": value})
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Upstreams[0].Token
	}
	a, again, other := load(fakeSecret), load(fakeSecret), load("other")

	if c := a; c != a || !reflect.DeepEqual(a, again) || reflect.DeepEqual(a, other) {
		t.Error("copies or equal secrets compare as different, or different ones as equal")
	}
	if !a.Equal(again) || a.Equal(other) || a.Equal(Secret{}) || a.Equal(Secret{env: "TOK"}) || a.Equal(Secret{env: "X", value: a.value}) || !(Secret{}).Equal(Secret{}) {
		t.Error("Equal does not compare the reference and the value")
	}
	var zero, unexpanded Secret
	if zero.IsSet() || zero.Value() != "" || zero.Env() != "" || zero != (Secret{}) {
		t.Error("the zero Secret is not empty")
	}
	if got := fmt.Sprintf("%v|%s|%d|%#v", zero, zero, zero, zero); got != "|||" {
		t.Errorf("zero Secret prints as %q", got)
	}
	if err := json.Unmarshal([]byte(`"${TOK}"`), &unexpanded); err != nil {
		t.Fatal(err)
	}
	if !unexpanded.IsSet() || unexpanded.Value() != "" {
		t.Errorf("unexpanded: set %v, value %q", unexpanded.IsSet(), unexpanded.Value())
	}
	for _, s := range []Secret{a, unexpanded} {
		if got := fmt.Sprintf("%v|%s|%d|%#v", s, &s, s, s); got != "[REDACTED]|[REDACTED]|[REDACTED]|[REDACTED]" {
			t.Errorf("prints as %q", got)
		}
		js, err := json.Marshal(map[string]any{"v": s, "p": &s})
		if err != nil || string(js) != `{"p":"${TOK}","v":"${TOK}"}` {
			t.Errorf("json = %s, %v", js, err)
		}
	}
	ys, err := yaml.Marshal(map[string]any{"v": a, "p": &a})
	if err != nil {
		t.Fatal(err)
	}
	checkNoSecret(t, "yaml", string(ys))
}

// TestZeroNeverMeansUnlimited: a limit of 0, or one so small that it rounds
// to 0, is an error at its field, because a zero field means "not limited"
// in Limit.
func TestZeroNeverMeansUnlimited(t *testing.T) {
	levels := map[string]string{
		"limits.default":           "limits: { default: { %s } }\n",
		"limits.per_agent.a":       "limits: { per_agent: { a: { %s } } }\n",
		`limits.per_tool["gh/x"]`:  "limits: { per_tool: { gh/x: { %s } } }\n",
		"limits.default (2nd set)": "limits: { default: { calls_per_minute: 5, %s } }\n",
	}
	for level, block := range levels {
		path, _, _ := strings.Cut(level, " ")
		for _, zero := range []string{"0", "0.0", "-0", "-0.0", "1e-400", "-1e-400", "0x0", "!!float 0", "-0.01"} {
			checkLoad(t, minimal+fmt.Sprintf(block, "daily_budget_eur: "+zero), path+".daily_budget_eur: must be greater than 0", "")
		}
		cfg := checkLoad(t, minimal+fmt.Sprintf(block, "daily_budget_eur: 0.01"), "", "")
		if cfg == nil {
			t.Errorf("%s: 0.01 rejected", level)
		}
	}
	for _, zero := range []string{"0", "0.0", "1e-400"} {
		checkLoad(t, minimal+"limits: { default: { calls_per_minute: "+zero+" } }\n", "limits.default.calls_per_minute: must be at least 1", "")
	}
}

// TestSchemaNumbersRejectZero: every number in the schema has a lower bound
// above 0, so a zero cannot pass as "not set" or "not limited". The
// injection threshold is the exception: 0 is its strictest value.
func TestSchemaNumbersRejectZero(t *testing.T) {
	var doc any
	if err := json.Unmarshal(schemas.Gateway(), &doc); err != nil {
		t.Fatal(err)
	}
	found := 0
	var walk func(v any, loc string)
	walk = func(v any, loc string) {
		switch v := v.(type) {
		case map[string]any:
			if typ := v["type"]; typ == "integer" || typ == "number" {
				found++
				minimum, _ := v["minimum"].(float64)
				_, exclusive := v["exclusiveMinimum"].(float64)
				if minimum <= 0 && !exclusive && !strings.HasSuffix(loc, "/injection/properties/threshold") {
					t.Errorf("%s accepts 0", loc)
				}
			}
			for k, child := range v {
				walk(child, loc+"/"+k)
			}
		case []any:
			for _, child := range v {
				walk(child, loc)
			}
		}
	}
	walk(doc, "")
	if found < 7 {
		t.Errorf("found %d numbers in the schema, want at least 7", found)
	}
}

// TestDetectorsRequiredByDefault: ADR-003 item 3, every detector is required
// unless the file says otherwise, also when only enabled is written.
func TestDetectorsRequiredByDefault(t *testing.T) {
	for _, block := range []string{
		"",
		"detectors: {}\n",
		"detectors: { secrets: {}, pii: {}, injection: {}, ml: {} }\n",
		"detectors: { secrets: { enabled: true }, pii: { enabled: true }, injection: { enabled: true }, ml: { enabled: true } }\n",
	} {
		cfg := checkLoad(t, minimal+block, "", "")
		detectors := reflect.ValueOf(cfg.Detectors)
		for i := range detectors.NumField() {
			if !detectors.Field(i).FieldByName("Required").Bool() {
				t.Errorf("%q: %s is not required", block, detectors.Type().Field(i).Name)
			}
		}
	}
	// The example from ADR-003.
	cfg := checkLoad(t, minimal+"detectors:\n  pii: { enabled: true, required: true, entities: [EMAIL, IBAN, PHONE], action: redact }\n  ml:  { enabled: true, required: false, timeout_ms: 40 }\n", "", "")
	if !cfg.Detectors.PII.Required || cfg.Detectors.ML.Required {
		t.Errorf("ADR-003 example: %+v", cfg.Detectors)
	}
}

// TestInlineValueNeverEchoed writes a secret inline in forms that YAML reads
// as something other than a plain string value.
func TestInlineValueNeverEchoed(t *testing.T) {
	const s = fakeSecret
	for _, form := range []string{
		"signing_secret: !" + s, "signing_secret: !" + s + " x", "signing_secret: !!" + s, "signing_secret: !<" + s + "> x",
		"signing_secret: !e!" + s + " x", "signing_secret: !!int " + s, "signing_secret: !!float " + s, "signing_secret: !!bool " + s,
		"signing_secret: !!binary " + s, "signing_secret: !!null " + s, "signing_secret: !!timestamp " + s,
		"signing_secret: *" + s, "signing_secret: &" + s, "signing_secret: &" + s + " x",
		"signing_secret: '" + s, "signing_secret: \"\\q" + s + "\"", "signing_secret: '%" + s + "'", "signing_secret: @" + s, "signing_secret: `" + s,
		"signing_secret: [" + s + "]", "signing_secret: [!" + s + "]", "signing_secret: {" + s + "}", "signing_secret: {" + s + ": !x y}",
		"signing_secret: {" + s + ": 1, " + s + ": 2}", "signing_secret: {" + s + ": '${X}'}", "signing_secret: {a: {" + s + ": !x y}}",
		"signing_secret:" + s, "signing_secret=" + s, "signing_secret :" + s, "signing_secret " + s, "'signing_secret:" + s + "': x",
		"signing_secret:" + s + ": !x y", "signing_secret:" + s + ": '${X}'", "signing_secret:" + s + ", signing_secret:" + s,
		"!" + s + " signing_secret: x", "*" + s + " : x", "? {" + s + ": 1} : x",
	} {
		t.Run(form, func(t *testing.T) {
			for _, content := range []string{
				minimal + "approvals: { channel: slack, " + form + " }\n",
				minimal + "approvals:\n  channel: slack\n  " + form + "\n",
				// Under a secret field that is in the wrong place, the keys
				// of a mapping are ordinary key names.
				minimal + strings.NewReplacer("{", "", "}", "").Replace(form) + "\n",
				"upstreams:\n  - { name: a, transport: http, url: http://a.test, " + strings.ReplaceAll(form, "signing_secret", "token") + " }\n",
			} {
				_, err := testLoader(nil).parse("gateway.yaml", []byte(content))
				if msg := mustValidationError(t, err).Error(); strings.Contains(msg, s) {
					t.Errorf("error repeats the value:\n%s", msg)
				}
			}
		})
	}
	for content, want := range map[string]string{
		"approvals: { channel: slack, signing_secret: !hunter2 }\n":       "approvals.signing_secret: unsupported YAML tag",
		"approvals: { channel: slack, signing_secret: *hunter2 }\n":       "(root): invalid YAML: unknown alias",
		"approvals: { channel: slack, signing_secret:hunter2 }\n":         "approvals: unknown field (name not shown",
		"limits: { per_agent: { a:hunter2: { calls_per_minute: 1 } } }\n": "limits.per_agent: invalid key (name not shown",
	} {
		checkLoad(t, minimal+content, want, "hunter2")
	}
	checkLoad(t, minimal+"approvals: { channel: slack, signing-secret: x, a.b/c: 1 }\n", `approvals: unknown field "a.b/c", "signing-secret"`, "")
	checkLoad(t, minimal+"approvals: { channel: slack, signing_secret:hunter2, colour: x }\n", `approvals: unknown field "colour" and another (name not shown`, "hunter2")
}

// TestBundleCredentialForms applies the credential rules of upstream URLs to
// policy.bundle, for URLs and for the scp form.
func TestBundleCredentialForms(t *testing.T) {
	const (
		ok       = ""
		userInfo = "policy.bundle: must not contain credentials; use"
		query    = "policy.bundle: must not contain credentials in the query string"
		badQuery = "policy.bundle: has an invalid query string"
	)
	for bundle, want := range map[string]string{
		// Query parameters.
		"git+https://h.test/x.git?access_token=" + fakeSecret:        query,
		"git+https://h.test/x.git//b?ref=v1&X-Api-Key=" + fakeSecret: query,
		"git+https://h.test/x.git?%74oken=" + fakeSecret:             query,
		"git+ssh://git@h.test/x.git?password=" + fakeSecret:          query,
		"git@h.test:x.git?token=" + fakeSecret:                       query,
		"bundle?sig=" + fakeSecret:                                   query,
		"git+https://h.test/x.git?a=1;token=" + fakeSecret:           badQuery,
		"git+https://h.test/x.git?a=%zz" + fakeSecret:                badQuery,
		"git+https://h.test/x.git//b?ref=v1":                         ok,
		"git+https://h.test/x.git?ref=v1#section":                    ok,
		// A slash, ? or # in the password.
		"https://u:p/" + fakeSecret + "@h.test/x":      userInfo,
		"https://u:" + fakeSecret + "/a/b@h.test/x":    userInfo,
		"https://u:/" + fakeSecret + "@h.test/x":       userInfo,
		"https://u:p?" + fakeSecret + "@h.test/x":      userInfo,
		"https://u:p#" + fakeSecret + "@h.test/x":      userInfo,
		"https://u:8080:p/" + fakeSecret + "@h.test/x": userInfo,
		"git+ssh://git:p/" + fakeSecret + "@h.test/x":  userInfo,
		"git::https://u:p/" + fakeSecret + "@h.test/x": userInfo,
		"//u:" + fakeSecret + "@h.test/x":              userInfo,
		"https:/u:" + fakeSecret + "@h.test/x":         userInfo,
		"https://h.test:8443/x.git@v1":                 ok,
		"https://[::1]/x.git@v1":                       ok,
		"https://[::1]:8443/x.git@v1":                  ok,
		"https://h.test/a:b@v1":                        ok,
		"file:///srv/a:b@c":                            ok,
		// The scp form.
		"u:" + fakeSecret + "@h.test:x.git":     userInfo,
		"u:p/" + fakeSecret + "@h.test:x.git":   userInfo,
		"u:p@" + fakeSecret + "@h.test:x.git":   userInfo,
		"u:a://" + fakeSecret + "@h.test:x.git": userInfo,
		"git:" + fakeSecret + "@h.test:x.git":   userInfo,
		":" + fakeSecret + "@h.test:x.git":      userInfo,
		"u:" + fakeSecret + "@h.test/x.git":     userInfo,
		"u:/" + fakeSecret + "@h.test:x.git":    userInfo,
		fakeSecret + "@h.test:x.git":            userInfo,
		"git@" + fakeSecret + "@h.test:x.git":   userInfo,
		"git@u:" + fakeSecret + "@h.test:x.git": userInfo,
		"git@h.test:org/x.git":                  ok,
		"git@h.test:org/x.git//b":               ok,
		"git@h.test:org/x.git@v1":               ok,
		"git+ssh://git@h.test:org/x.git":        ok,
		"git@[::1]:org/x.git":                   ok,
		"h.test:org/x.git":                      ok,
		// Local paths.
		"policies/bundle@v1":  ok,
		"bundle@v1":           ok,
		"./a:b@c":             ok,
		"/srv/a:b@c:d":        ok,
		`C:\Users\me@corp\b`:  ok,
		"C:/Users/me@corp/b":  ok,
		`\\server\share\b@v1`: ok,
		"//server/share/b@v1": ok,
	} {
		t.Run(bundle, func(t *testing.T) {
			checkLoad(t, minimal+"policy: { bundle: '"+bundle+"' }\n", want, fakeSecret)
		})
	}
}

// TestAuditNeedsPrimarySink: stdout and file are the primary audit sinks, and
// without one the pipeline cannot start (ADR-004).
func TestAuditNeedsPrimarySink(t *testing.T) {
	const want = `audit.sinks: must include a primary audit sink, "stdout" or "file"`
	for sinks, wantErr := range map[string]string{
		"[stdout]": "", "[otlp, stdout]": "", "[stdout, otlp, syslog]": "",
		"[otlp]": want, "[syslog]": want, "[otlp, syslog]": want,
	} {
		checkLoad(t, minimal+"audit: { sinks: "+sinks+" }\n", wantErr, "")
	}
}

func TestAuditFile(t *testing.T) {
	const noFile, notAllowed, badPath = `audit.file: required when audit.sinks includes "file"`,
		`audit.file: not allowed when audit.sinks does not include "file"`, "audit.file.path: must not be blank"
	for audit, want := range map[string]string{
		"{ sinks: [file], file: { path: /var/log/agentgate/audit.log } }": "",
		"{ sinks: [stdout, file, otlp], file: { path: audit.log } }":      "",
		"{ sinks: [file] }":                                    noFile,
		"{ file: { path: audit.log } }":                        notAllowed,
		"{ sinks: [stdout, otlp], file: { path: audit.log } }": notAllowed,
		"{ sinks: [file], file: {} }":                          "audit.file: must have exactly one of path and dir",
		"{ sinks: [file], file: { dir: /var/log/agentgate } }": "",
		"{ sinks: [file], file: { path: a, dir: b } }":         "audit.file: must have exactly one of path and dir",
		"{ sinks: [file], file: { dir: '' } }":                 "audit.file.dir: must not be empty",
		"{ sinks: [file], file: { dir: ' ' } }":                "audit.file.dir: must not be blank",
		"{ file: { dir: a } }":                                 notAllowed,
		"{ sinks: [file], file: { path: '' } }":                "audit.file.path: must not be empty",
		"{ sinks: [file], file: { path: ' ' } }":               badPath,
		`{ sinks: [file], file: { path: "a\nb" } }`:            badPath,
		"{ sinks: [file], file: { path: a, mode: 1 } }":        `audit.file: unknown field "mode"`,
		"{ sinks: [file], file: { path: '${LOG}' } }":          "audit.file.path: environment references",
		"{ log_payloads: false }":                              "",
		"{ log_payloads: true }":                               "audit.log_payloads: is not supported yet",
	} {
		checkLoad(t, minimal+"audit: "+audit+"\n", want, "")
	}
	cfg, err := loadString(t, minimal+"audit: { sinks: [file], file: { path: audit.log } }\n", nil)
	if err != nil || cfg.Audit.File == nil || cfg.Audit.File.Path != "audit.log" {
		t.Errorf("audit = %+v, %v", cfg, err)
	}
}

// TestAuditHoldsNoAgentKey: the search for agent keys covers the audit section
// too, and the key is not repeated.
func TestAuditHoldsNoAgentKey(t *testing.T) {
	k := fakeAgentKey
	for audit, want := range map[string]string{
		"{ sinks: [file], file: { path: /var/log/" + k + ".log } }": "audit.file.path: holds an agent key",
		"{ sinks: [file], file: { path: a, " + k + ": 1 } }":        "audit.file",
		"{ sinks: [" + k + "] }":                                    "audit.sinks[0]: holds an agent key",
		"{ " + k + ": 1 }":                                          "audit",
		"{ log_payloads: " + k + " }":                               "audit.log_payloads: holds an agent key",
		"{ sinks: [stdout] } # " + k:                                "line ",
	} {
		_, err := testLoader(nil).parse("gateway.yaml", []byte(minimal+"audit: "+audit+"\n"))
		msg := mustValidationError(t, err).Error()
		if !strings.Contains(msg, want) || !strings.Contains(msg, inlineAgentKey) || strings.Contains(msg, k) {
			t.Errorf("%s:\n%s", strings.ReplaceAll(audit, k, "KEY"), msg)
		}
	}
}

// TestListenStrict: values that only a bind would have rejected.
func TestListenStrict(t *testing.T) {
	for listen, want := range map[string]string{
		"x:+80":            "listen: port must be a number from 1 to 65535",
		"x:-0":             "listen: port must be a number from 1 to 65535",
		"a/b:80":           `listen: host must not contain "/"`,
		"127.0.0.1/8:8443": `listen: host must not contain "/"`,
	} {
		checkLoad(t, minimal+"listen: '"+listen+"'\n", want, listen)
	}
}

// TestLongestApprovalTimeout: the longest approval timeout leaves a valid
// explicit request timeout, and the derived one passes the schema.
func TestLongestApprovalTimeout(t *testing.T) {
	const approvals = "approvals: { channel: slack, timeout_seconds: 86400 }\n"
	derived := checkLoad(t, minimal+approvals, "", "").RequestTimeoutSeconds
	explicit := checkLoad(t, minimal+approvals+fmt.Sprintf("request_timeout_seconds: %d\n", derived), "", "")
	if explicit == nil || explicit.RequestTimeoutSeconds != derived {
		t.Errorf("derived request timeout %d is not valid when written out", derived)
	}
	checkLoad(t, minimal+approvals+fmt.Sprintf("request_timeout_seconds: %d\n", derived+1), "request_timeout_seconds: must be at most", "")
}

// TestNumericMapKeyPath: a map key made of digits is not a list index.
func TestNumericMapKeyPath(t *testing.T) {
	for _, field := range []string{"per_agent", "per_tool"} {
		_, err := testLoader(nil).parse("gateway.yaml", []byte(minimal+"limits: { "+field+": { '123': { calls_per_minute: 0 } } }\n"))
		var paths []string
		for _, p := range mustValidationError(t, err).Problems {
			paths = append(paths, p.Path)
		}
		if want := []string{"limits." + field + `["123"].calls_per_minute`}; !slices.Equal(paths, want) {
			t.Errorf("paths = %q, want %q", paths, want)
		}
	}
}
