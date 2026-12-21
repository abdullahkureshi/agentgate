// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/schemas"
)

// TestDecodeErrorsHaveFieldPath: values that the JSON Schema types allow but
// Go cannot decode are reported at their field path, without echoing the
// document value.
func TestDecodeErrorsHaveFieldPath(t *testing.T) {
	tests := []struct{ name, block, path, value string }{
		{"until lowercase t and z (valid RFC 3339)", "fail_open: { enabled: true, reason: r, until: '2026-12-17t08:00:00z' }", "fail_open.until", "2026-12-17t08:00:00z"},
		{"until leap second (valid RFC 3339)", "fail_open: { enabled: true, reason: r, until: '2026-12-16T23:59:60Z' }", "fail_open.until", "23:59:60"},
		{"integer that overflows int", "limits: { default: { calls_per_minute: 1e300 } }", "limits.default.calls_per_minute", "1e+300"},
		{"integer above the maximum", "limits: { default: { calls_per_minute: 1000000001 } }", "limits.default.calls_per_minute", "1000000001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadString(t, minimal+tt.block+"\n", nil)
			verr := mustValidationError(t, err)
			if len(verr.Problems) != 1 || verr.Problems[0].Path != tt.path {
				t.Errorf("want exactly one problem, with Path %q:\n%v", tt.path, verr)
			}
			if strings.Contains(verr.Error(), tt.value) {
				t.Errorf("error echoes the document value %q:\n%v", tt.value, verr)
			}
		})
	}
}

// TestUntilSchemaAgreesWithGo: Go can decode every timestamp that the schema
// accepts. The reverse is not needed: encoding/json also takes a few forms
// that are not RFC 3339, such as a comma before the fraction.
func TestUntilSchemaAgreesWithGo(t *testing.T) {
	for value, want := range map[string]bool{
		"2026-12-17T08:00:00Z":            true,
		"2026-12-17T08:00:00.123456789Z":  true,
		"2026-12-17T08:00:00.1234567891Z": true,
		"2026-12-17T23:59:59+23:59":       true,
		"2028-02-29T00:00:00-00:00":       true,
		"0000-01-01T00:00:00Z":            true,
		"2026-12-17t08:00:00Z":            false,
		"2026-12-17T08:00:00z":            false,
		"2026-12-16T23:59:60Z":            false,
		"2026-12-17T00:59:60+01:00":       false,
		"2026-12-17T08:00:00,5Z":          false,
		"2026-12-17T08:00:00.Z":           false,
		"2026-12-17T24:00:00Z":            false,
		"2026-12-17T08:60:00Z":            false,
		"2026-12-17T+8:00:00Z":            false,
		"2026-12-17T08:00:00+24:00":       false,
		"2026-12-17T08:00:00+01:60":       false,
		"2026-12-17T08:00:00+0100":        false,
		"2026-02-29T00:00:00Z":            false,
		"2026-12-17T08:00:00Z\n":          false,
		"":                                false,
	} {
		problems := validateSchema(map[string]any{
			"upstreams": []any{map[string]any{"name": "a", "transport": "stdio"}},
			"fail_open": map[string]any{"until": value},
		})
		js, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var ts time.Time
		goOK := json.Unmarshal(js, &ts) == nil
		if schemaOK := len(problems) == 0; schemaOK != want || (schemaOK && !goOK) {
			t.Errorf("%q: schema accepts %v, Go accepts %v, want %v", value, schemaOK, goOK, want)
		}
	}
}

// TestDecodeStrictProblems covers the fallback for a document that the
// schema would have rejected first.
func TestDecodeStrictProblems(t *testing.T) {
	limits := func(v any) any {
		return map[string]any{"limits": map[string]any{"default": map[string]any{"calls_per_minute": v}}}
	}
	tests := []struct {
		name string
		tree any
		path string
	}{
		{"number out of range", limits(json.Number("1e300")), "limits.default.calls_per_minute"},
		{"wrong type", limits(fakeSecret), "limits.default.calls_per_minute"},
		{"timestamp", map[string]any{"fail_open": map[string]any{"until": fakeSecret}}, ""},
		{"unknown key", map[string]any{fakeSecret: 1}, ""},
		{"not JSON", map[string]any{"listen": func() {}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, problem := decodeStrict(tt.tree)
			if cfg != nil || problem == nil {
				t.Fatalf("decodeStrict = %v, %v, want a problem", cfg, problem)
			}
			if problem.Path != tt.path || problem.Reason == "" {
				t.Errorf("problem = %+v, want Path %q and a reason", *problem, tt.path)
			}
			if strings.Contains(problem.String(), fakeSecret) {
				t.Errorf("problem echoes the document: %v", problem)
			}
		})
	}
}

// TestIntegralFloats: an integer in exponent form is valid for the schema,
// so it must load.
func TestIntegralFloats(t *testing.T) {
	for in, want := range map[string]int{"1e3": 1000, "1e6": 1000000, "2500000.0": 2500000, "1e9": 1000000000} {
		cfg, err := loadString(t, minimal+"limits: { default: { calls_per_minute: "+in+" } }\n", nil)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := cfg.Limits.Default.CallsPerMinute; got != want {
			t.Errorf("%s = %d, want %d", in, got, want)
		}
	}
}

// TestPropertyNamesPathStable: an invalid per_agent or per_tool key is
// reported at its own map every time. The location that jsonschema v6.0.3
// reports for it can be overwritten by a sibling field, depending on map
// iteration order, hence the repetition.
func TestPropertyNamesPathStable(t *testing.T) {
	for _, field := range []string{"per_agent", "per_tool"} {
		for i := range 200 {
			_, err := testLoader(nil).parse("gateway.yaml", []byte(minimal+"limits: { "+field+": { '-x': { calls_per_minute: 1 } } }\n"))
			verr := mustValidationError(t, err)
			if len(verr.Problems) != 1 || verr.Problems[0].String() != "limits."+field+`: invalid key "-x"` {
				t.Fatalf("run %d: %v", i, verr)
			}
		}
	}
}

// TestManySchemaProblemsPathsStable repeats a document with problems in many
// sibling fields: every path must be right in every iteration order.
func TestManySchemaProblemsPathsStable(t *testing.T) {
	const content = `
mode: x
listen: 1
upstreams: [{ name: A, transport: x, command: [''] }, { nope: 1 }]
policy: { reload_seconds: 0 }
detectors: { pii: { entities: [a, a] }, ml: { timeout_ms: 0 } }
limits: { default: {}, per_agent: { '-a': {}, ok: { calls_per_minute: 0 } }, per_tool: { '/t': { x: 1 } } }
approvals: { channel: x }
audit: { sinks: [] }
fail_open: { until: x }
`
	want := []string{
		"approvals.channel", "audit.sinks", "detectors.ml.timeout_ms",
		"detectors.pii.entities", "detectors.pii.entities[0]", "detectors.pii.entities[1]",
		"fail_open.until", "limits.default", "limits.per_agent", `limits.per_agent["-a"]`,
		"limits.per_agent.ok.calls_per_minute", "limits.per_tool", `limits.per_tool["/t"]`,
		"listen", "mode", "policy", "policy.reload_seconds",
		"upstreams[0].command[0]", "upstreams[0].name", "upstreams[0].transport", "upstreams[1]", "upstreams[1]",
	}
	slices.Sort(want)
	for i := range 200 {
		_, err := testLoader(nil).parse("gateway.yaml", []byte(content))
		verr := mustValidationError(t, err)
		got := make([]string, 0, len(verr.Problems))
		for _, p := range verr.Problems {
			got = append(got, p.Path)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("run %d: paths\n got %q\nwant %q\n%v", i, got, want, verr)
		}
	}
}

// TestSchemaLocationsReliable guards the assumptions behind keyPaths: every
// propertyNames in the schema is listed there, and the schema does not use
// contentSchema, the other keyword whose reported location is unreliable.
func TestSchemaLocationsReliable(t *testing.T) {
	var doc any
	if err := json.NewDecoder(bytes.NewReader(schemas.Gateway())).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	found := 0
	var walk func(v any, loc string)
	walk = func(v any, loc string) {
		switch v := v.(type) {
		case map[string]any:
			for k, child := range v {
				at := loc + "/" + k
				switch k {
				case "propertyNames":
					found++
					if keyPaths[schemas.GatewayURL+"#"+at] == nil {
						t.Errorf("%s is missing in keyPaths", at)
					}
				case "contentSchema":
					t.Errorf("%s: the validator reports unreliable locations for contentSchema", at)
				}
				walk(child, at)
			}
		case []any:
			for _, child := range v {
				walk(child, loc)
			}
		}
	}
	walk(doc, "")
	if found != len(keyPaths) {
		t.Errorf("schema has %d propertyNames, keyPaths has %d", found, len(keyPaths))
	}
}

func TestListenHost(t *testing.T) {
	for listen, ok := range map[string]bool{
		":8443": true, "127.0.0.1:8443": true, "[::1]:8443": true, "localhost:8443": true,
		"  :8443": false, " 127.0.0.1:8443": false, "local host:8443": false, "\t:8443": false, "a\u00a0:8443": false, "a\x00:8443": false,
	} {
		var errs errorList
		validateListen(listen, &errs)
		if ok != (len(errs) == 0) {
			t.Errorf("listen %q: problems %v, want valid %v", listen, errs, ok)
		}
	}
	_, err := loadString(t, minimal+"listen: '  :8443'\n", nil)
	if got := mustValidationError(t, err).Problems[0].String(); got != "listen: host must not contain spaces" {
		t.Errorf("problem = %q", got)
	}
}

func TestBundleCredentials(t *testing.T) {
	for bundle, ok := range map[string]bool{
		"policies/bundle":                             true,
		"git+https://git.test/p.git//b":               true,
		"git+ssh://git@git.test/p.git":                true,
		"GIT+SSH://git@git.test:22/p.git":             true,
		"ssh://git@git.test/p.git":                    true,
		"git+ssh://git.test/p.git":                    true,
		"git+ssh://git:" + fakeSecret + "@git.test/p": false,
		"git+ssh://" + fakeSecret + "@git.test/p":     false,
		"git+ssh://git@" + fakeSecret + "@git.test/p": false,
		"git+ssh://git:@git.test/p":                   false,
		"git+https://git@git.test/p":                  false,
		"https://" + fakeSecret + "@git.test/p":       false,
	} {
		_, err := loadString(t, minimal+"policy: { bundle: '"+bundle+"' }\n", nil)
		if ok {
			if err != nil {
				t.Errorf("%s: %v", bundle, err)
			}
			continue
		}
		verr := mustValidationError(t, err)
		if !strings.HasPrefix(verr.Problems[0].String(), "policy.bundle: must not contain credentials") {
			t.Errorf("%s: %v", bundle, verr)
		}
		if strings.Contains(verr.Error(), fakeSecret) {
			t.Errorf("error repeats the credential:\n%v", verr)
		}
	}
}

func TestUpstreamURLQuery(t *testing.T) {
	const credentials = "upstreams[0].url: must not contain credentials in the query string"
	const invalid = "upstreams[0].url: has an invalid query string"
	for query, want := range map[string]string{
		"":                               "",
		"tenant=a&region=eu":             "",
		"max_tokens=5&author=me":         "",
		"token=" + fakeSecret:            credentials,
		"a=1&access_token=" + fakeSecret: credentials,
		"api_key=" + fakeSecret:          credentials,
		"X-Api-Key=" + fakeSecret:        credentials,
		"accessToken=" + fakeSecret:      credentials,
		"client_secret=" + fakeSecret:    credentials,
		"PASSWORD=" + fakeSecret:         credentials,
		"sig=" + fakeSecret:              credentials,
		"%74oken=" + fakeSecret:          credentials,
		"token":                          credentials,
		"a=1;token=" + fakeSecret:        invalid,
		"a=%zz" + fakeSecret:             invalid,
		"a=%zz&token=" + fakeSecret:      credentials,
	} {
		_, err := loadString(t, "upstreams:\n  - { name: a, transport: http, url: 'https://a.test/mcp?"+query+"' }\n", nil)
		if want == "" {
			if err != nil {
				t.Errorf("%q: %v", query, err)
			}
			continue
		}
		verr := mustValidationError(t, err)
		if !strings.Contains(verr.Error(), want) {
			t.Errorf("%q: want %q in:\n%v", query, want, verr)
		}
		if strings.Contains(verr.Error(), fakeSecret) {
			t.Errorf("%q: error repeats the value:\n%v", query, verr)
		}
	}
}
