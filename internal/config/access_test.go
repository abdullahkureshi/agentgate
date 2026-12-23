// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// fakeAgentKey has the form of a real key and is obviously fake.
var fakeAgentKey = AgentKeyPrefix + strings.Repeat("a", 52)

func hashOf(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// withAgents is minimal plus one agent with two keys.
func withAgents(rest string) string {
	return minimal + "agents:\n  - { name: claude-code, groups: [developers], key_sha256: [" + quoted(hashOf("one")) + ", " + quoted(hashOf("two")) + "] }\n" + rest
}

func quoted(s string) string { return "'" + s + "'" }

func rule(fields string) string { return "access: { rules: [ { " + fields + " } ] }\n" }

func TestLoadAgentsAndAccess(t *testing.T) {
	cfg := checkLoad(t, minimal, "", "")
	if cfg.Access.Default != ActionDeny || len(cfg.Access.Rules) != 0 || len(cfg.Agents) != 0 {
		t.Errorf("defaults: access = %+v, agents = %+v", cfg.Access, cfg.Agents)
	}
	for _, block := range []string{"access: {}\n", "access: { rules: [] }\n", "agents: []\n"} {
		if cfg := checkLoad(t, minimal+block, "", ""); cfg.Access.Default != ActionDeny {
			t.Errorf("%q: default = %q, want deny", block, cfg.Access.Default)
		}
	}

	cfg = checkLoad(t, withAgents("access:\n  default: allow\n  rules:\n    - { id: r1, agents: [claude-code, 'claude*', '*'], servers: [fs, 'f*', '*'], tools: [read_file, 'get_*', '*', Größe], action: deny }\n"), "", "")
	a := cfg.Agents[0]
	if a.Name != "claude-code" || a.Groups[0] != "developers" || len(a.KeySHA256) != 2 ||
		a.KeySHA256[0].Match(sha256.Sum256([]byte("one"))) != 1 || a.KeySHA256[0].Match(sha256.Sum256([]byte("two"))) != 0 {
		t.Errorf("agent = %+v", a)
	}
	if r := cfg.Access.Rules[0]; cfg.Access.Default != ActionAllow || r.ID != "r1" || r.Action != ActionDeny || len(r.Tools) != 4 {
		t.Errorf("access = %+v", cfg.Access)
	}
}

func TestAgentAndAccessProblems(t *testing.T) {
	hash := hashOf("three")
	const valid = "id: r, agents: ['*'], servers: ['*'], tools: ['*'], action: allow"
	swap := func(old, repl string) string { return withAgents(rule(strings.Replace(valid, old, repl, 1))) }
	for content, want := range map[string]string{
		// Keys and hashes.
		minimal + "agents: [ { name: a } ]\n":                                                `agents[0]: missing required field "key_sha256"`,
		minimal + "agents: [ { name: a, key_sha256: [] } ]\n":                                "agents[0].key_sha256: must have at least 1 item(s)",
		minimal + "agents: [ { name: a, key_sha256: [hunter2] } ]\n":                         "agents[0].key_sha256[0]: must be the SHA-256 hash of a key",
		minimal + "agents: [ { name: a, key_sha256: ['" + strings.ToUpper(hash) + "'] } ]\n": "agents[0].key_sha256[0]: must be the SHA-256 hash",
		minimal + "agents: [ { name: a, key_sha256: ['" + hash[:63] + "'] } ]\n":             "agents[0].key_sha256[0]: must be the SHA-256 hash",
		minimal + "agents: [ { name: a, key_sha256: ['" + hash + "\n'] } ]\n":                "agents[0].key_sha256[0]: must be the SHA-256 hash",
		minimal + "agents: [ { name: a, key: hunter2, key_sha256: ['" + hash + "'] } ]\n":    `agents[0]: unknown field "key"; an agent has only name, groups and key_sha256, and the key itself is never written here`,
		minimal + "agents: [ { name: a, key_sha256: ['" + hash + "', '" + hash + "'] } ]\n":  "agents[0].key_sha256: items 0 and 1 are the same",
		withAgents("  - { name: b, key_sha256: ['" + hashOf("two") + "'] }\n"):               "agents[1].key_sha256[0]: is the same hash as agents[0].key_sha256[1]",
		withAgents("  - { name: claude-code, key_sha256: ['" + hash + "'] }\n"):              `agents[1].name: duplicate agent name "claude-code" (also used by agents[0])`,
		minimal + "agents: [ { name: a, key_sha256: ['" + hashOf("") + "'] } ]\n":            "agents[0].key_sha256[0]: is the hash of an empty key",
		minimal + "agents: [ { name: 'a b', key_sha256: ['" + hash + "'] } ]\n":              "agents[0].name: must match the pattern",
		minimal + "agents: [ { name: a, groups: [x, x], key_sha256: ['" + hash + "'] } ]\n":  "agents[0].groups: items 0 and 1 are the same",

		// Rules.
		withAgents("access: { default: redact }\n"):                             `access.default: must be one of "deny", "allow"`,
		withAgents("access: { default: '' }\n"):                                 `access.default: must be one of "deny", "allow"`,
		swap("action: allow", "action: redact"):                                 `access.rules[0].action: must be one of "allow", "deny"`,
		swap("id: r, ", ""):                                                     `access.rules[0]: missing required field "id"`,
		swap("agents: ['*'], ", ""):                                             `access.rules[0]: missing required field "agents"`,
		swap("servers: ['*'], ", ""):                                            `access.rules[0]: missing required field "servers"`,
		swap("tools: ['*'], ", ""):                                              `access.rules[0]: missing required field "tools"`,
		swap(", action: allow", ""):                                             `access.rules[0]: missing required field "action"`,
		swap("tools: ['*']", "tools: []"):                                       "access.rules[0].tools: must have at least 1 item(s)",
		swap("tools: ['*']", "tools: ['']"):                                     "access.rules[0].tools[0]: must not be empty",
		swap("tools: ['*']", "tools: ['*a']"):                                   `access.rules[0].tools[0]: must be a name, a prefix with one "*" at the end`,
		swap("tools: ['*']", "tools: ['a*b']"):                                  "access.rules[0].tools[0]: must be a name, a prefix",
		swap("tools: ['*']", "tools: ['**']"):                                   "access.rules[0].tools[0]: must be a name, a prefix",
		swap("tools: ['*']", "tools: ['a b']"):                                  "access.rules[0].tools[0]: must be a name, a prefix",
		swap("tools: ['*']", `tools: ["a\x01"]`):                                "access.rules[0].tools[0]: must be a name, a prefix",
		swap("tools: ['*']", `tools: ["a\u200b"]`):                              "access.rules[0].tools[0]: must be a name, a prefix",
		swap("tools: ['*']", `tools: ["\u00a0a"]`):                              "access.rules[0].tools[0]: must be a name, a prefix",
		swap("agents: ['*']", "agents: ['*x']"):                                 "access.rules[0].agents[0]: must be a name, a prefix",
		swap("servers: ['*']", "servers: ['Fs']"):                               "access.rules[0].servers[0]: must be a name, a prefix",
		swap("agents: ['*']", "agents: [claud-cod]"):                            "access.rules[0].agents[0]: matches no name in agents",
		swap("agents: ['*']", "agents: ['*', 'x*']"):                            "access.rules[0].agents[1]: matches no name in agents",
		swap("servers: ['*']", "servers: [github]"):                             "access.rules[0].servers[0]: matches no name in upstreams",
		withAgents("access: { rules: [ {" + valid + "}, {" + valid + "} ] }\n"): `access.rules[1].id: duplicate rule id "r" (also used by access.rules[0])`,
	} {
		checkLoad(t, content, want, "hunter2")
	}
}

// TestAgentKeyNeverEchoed puts a real-looking key in places where it does not
// belong. It is always an error and never repeated.
func TestAgentKeyNeverEchoed(t *testing.T) {
	k := fakeAgentKey
	hash := quoted(hashOf("x"))
	for _, content := range []string{
		"agents: [ { name: a, key_sha256: [" + k + "] } ]\n",
		"agents: [ { name: a, key_sha256: " + k + " } ]\n",
		"agents: [ { name: a, key: " + k + ", key_sha256: [" + hash + "] } ]\n",
		"agents: [ { name: " + k + ", key_sha256: [" + hash + "] } ]\n",
		"agents: [ { name: a, groups: [" + k + "], key_sha256: [" + hash + "] } ]\n",
		"agents: [ { name: a, " + k + ": x, key_sha256: [" + hash + "] } ]\n",
		"agents: [ { name: a, key_sha256: [ { " + k + ": x } ] } ]\n",
		"agents: { " + k + ": { key: x } }\n",
		"access: { rules: [ { id: " + k + ", agents: ['*'], servers: ['*'], tools: ['*'], action: allow } ] }\n",
		"access: { rules: [ { id: r, agents: ['*'], servers: ['*'], tools: [x-" + k + "], action: allow } ] }\n",
		"limits: { per_agent: { " + k + ": { calls_per_minute: 0 } } }\n",
		"limits: { per_agent: { " + k + ": { calls_per_minute: 1 } } }\n",
		"listen: " + k + ":1\n",
		k + ": x\n",
		k + ": x\n" + k + ": y\n",
	} {
		_, err := testLoader(nil).parse("gateway.yaml", []byte(minimal+content))
		if msg := mustValidationError(t, err).Error(); strings.Contains(msg, k[:20]) {
			t.Errorf("%s: error repeats the key:\n%s", content, msg)
		}
	}
}

// TestPartOfAgentKeyIsFound: a key that was cut off, or that is inside a longer
// string, is still an error and is not repeated.
func TestPartOfAgentKeyIsFound(t *testing.T) {
	for _, value := range []string{fakeAgentKey[:20], fakeAgentKey[:55], "x" + fakeAgentKey + "-y"} {
		_, err := testLoader(nil).parse("gateway.yaml", []byte(minimal+"agents: [ { name: "+value+", key_sha256: ["+quoted(hashOf("x"))+"] } ]\n"))
		if msg := mustValidationError(t, err).Error(); !strings.Contains(msg, "agents[0].name: holds an agent key") || strings.Contains(msg, fakeAgentKey[:20]) {
			t.Errorf("%d bytes: %s", len(value), msg)
		}
	}
}

func TestKeyHashNeverPrinted(t *testing.T) {
	hash := hashOf("one")
	cfg := checkLoad(t, withAgents(""), "", "")
	h := cfg.Agents[0].KeySHA256[0]
	private := struct{ h KeyHash }{h}
	raw := fmt.Sprintf("%x", sha256.Sum256([]byte("one")))[:16]

	var out bytes.Buffer
	for _, log := range []*slog.Logger{slog.New(slog.NewTextHandler(&out, nil)), slog.New(slog.NewJSONHandler(&out, nil))} {
		log.Info("x", "hash", h, "agent", cfg.Agents[0], "config", cfg)
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(encoded)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
		_, _ = fmt.Fprintf(&out, verb+verb+verb, h, *cfg, private)
	}
	decimal := strings.Trim(fmt.Sprint(sha256.Sum256([]byte("one"))), "[]")
	if s := out.String(); strings.Contains(s, hash) || strings.Contains(s, raw) || strings.Contains(s, decimal) || !strings.Contains(s, redacted) {
		t.Errorf("output shows a hash:\n%s", s)
	}

	// fmt uses Format, so String needs a call of its own.
	if h.String() != redacted {
		t.Error("String shows the hash")
	}

	var unset KeyHash
	if unset.IsSet() || unset.Match([32]byte{}) != 0 || !h.IsSet() {
		t.Error("the zero KeyHash must match nothing")
	}
	for _, bad := range []string{`1`, `null`, `"` + fakeSecret + `"`} {
		if err := json.Unmarshal([]byte(bad), &unset); err == nil || strings.Contains(err.Error(), fakeSecret) {
			t.Errorf("Unmarshal(%s) = %v", bad, err)
		}
	}
}

func TestMatchName(t *testing.T) {
	for _, c := range []struct {
		pattern, name string
		want          bool
	}{
		{"*", "a", true}, {"*", "", true},
		{"a*", "a", true}, {"a*", "ab", true}, {"a*", "b", false}, {"a*", "ba", false}, {"a*", "A", false},
		{"a", "a", true}, {"a", "ab", false}, {"a", "A", false}, {"a", "a ", false}, {"a", "", false},
		{"a", "\u0430", false},             // Cyrillic
		{"caf\u00e9", "cafe\u0301", false}, // composed and decomposed
	} {
		if got := MatchName(c.pattern, c.name); got != c.want {
			t.Errorf("MatchName(%q, %q) = %t, want %t", c.pattern, c.name, got, c.want)
		}
	}
	for p, want := range map[string]bool{
		"*": true, "a*": true, "a": true, "Größe": true,
		"": false, "*a": false, "a*b": false, "**": false, "a**": false, "a b": false, " ": false, "a\n": false, "a\u202e*": false, "\xff": false,
	} {
		if got := ValidPattern(p); got != want {
			t.Errorf("ValidPattern(%q) = %t, want %t", p, got, want)
		}
	}
}
