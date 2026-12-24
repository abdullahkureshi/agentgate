// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"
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
		swap("tools: ['*']", `tools: [ok, "delete_repo\ufe0f"]`):                "access.rules[0].tools[1]: must be a name, a prefix",
		swap("tools: ['*']", `tools: ["delete\u3164*"]`):                        `access.rules[0].tools[0]: must be a name, a prefix with one "*" at the end, or "*"; names have no spaces, control or invisible characters`,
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

// TestAgentKeyInRawFile: a key is found where the decoded document does not show
// it, and beside every other kind of problem. The error names the lines.
func TestAgentKeyInRawFile(t *testing.T) {
	k := fakeAgentKey
	first := strings.Count(minimal, "\n") + 1
	utf16le := func(s string) string {
		b := []byte{0xff, 0xfe}
		for _, u := range utf16.Encode([]rune(s)) {
			b = append(b, byte(u), byte(u>>8))
		}
		return string(b)
	}
	at := func(lines ...int) string {
		return "(root): line " + strings.Trim(strings.ReplaceAll(fmt.Sprint(lines), " ", ", "), "[]") + ": holds an agent key"
	}
	for _, c := range []struct{ name, content, want string }{
		{"comment", minimal + "# old key: " + k + "\n", at(first)},
		{"first line", "# " + k + "\n" + minimal, at(1)},
		{"no line break at the end", minimal + "#" + k, at(first)},
		{"comment after a value", minimal + "agents:\n  - name: a # " + k + "\n    key_sha256: [" + quoted(hashOf("x")) + "]\n", at(first + 1)},
		{"output of key generate", minimal + "# key:        " + k + "\n# key_sha256: " + hashOf(k) + "\n", at(first)},
		{"CRLF", strings.ReplaceAll(minimal+"# "+k+"\n", "\n", "\r\n"), at(first)},
		{"cut off", minimal + "# " + k[:20] + "\n", at(first)},
		{"inside a word", minimal + "# key_" + k + "_old\n", at(first)},
		{"tag", minimal + "agents: !" + k + " []\n", at(first)},
		{"tag directive", "%TAG ! " + k + "\n---\n" + minimal, at(1)},
		{"anchor", minimal + "agents: &" + k + " []\n", at(first)},
		{"two lines", minimal + "# " + k + "\n#\n# " + k + " " + k + "\n", at(first, first+2)},
		{"value", minimal + "agents: [ { name: " + k + ", key_sha256: [" + quoted(hashOf("x")) + "] } ]\n", at(first)},
		{"syntax error", minimal + "agents: [ # " + k + "\n", at(first)},
		{"second document", minimal + "---\n# " + k + "\na: b\n", at(first + 1)},
		{"only a comment", "# " + k + "\n", at(1)},
		{"other problem", minimal + "mode: x # " + k + "\n", "mode: must be one of"},
		{"UTF-16", utf16le(minimal + "# " + k + "\n"), at(first)},
	} {
		_, err := testLoader(nil).parse("gateway.yaml", []byte(c.content))
		if err == nil {
			t.Errorf("%s: the file is valid", c.name)
			continue
		}
		msg := mustValidationError(t, err).Error()
		if !strings.Contains(msg, c.want) || !strings.Contains(msg, "holds an agent key") || strings.Contains(msg, k[:20]) {
			t.Errorf("%s: want %q, got\n%s", c.name, c.want, msg)
		}
	}

	// With escapes, only the decoded value has the key.
	_, err := testLoader(nil).parse("gateway.yaml", []byte(minimal+`listen: "\x61`+k[1:]+`"`+"\n"))
	if msg := mustValidationError(t, err).Error(); !strings.Contains(msg, "listen: holds an agent key") || strings.Contains(msg, k[1:20]) {
		t.Errorf("escaped key: %s", msg)
	}

	// The prefix alone, as in documentation, is no key.
	checkLoad(t, minimal+"# keys start with agk_ and are never written here: agk_...\n", "", "")
}

// TestEscapedMemberNameHoldsKey: a member name written with escapes shows no key
// in the raw text, so only the decoded name gives it away. The error must say so
// without the name.
func TestEscapedMemberNameHoldsKey(t *testing.T) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	key := AgentKeyPrefix + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(random))
	name := `"\x61` + key[1:] + `"`
	hash := quoted(hashOf("x"))
	for _, c := range []struct{ name, content, at string }{
		{"root", minimal + name + ": x\n", "(root)"},
		{"agent", minimal + "agents: [ { name: a, " + name + ": x, key_sha256: [" + hash + "] } ]\n", "agents[0]"},
		{"limit", minimal + "limits: { per_agent: { " + name + ": { calls_per_minute: 1 } } }\n", "limits.per_agent"},
		{"audit", minimal + "audit: { " + name + ": x }\n", "audit"},
		{"variable", strings.TrimSpace(minimal) + "\n    env: { " + name + ": '${TOK}' }\n", "upstreams[0].env"},
		{"duplicate", minimal + name + ": x\n" + name + ": y\n", "[name not shown]"},
	} {
		if strings.Contains(c.content, key[:8]) {
			t.Fatalf("%s: the raw text shows the key", c.name)
		}
		_, err := testLoader(map[string]string{"TOK": "x"}).parse("gateway.yaml", []byte(c.content))
		msg := mustValidationError(t, err).Error()
		// A duplicate key stops the first pass before names are looked at.
		if c.name != "duplicate" && !strings.Contains(msg, "\n  "+c.at+": "+inlineAgentKey) {
			t.Errorf("%s: no agent key found at %s:\n%s", c.name, c.at, msg)
		}
		if strings.Contains(msg, key[4:20]) || strings.Contains(msg, key[len(key)-16:]) {
			t.Errorf("%s: the error repeats the key", c.name)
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

// TestInvisibleCharactersAreInvalid goes through Default_Ignorable_Code_Point as
// DerivedCoreProperties.txt lists it, and more characters that show nothing.
func TestInvisibleCharactersAreInvalid(t *testing.T) {
	printable := 0
	for _, r := range [][2]rune{
		{0x00ad, 0x00ad}, {0x034f, 0x034f}, {0x061c, 0x061c}, {0x115f, 0x1160}, {0x17b4, 0x17b5}, {0x180b, 0x180f},
		{0x200b, 0x200f}, {0x202a, 0x202e}, {0x2060, 0x206f}, {0x3164, 0x3164}, {0xfe00, 0xfe0f}, {0xfeff, 0xfeff},
		{0xffa0, 0xffa0}, {0xfff0, 0xfff8}, {0x1bca0, 0x1bca3}, {0x1d173, 0x1d17a}, {0xe0000, 0xe0fff},
		// Not in the property.
		{0x2800, 0x2800}, {0x13441, 0x13442}, {0x16fe4, 0x16fe4}, {0x1d159, 0x1d159},
	} {
		for c := r[0]; c <= r[1]; c++ {
			if unicode.IsPrint(c) {
				printable++
			}
			s := string(c)
			for _, name := range []string{s, "delete_repo" + s, "delete" + s + "_repo", s + "delete_repo"} {
				if ValidToolName(name) || ValidPattern(name) || ValidPattern(name+"*") {
					t.Errorf("U+%04X is accepted in %+q", c, name)
				}
			}
		}
	}
	// unicode.IsPrint alone accepts 267 of the property, and the five others.
	if printable != 267+5 {
		t.Errorf("%d characters are printable for unicode.IsPrint, want 272", printable)
	}
	// Visible marks, letters and symbols stay valid.
	for _, name := range []string{"Größe", "cafe\u0301", "\u0928\u093f", "\u2801", "\u1100\u1161", "\U00013440a", "\U0001f600"} {
		if !ValidToolName(name) {
			t.Errorf("%+q is refused", name)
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
