// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AgentKeyPrefix starts every key made by "agentgate key generate", so that a
// leaked key is easy to recognise.
const AgentKeyPrefix = "agk_"

// Agent is one client of the gateway with its static keys (FR-02).
type Agent struct {
	// Name identifies the agent in access rules, limits and audit events.
	// Unique.
	Name string `json:"name"`
	// Groups are input for policy decisions.
	Groups []string `json:"groups,omitempty"`
	// KeySHA256 has at least one hash. Several hashes allow key rotation.
	KeySHA256 []KeyHash `json:"key_sha256"`
}

// Access is the tool allow and deny list. A deny rule always wins over an
// allow rule; the order of the rules does not matter.
type Access struct {
	// Default applies to a tool that no rule names: ActionDeny (default) or
	// ActionAllow.
	Default Action       `json:"default"`
	Rules   []AccessRule `json:"rules,omitempty"`
}

// AccessRule applies to a call when one entry of each list matches. The
// entries are patterns, see MatchName. For Tools of a deny rule, the evaluator
// ignores case.
type AccessRule struct {
	ID      string   `json:"id"` // unique; shown to the agent when the rule denies a call
	Agents  []string `json:"agents"`
	Servers []string `json:"servers"`
	Tools   []string `json:"tools"`
	Action  Action   `json:"action"` // ActionAllow or ActionDeny
}

// MatchName reports whether a pattern of an access rule covers name. A pattern
// is an exact, case-sensitive name, or a prefix followed by "*". "a*" also
// covers "a", and "*" covers every name.
func MatchName(pattern, name string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, prefix)
	}
	return pattern == name
}

// ValidPattern reports whether p is a pattern for MatchName: a valid name with
// at most one "*", at the end, or "*" alone.
func ValidPattern(p string) bool {
	return p == "*" || ValidToolName(strings.TrimSuffix(p, "*"))
}

// ValidToolName reports whether an access rule can name this tool: not empty,
// valid UTF-8, and without spaces, "*", control and other invisible characters.
func ValidToolName(name string) bool {
	return name != "" && utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return r == ' ' || r == '*' || !unicode.IsPrint(r) || unicode.In(r, invisible...)
	})
}

// invisible holds the characters that unicode.IsPrint accepts, because they are
// letters, marks or symbols, but that show nothing. The first two tables and
// the characters that IsPrint refuses cover all of the Unicode property
// Default_Ignorable_Code_Point.
var invisible = []*unicode.RangeTable{
	unicode.Other_Default_Ignorable_Code_Point,
	unicode.Variation_Selector,
	{
		R16: []unicode.Range16{{Lo: 0x2800, Hi: 0x2800, Stride: 1}}, // blank Braille pattern
		R32: []unicode.Range32{
			{Lo: 0x13441, Hi: 0x13442, Stride: 1}, // blank Egyptian hieroglyphs
			{Lo: 0x16fe4, Hi: 0x16fe4, Stride: 1}, // Khitan filler
			{Lo: 0x1d159, Hi: 0x1d159, Stride: 1}, // musical null notehead
		},
	},
}

// The patterns of $defs/accessRule in the schema.
const (
	agentPattern  = `^([A-Za-z0-9][A-Za-z0-9._-]{0,127})?\*?$`
	serverPattern = `^([a-z0-9][a-z0-9_-]{0,62})?\*?$`
	toolPattern   = `^[^\s*]*\*?$`
	patternRule   = `must be a name, a prefix with one "*" at the end, or "*"; names have no spaces, control or invisible characters`
)

// keyHashPattern is the pattern of agents[].key_sha256 in the schema.
var keyHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// errNotKeyHash does not include the value, which can be a key.
var errNotKeyHash = errors.New("must be the SHA-256 hash of a key, 64 lower case hex digits; a key itself is never written here (agentgate key generate prints both)")

// inlineAgentKey is the problem for an agent key anywhere in the file.
const inlineAgentKey = "holds an agent key; the file takes only the hash of a key, in agents[].key_sha256. Replace this key, because it is no longer secret"

// agentKeyPattern also finds a key that was cut off or is part of a longer
// string.
var agentKeyPattern = regexp.MustCompile(AgentKeyPrefix + `[a-z2-7]{16}`)

func holdsAgentKey(s string) bool { return agentKeyPattern.MatchString(s) }

// findAgentKeys reports the lines of the file that have an agent key, also in
// comments and tags, which are not part of the decoded document. checkStrings
// is still needed: it finds a key that is written with escapes.
func findAgentKeys(data []byte, errs *errorList) {
	// YAML can be UTF-16. Without the zero bytes, its ASCII text reads as UTF-8.
	data = bytes.ReplaceAll(data, []byte{0}, nil)
	var lines []string
	for i, line := range bytes.Split(data, []byte{'\n'}) {
		if agentKeyPattern.Match(line) {
			lines = append(lines, strconv.Itoa(i+1))
		}
	}
	if len(lines) > 0 {
		errs.add(nil, "line "+strings.Join(lines, ", ")+": "+inlineAgentKey)
	}
}

// KeyHash is the SHA-256 hash of an agent key. Like Secret, it prints, logs and
// marshals only as "[REDACTED]".
type KeyHash struct {
	// sum has the 32 bytes. It is a pointer for the same reason as
	// Secret.value. A pointer to an array would not do: fmt follows it.
	sum *string
}

// ParseKeyHash reads 64 lower case hex digits. The error does not repeat s.
func ParseKeyHash(s string) (KeyHash, error) {
	if !keyHashPattern.MatchString(s) {
		return KeyHash{}, errNotKeyHash
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return KeyHash{}, errNotKeyHash
	}
	sum := string(raw)
	return KeyHash{sum: &sum}, nil
}

// IsSet reports whether h holds a hash.
func (h KeyHash) IsSet() bool { return h.sum != nil }

// Match compares with the hash of a presented key in constant time. It returns
// 1 when they are equal and 0 otherwise, for use with crypto/subtle.
func (h KeyHash) Match(sum [sha256.Size]byte) int {
	if h.sum == nil {
		return 0
	}
	return subtle.ConstantTimeCompare([]byte(*h.sum), sum[:])
}

// Equal reports whether both hold the same hash.
func (h KeyHash) Equal(other KeyHash) bool {
	return h.sum != nil && other.sum != nil && *h.sum == *other.sum
}

// String implements fmt.Stringer without revealing the hash.
func (h KeyHash) String() string { return redacted }

// Format implements fmt.Formatter for every verb.
func (h KeyHash) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements slog.LogValuer without revealing the hash.
func (h KeyHash) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON writes "[REDACTED]", never the hash.
func (h KeyHash) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// UnmarshalJSON accepts what ParseKeyHash accepts.
func (h *KeyHash) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errNotKeyHash
	}
	parsed, err := ParseKeyHash(s)
	if err != nil {
		return err
	}
	*h = parsed
	return nil
}

// isAgent reports whether path is one entry of agents.
func isAgent(path []string) bool { return len(path) == 2 && path[0] == "agents" }

func validateAgents(agents []Agent, errs *errorList) {
	names := make(map[string]int, len(agents))
	hashes := make(map[string]string) // hash to field path
	empty := sha256.Sum256(nil)
	for i, a := range agents {
		at := []string{"agents", strconv.Itoa(i)}
		if j, dup := names[a.Name]; dup {
			errs.add(append(at, "name"), fmt.Sprintf("duplicate agent name %q (also used by agents[%d])", a.Name, j))
		} else {
			names[a.Name] = i
		}
		for j, h := range a.KeySHA256 {
			path := []string{"agents", strconv.Itoa(i), "key_sha256", strconv.Itoa(j)}
			if !h.IsSet() {
				errs.add(path, errNotKeyHash.Error())
				continue
			}
			if h.Match(empty) == 1 {
				errs.add(path, "is the hash of an empty key")
			}
			if first, dup := hashes[*h.sum]; dup {
				errs.add(path, "is the same hash as "+first+"; every agent needs its own key")
			} else {
				hashes[*h.sum] = formatPath(path)
			}
		}
	}
}

// validateAccess checks what the schema cannot. A name that matches no agent or
// no upstream is an error, because a typo would switch a deny rule off without
// notice. Tool names are only known to the MCP servers.
func validateAccess(c *Config, errs *errorList) {
	var agents, servers []string
	for _, a := range c.Agents {
		agents = append(agents, a.Name)
	}
	for _, u := range c.Upstreams {
		servers = append(servers, u.Name)
	}
	ids := make(map[string]int, len(c.Access.Rules))
	for i, r := range c.Access.Rules {
		at := func(field ...string) []string {
			return append([]string{"access", "rules", strconv.Itoa(i)}, field...)
		}
		if j, dup := ids[r.ID]; dup {
			errs.add(at("id"), fmt.Sprintf("duplicate rule id %q (also used by access.rules[%d])", r.ID, j))
		} else {
			ids[r.ID] = i
		}
		known := func(field string, patterns, names []string, what string) {
			for j, p := range patterns {
				if p != "*" && !slices.ContainsFunc(names, func(n string) bool { return MatchName(p, n) }) {
					errs.add(at(field, strconv.Itoa(j)), "matches no "+what)
				}
			}
		}
		known("agents", r.Agents, agents, "name in agents")
		known("servers", r.Servers, servers, "name in upstreams")
		for j, p := range r.Tools {
			if !ValidPattern(p) {
				errs.add(at("tools", strconv.Itoa(j)), patternRule)
			}
		}
	}
}
