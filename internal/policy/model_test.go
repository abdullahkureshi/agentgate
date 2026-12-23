// SPDX-License-Identifier: Apache-2.0

package policy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/policy"
)

// The model below is written from docs/agents-and-access.md. It shares no code
// with the evaluator: names are compared character by character.

type modelRule struct {
	ID      string   `json:"id"`
	Agents  []string `json:"agents"`
	Servers []string `json:"servers"`
	Tools   []string `json:"tools"`
	Action  string   `json:"action"`
}

type modelAccess struct {
	Default string      `json:"default,omitempty"`
	Rules   []modelRule `json:"rules"`
}

// covers compares a pattern and a name; ignoreCase is for the tools of a deny.
func covers(pattern, name string, ignoreCase bool) bool {
	p, n := []rune(pattern), []rune(name)
	open := len(p) > 0 && p[len(p)-1] == '*'
	if open {
		p = p[:len(p)-1]
	}
	if len(n) < len(p) || !open && len(n) != len(p) {
		return false
	}
	for i := range p {
		if p[i] != n[i] && (!ignoreCase || !strings.EqualFold(string(p[i]), string(n[i]))) {
			return false
		}
	}
	return true
}

func anyCovers(patterns []string, name string, ignoreCase bool) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return covers(p, name, ignoreCase) })
}

// decide returns whether the tool may be called, and the deny rules that apply.
func (a modelAccess) decide(agent, server, tool string) (allowed bool, denies []string) {
	allowed = a.Default == "allow"
	for _, r := range a.Rules {
		if !anyCovers(r.Agents, agent, false) || !anyCovers(r.Servers, server, false) || !anyCovers(r.Tools, tool, r.Action == "deny") {
			continue
		}
		if r.Action == "deny" {
			denies = append(denies, "access."+r.ID)
		} else {
			allowed = true
		}
	}
	return allowed && len(denies) == 0, denies
}

// anyUsable reports whether at least one tool name is allowed. An unused
// character stands for "any other name".
func (a modelAccess) anyUsable(agent, server string) bool {
	candidates := []string{"\u4e16"}
	for _, r := range a.Rules {
		for _, p := range r.Tools {
			name := strings.TrimSuffix(p, "*")
			if name != p {
				name += "\u4e16"
			}
			candidates = append(candidates, name)
		}
	}
	return slices.ContainsFunc(candidates, func(name string) bool {
		ok, _ := a.decide(agent, server, name)
		return ok
	})
}

var (
	modelAgents  = []string{"b", "Bot", "bot", "bot-2", "cursor"}
	modelServers = []string{"f", "fs", "fs-2", "git"}
	// Letters with two, three and four case variants, some of other lengths in
	// UTF-8, next to letters that only look alike.
	letters = []rune("aAkK\u212asS\u017f\u00df\u1e9eiI\u0130\u0131\u03c3\u03c2\u03a3\u01c4\u01c5\u01c6\u0430_\u00e9\u00c9\U00010400\U00010428")
	// No rule can hold a name with one of these.
	unusable = []string{" ", "*", "\x00", "\n", "\u200b", "\u202e", "\u00a0", "\u2028", "\ufeff", "\xff", "\ufe0f", "\u3164", "\u034f", "\u2800"}
)

func pickOf[T any](rng *rand.Rand, from []T) T { return from[rng.IntN(len(from))] }

func randomWord(rng *rand.Rand, least, most int) string {
	word := make([]rune, least+rng.IntN(most-least+1))
	for i := range word {
		word[i] = pickOf(rng, letters)
	}
	return string(word)
}

// knownPatterns returns patterns that each match a configured name.
func knownPatterns(rng *rand.Rand, names []string) []string {
	var out []string
	for range 1 + rng.IntN(2) {
		name := pickOf(rng, names)
		out = append(out, pickOf(rng, []string{"*", name, name, name + "*", name[:1+rng.IntN(len(name))] + "*"}))
	}
	return out
}

func randomAccess(rng *rand.Rand) modelAccess {
	a := modelAccess{Default: pickOf(rng, []string{"", "deny", "allow"}), Rules: []modelRule{}}
	for i := range rng.IntN(7) {
		r := modelRule{ID: fmt.Sprintf("r%d", i), Agents: knownPatterns(rng, modelAgents), Servers: knownPatterns(rng, modelServers),
			Action: pickOf(rng, []string{"allow", "deny"})}
		for range 1 + rng.IntN(3) {
			r.Tools = append(r.Tools, pickOf(rng, []string{randomWord(rng, 1, 3), randomWord(rng, 1, 2) + "*", randomWord(rng, 0, 1) + "*"}))
		}
		a.Rules = append(a.Rules, r)
	}
	return a
}

// load takes the rules through a file, as an operator does.
func load(t *testing.T, dir string, access modelAccess) *policy.AccessList {
	t.Helper()
	var agents, upstreams []map[string]any
	for i, name := range modelAgents {
		agents = append(agents, map[string]any{"name": name, "groups": []string{"cursor"}, "key_sha256": []string{fmt.Sprintf("%064x", i+1)}})
	}
	for _, name := range modelServers {
		upstreams = append(upstreams, map[string]any{"name": name, "transport": "stdio", "command": []string{"x"}})
	}
	text, err := json.Marshal(map[string]any{"agents": agents, "upstreams": upstreams, "access": access})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway.yaml")
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	list, err := policy.NewAccessList(cfg.Access, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// TestEvaluatorAgreesWithModel compares random rules, agents, servers and tools
// with the model, for calls, for tools/list and for the filter of its result.
func TestEvaluatorAgreesWithModel(t *testing.T) {
	const configs, tools = 150, 100
	rng := rand.New(rand.NewPCG(8, 20261224))
	dir := t.TempDir()
	count := map[string]int{}
	for range configs {
		access := randomAccess(rng)
		list := load(t, dir, access)
		shuffled := modelAccess{Default: access.Default, Rules: slices.Clone(access.Rules)}
		rng.Shuffle(len(shuffled.Rules), func(i, j int) {
			shuffled.Rules[i], shuffled.Rules[j] = shuffled.Rules[j], shuffled.Rules[i]
		})
		listShuffled := load(t, dir, shuffled)
		agent, server := pickOf(rng, modelAgents), pickOf(rng, modelServers)
		// The groups name another agent, which must give no rights.
		in := policy.Input{Identity: pipeline.Identity{Agent: agent, Groups: []string{"cursor"}}, Server: server}
		evaluate := func(l *policy.AccessList, in policy.Input) pipeline.Decision {
			d, err := l.Evaluate(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}

		var all, kept []string
		for range tools {
			tool, invalid := randomWord(rng, 1, 4), false
			if rng.IntN(8) == 0 {
				at := rng.IntN(2) * len(tool)
				tool, invalid = tool[:at]+pickOf(rng, unusable)+tool[at:], true
			}
			in.Tool = tool
			got := evaluate(list, in)
			allowed, denies := access.decide(agent, server, tool)
			ok := false
			switch {
			case invalid:
				count["invalid"]++
				allowed, ok = false, got.RuleID == "tools.invalid_name"
			case allowed:
				count["allowed"]++
				ok = got.Verdict == pipeline.VerdictAllow
			case len(denies) > 0:
				count["denied"]++
				ok = slices.Contains(denies, got.RuleID) && strings.Contains(got.Reason, `"`+strings.TrimPrefix(got.RuleID, "access.")+`"`)
			default:
				count["unlisted"]++
				ok = got.RuleID == "tools.unlisted"
			}
			if !allowed && (got.Verdict != pipeline.VerdictDeny || !strings.Contains(got.Reason, strconv.QuoteToASCII(tool))) {
				ok = false
			}
			if !ok {
				t.Fatalf("%+v\nagent %q, server %q, tool %q: %v\nmodel: allowed %t, denied by %v", access, agent, server, tool, got, allowed, denies)
			}
			if other := evaluate(listShuffled, in); other.Verdict != got.Verdict {
				t.Fatalf("%+v\ntool %q: %v, in another order %v", access, tool, got, other)
			}
			if tool == strings.ToValidUTF8(tool, "") {
				name, err := json.Marshal(tool)
				if err != nil {
					t.Fatal(err)
				}
				entry := fmt.Sprintf(`{"x": %d, "name":%s,"inputSchema":{ }}`, len(all), name)
				all = append(all, entry)
				if allowed {
					kept = append(kept, entry)
				}
			}
		}

		in.Tool, in.List = "", true
		usable := access.anyUsable(agent, server)
		for _, l := range []*policy.AccessList{list, listShuffled} {
			if d := evaluate(l, in); (d.Verdict == pipeline.VerdictAllow) != usable {
				t.Fatalf("%+v\nagent %q, server %q: tools/list %v, model %t", access, agent, server, d, usable)
			}
		}
		count[fmt.Sprintf("list %t", usable)]++

		cc := &pipeline.CallContext{Method: "tools/list", Server: server, Identity: in.Identity,
			Result: json.RawMessage(`{"tools":[` + strings.Join(all, ",") + `],"nextCursor":"n"}`)}
		d, err := policy.NewFilter(list).Handle(context.Background(), cc)
		if err != nil {
			t.Fatal(err)
		}
		result := string(d.Content)
		if d.Verdict == pipeline.VerdictAllow {
			result = string(cc.Result)
		}
		if want := `{"tools":[` + strings.Join(kept, ",") + `],"nextCursor":"n"}`; result != want {
			t.Fatalf("%+v\nagent %q, server %q: filtered\n%s\nwant\n%s", access, agent, server, result, want)
		}
	}
	for _, kind := range []string{"invalid", "allowed", "denied", "unlisted"} {
		if count[kind] < 1000 {
			t.Errorf("only %d of kind %s", count[kind], kind)
		}
	}
	if count["list true"] < 50 || count["list false"] < 50 {
		t.Errorf("one-sided tools/list: %v", count)
	}
	t.Log(count)
}
