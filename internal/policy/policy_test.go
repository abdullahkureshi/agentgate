// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// login is a stage 1 that takes the API key as the agent name.
type login struct{}

func (login) Name() string          { return "identity" }
func (login) Stage() pipeline.Stage { return pipeline.StageAuthenticate }
func (login) Handle(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	cc.Identity.Agent = cc.Credentials.APIKey
	return pipeline.Allow(), nil
}

// audit keeps the outcome that the primary recorder got.
type audit struct{ out pipeline.Outcome }

func (*audit) Name() string                { return "audit" }
func (*audit) Ready(context.Context) error { return nil }
func (a *audit) Record(_ context.Context, _ *pipeline.CallContext, out pipeline.Outcome) error {
	a.out = out
	return nil
}

func rule(id, agents, servers, tools string, action config.Action) config.AccessRule {
	return config.AccessRule{ID: id, Agents: strings.Fields(agents), Servers: strings.Fields(servers), Tools: strings.Fields(tools), Action: action}
}

const (
	allow = config.ActionAllow
	deny  = config.ActionDeny
)

func accessList(t testing.TB, access config.Access) *AccessList {
	t.Helper()
	a, err := NewAccessList(access, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

type result struct {
	out      *pipeline.Outcome
	recorded pipeline.Outcome
	forwards int
}

// run sends one message of agent "claude" to server "fs" through a pipeline.
func run(t testing.TB, mode pipeline.Mode, e Evaluator, method, tool, answer string) result {
	t.Helper()
	rec := &audit{}
	p, err := pipeline.New(pipeline.Options{Mode: mode, Logger: slog.New(slog.DiscardHandler)},
		[]pipeline.Interceptor{NewFilter(e), NewInterceptor(e), login{}}, []pipeline.Recorder{rec})
	if err != nil {
		t.Fatal(err)
	}
	r := result{}
	cc := &pipeline.CallContext{Method: method, Server: "fs", Tool: tool, Params: json.RawMessage(`{}`), Credentials: pipeline.Credentials{APIKey: "claude"}}
	r.out = p.Run(context.Background(), cc, pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
		r.forwards++
		return json.RawMessage(answer), nil
	}))
	r.recorded = rec.out
	if !reflect.DeepEqual(r.recorded, *r.out) {
		t.Errorf("recorded %v, returned %v", r.recorded, *r.out)
	}
	if r.out.Allowed() != (r.forwards == 1) {
		t.Errorf("outcome %v with %d forwards", r.out, r.forwards)
	}
	return r
}

func TestToolsCall(t *testing.T) {
	const unlisted = "tools.unlisted"
	allowRead := rule("read", "claude", "fs", "read_file get_*", allow)
	allowAll := rule("all", "*", "*", "*", allow)
	noDelete := rule("no-delete", "*", "*", "delete_*", deny)
	for _, c := range []struct {
		name    string
		def     config.Action
		rules   []config.AccessRule
		tool    string
		wantID  string // empty: allowed
		wantWhy string
	}{
		{"no rules", deny, nil, "read_file", unlisted, `no access rule allows tool "read_file" for this agent (tools.unlisted)`},
		{"no rules, default allow", allow, nil, "read_file", "", ""},
		{"exact", deny, []config.AccessRule{allowRead}, "read_file", "", ""},
		{"exact is no prefix", deny, []config.AccessRule{allowRead}, "read_file2", unlisted, ""},
		{"prefix", deny, []config.AccessRule{allowRead}, "get_issue", "", ""},
		{"prefix covers itself", deny, []config.AccessRule{allowRead}, "get_", "", ""},
		{"not the prefix", deny, []config.AccessRule{allowRead}, "get", unlisted, ""},
		{"case variant", deny, []config.AccessRule{allowRead}, "Read_file", unlisted, `no access rule allows tool "Read_file" for this agent (tools.unlisted)`},
		{"Cyrillic a", deny, []config.AccessRule{allowRead}, "re\u0430d_file", unlisted, `no access rule allows tool "re\u0430d_file" for this agent (tools.unlisted)`},
		{"full width", deny, []config.AccessRule{allowRead}, "\uff52ead_file", unlisted, ""},
		{"other agent", deny, []config.AccessRule{rule("r", "cursor", "fs", "*", allow)}, "read_file", unlisted, ""},
		{"other server", deny, []config.AccessRule{rule("r", "claude", "github", "*", allow)}, "read_file", unlisted, ""},
		{"agent prefix", deny, []config.AccessRule{rule("r", "cl*", "f*", "read_file", allow)}, "read_file", "", ""},
		{"agent case", deny, []config.AccessRule{rule("r", "Claude", "fs", "*", allow)}, "read_file", unlisted, ""},
		{"deny after allow", deny, []config.AccessRule{allowAll, noDelete}, "delete_repo", "access.no-delete", `access rule "no-delete" denies tool "delete_repo"`},
		{"deny before allow", deny, []config.AccessRule{noDelete, allowAll}, "delete_repo", "access.no-delete", ""},
		{"wide deny, exact allow", deny, []config.AccessRule{rule("a", "claude", "fs", "delete_repo", allow), noDelete}, "delete_repo", "access.no-delete", ""},
		{"deny over default allow", allow, []config.AccessRule{noDelete}, "delete_repo", "access.no-delete", ""},
		{"deny for another agent", allow, []config.AccessRule{rule("r", "cursor", "*", "*", deny)}, "delete_repo", "", ""},
		{"first deny is named", deny, []config.AccessRule{noDelete, rule("second", "*", "*", "*", deny)}, "delete_repo", "access.no-delete", ""},

		// Names that no rule can hold are denied, whatever else is allowed.
		{"empty", allow, []config.AccessRule{allowAll}, "", ruleInvalidName, `invalid tool name "" (tools.invalid_name)`},
		{"line break", allow, []config.AccessRule{allowAll, noDelete}, "x\ndelete_repo", ruleInvalidName, `invalid tool name "x\ndelete_repo" (tools.invalid_name)`},
		{"escape", allow, []config.AccessRule{allowAll}, "\x1b[31mx", ruleInvalidName, `invalid tool name "\x1b[31mx" (tools.invalid_name)`},
		{"NUL", allow, []config.AccessRule{allowAll}, "delete_repo\x00", ruleInvalidName, ""},
		{"space", allow, []config.AccessRule{allowAll}, " delete_repo", ruleInvalidName, ""},
		{"zero width", allow, []config.AccessRule{allowAll}, "delete\u200b_repo", ruleInvalidName, `invalid tool name "delete\u200b_repo" (tools.invalid_name)`},
		{"bidi", allow, []config.AccessRule{allowAll}, "\u202edelete_repo", ruleInvalidName, ""},
		{"star", allow, []config.AccessRule{allowAll}, "*", ruleInvalidName, ""},
		{"invalid UTF-8", allow, []config.AccessRule{allowAll}, "a\xff", ruleInvalidName, `invalid tool name "a\xff" (tools.invalid_name)`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, pipeline.ModeEnforce, accessList(t, config.Access{Default: c.def, Rules: c.rules}), "tools/call", c.tool, `{"content":[]}`)
			d := r.recorded.Decision
			if (c.wantID == "") != r.out.Allowed() || d.RuleID != c.wantID || c.wantWhy != "" && d.Reason != c.wantWhy {
				t.Errorf("decision %v, want rule %q, reason %q", d, c.wantID, c.wantWhy)
			}
			if c.wantID != "" && !strings.Contains(d.Reason, strings.TrimPrefix(c.wantID, "access.")) {
				t.Errorf("reason %q does not name the rule", d.Reason)
			}
		})
	}
}

func TestLongToolNameIsCut(t *testing.T) {
	a := accessList(t, config.Access{Default: deny, Rules: []config.AccessRule{rule("r", "*", "*", "*", deny)}})
	r := run(t, pipeline.ModeEnforce, a, "tools/call", strings.Repeat("a", 1<<20), `{}`)
	if want := `access rule "r" denies tool "` + strings.Repeat("a", 128) + `"...`; r.out.Decision.Reason != want {
		t.Errorf("reason has %d bytes, want %d", len(r.out.Decision.Reason), len(want))
	}
}

// TestDenyWinsInAnyOrder compares random rule lists with the definition: deny
// when any matching rule denies, else allow when any allows, else the default.
func TestDenyWinsInAnyOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	patterns := []string{"*", "a*", "ab*", "a", "ab", "b", "b*"}
	names := []string{"a", "ab", "abc", "b", "c"}
	pick := func() []string { return []string{patterns[rng.IntN(len(patterns))]} }
	denied, allowed := 0, 0
	for range 3000 {
		access := config.Access{Default: []config.Action{allow, deny}[rng.IntN(2)]}
		for i := range rng.IntN(5) {
			access.Rules = append(access.Rules, config.AccessRule{
				ID: string(rune('a' + i)), Agents: pick(), Servers: pick(), Tools: append(pick(), pick()...),
				Action: []config.Action{allow, deny}[rng.IntN(2)],
			})
		}
		in := Input{Identity: pipeline.Identity{Agent: names[rng.IntN(5)]}, Server: names[rng.IntN(5)]}
		for shuffle := range 3 {
			a := accessList(t, access)
			usable := false
			// "zzz" stands for any name that only "*" and the default cover;
			// the others show what is left of a prefix.
			for _, tool := range append([]string{"zzz", "azzz", "abzzz", "bzzz"}, names...) {
				anyAllow, anyDeny := access.Default == allow, false
				for _, r := range access.Rules {
					if config.MatchName(r.Agents[0], in.Identity.Agent) && config.MatchName(r.Servers[0], in.Server) &&
						(config.MatchName(r.Tools[0], tool) || config.MatchName(r.Tools[1], tool)) {
						anyAllow = anyAllow || r.Action == allow
						anyDeny = anyDeny || r.Action == deny
					}
				}
				in.Tool, in.List = tool, false
				d, err := a.Evaluate(context.Background(), in)
				want := anyAllow && !anyDeny
				if got := d.Verdict == pipeline.VerdictAllow; err != nil || got != want {
					t.Fatalf("shuffle %d, %+v, %+v: %v, want allow %t", shuffle, access, in, d, want)
				}
				if want {
					usable = true
					allowed++
				} else {
					denied++
				}
			}
			in.Tool, in.List = "", true
			if d, _ := a.Evaluate(context.Background(), in); (d.Verdict == pipeline.VerdictAllow) != usable {
				t.Fatalf("%+v, %+v: tools/list %v, but a usable tool: %t", access, in, d, usable)
			}
			rng.Shuffle(len(access.Rules), func(i, j int) { access.Rules[i], access.Rules[j] = access.Rules[j], access.Rules[i] })
		}
	}
	if denied < 1000 || allowed < 1000 {
		t.Errorf("one-sided test: %d denied, %d allowed", denied, allowed)
	}
}

const toolList = `{ "tools": [ {"name":"read_file","inputSchema":{"type":"object"}, "x": 1.0},{"name":"delete_repo","inputSchema":{}},` +
	`{"name":"get_a","inputSchema":{}},{"name":"bad name","inputSchema":{}} ],"nextCursor":"c","ttlMs":5}`

func TestToolsList(t *testing.T) {
	get := func(def config.Action, rules ...config.AccessRule) config.Access {
		return config.Access{Default: def, Rules: rules}
	}
	for _, c := range []struct {
		name   string
		access config.Access
		wantID string // of the decision
		want   string // result; empty: denied
	}{
		{"nothing allowed", get(deny), "tools.unlisted", ""},
		{"only another agent", get(deny, rule("r", "cursor", "fs", "*", allow)), "tools.unlisted", ""},
		{"only another server", get(deny, rule("r", "claude", "github", "*", allow)), "tools.unlisted", ""},
		{"all denied", get(allow, rule("stop", "claude", "*", "*", deny)), "access.stop", ""},
		{"allowed tool is denied", get(deny, rule("a", "*", "*", "get_a", allow), rule("d", "*", "*", "get_*", deny)), "tools.unlisted", ""},
		{"allowed prefix is denied", get(deny, rule("a", "*", "*", "get_a*", allow), rule("d", "*", "*", "get_*", deny)), "tools.unlisted", ""},
		{"some allowed", get(deny, rule("a", "claude", "fs", "read_file get_*", allow)), "tools.hidden",
			`{"tools":[{"name":"read_file","inputSchema":{"type":"object"}, "x": 1.0},{"name":"get_a","inputSchema":{}}],"nextCursor":"c","ttlMs":5}`},
		{"prefix wider than the deny", get(deny, rule("a", "*", "*", "get_*", allow), rule("d", "*", "*", "get_a*", deny)), "tools.hidden",
			`{"tools":[],"nextCursor":"c","ttlMs":5}`},
		{"default allow", get(allow, rule("d", "*", "*", "delete_*", deny)), "tools.hidden",
			`{"tools":[{"name":"read_file","inputSchema":{"type":"object"}, "x": 1.0},{"name":"get_a","inputSchema":{}}],"nextCursor":"c","ttlMs":5}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := run(t, pipeline.ModeEnforce, accessList(t, c.access), "tools/list", "", toolList)
			if string(r.out.Result) != c.want || r.recorded.Decision.RuleID != c.wantID {
				t.Errorf("decision %v, result\n%s\nwant rule %q, result\n%s", r.recorded.Decision, r.out.Result, c.wantID, c.want)
			}
		})
	}

	all := accessList(t, get(allow))
	const clean = `{ "tools" : [ {"name":"a","inputSchema":{}} ] }`
	if r := run(t, pipeline.ModeEnforce, all, "tools/list", "", clean); string(r.out.Result) != clean || r.out.Decision.Verdict != pipeline.VerdictAllow {
		t.Errorf("nothing to hide, but %v, %s", r.out, r.out.Result)
	}
}

// TestShadowMode: nothing is blocked or hidden, and the outcome says what
// enforce mode would do.
func TestShadowMode(t *testing.T) {
	a := accessList(t, config.Access{Default: deny})
	r := run(t, pipeline.ModeShadow, a, "tools/call", "read_file", `{"content":[]}`)
	if !r.out.Allowed() || !r.out.Shadow || r.out.Evaluated.RuleID != "tools.unlisted" {
		t.Errorf("tools/call: %v", r.out)
	}
	r = run(t, pipeline.ModeShadow, a, "tools/list", "", toolList)
	if !r.out.Allowed() || string(r.out.Result) != toolList || !r.out.Shadow {
		t.Errorf("tools/list: %v", r.out)
	}
}

func TestHandleFailsClosed(t *testing.T) {
	a := accessList(t, config.Access{Default: allow})
	d, err := NewInterceptor(a).Handle(context.Background(), &pipeline.CallContext{Method: "resources/read"})
	if err != nil || d.Verdict != pipeline.VerdictDeny || d.RuleID != "policy.invalid_input" {
		t.Errorf("unknown method: %v, %v", d, err)
	}
	for _, bad := range []string{``, `{}`, `{"tools":[{"name":""}]}`, `{"tools":[],"Tools":[]}`} {
		d, err := NewFilter(a).Handle(context.Background(), &pipeline.CallContext{Method: "tools/list", Result: json.RawMessage(bad)})
		if err != nil || d.Verdict != pipeline.VerdictDeny || d.RuleID != "tools.invalid_list" {
			t.Errorf("list %s: %v, %v", bad, d, err)
		}
	}
	if d, err := NewFilter(a).Handle(context.Background(), &pipeline.CallContext{Method: "tools/call"}); err != nil || d.Verdict != pipeline.VerdictAllow {
		t.Errorf("filter for tools/call: %v, %v", d, err)
	}
	down := pipeline.Unavailable(errors.New("down"))
	f := NewFilter(evaluatorFunc(func(Input) (pipeline.Decision, error) { return pipeline.Decision{}, down }))
	if _, err := f.Handle(context.Background(), &pipeline.CallContext{Method: "tools/list", Result: json.RawMessage(toolList)}); err != down {
		t.Errorf("error = %v, want the marked error itself", err)
	}
	// A verdict that is no known allow hides the tool.
	f = NewFilter(evaluatorFunc(func(Input) (pipeline.Decision, error) { return pipeline.Decision{}, nil }))
	if d, _ := f.Handle(context.Background(), &pipeline.CallContext{Method: "tools/list", Result: json.RawMessage(toolList)}); !strings.HasPrefix(string(d.Content), `{"tools":[]`) {
		t.Errorf("content = %s", d.Content)
	}
}

type evaluatorFunc func(in Input) (pipeline.Decision, error)

func (f evaluatorFunc) Evaluate(_ context.Context, in Input) (pipeline.Decision, error) { return f(in) }

func TestNewAccessListRejects(t *testing.T) {
	good := rule("r", "*", "*", "*", deny)
	for name, access := range map[string]config.Access{
		"no default":     {},
		"redact default": {Default: config.ActionRedact},
		"no id":          {Default: deny, Rules: []config.AccessRule{rule("", "*", "*", "*", deny)}},
		"duplicate id":   {Default: deny, Rules: []config.AccessRule{good, good}},
		"no action":      {Default: deny, Rules: []config.AccessRule{rule("r", "*", "*", "*", "")}},
		"redact":         {Default: deny, Rules: []config.AccessRule{rule("r", "*", "*", "*", config.ActionRedact)}},
		"no agents":      {Default: deny, Rules: []config.AccessRule{rule("r", "", "*", "*", deny)}},
		"no servers":     {Default: deny, Rules: []config.AccessRule{rule("r", "*", "", "*", deny)}},
		"no tools":       {Default: deny, Rules: []config.AccessRule{rule("r", "*", "*", "", deny)}},
		"star first":     {Default: deny, Rules: []config.AccessRule{rule("r", "*", "*", "*a", deny)}},
		"star inside":    {Default: deny, Rules: []config.AccessRule{rule("r", "*", "*", "a*b", deny)}},
		"empty pattern":  {Default: deny, Rules: []config.AccessRule{{ID: "r", Agents: []string{"*"}, Servers: []string{"*"}, Tools: []string{""}, Action: deny}}},
	} {
		if a, err := NewAccessList(access, nil); err == nil || a != nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestWarnings(t *testing.T) {
	for _, c := range []struct {
		access config.Access
		want   []string
	}{
		{config.Access{Default: deny}, nil},
		{config.Access{Default: deny, Rules: []config.AccessRule{rule("d", "*", "*", "*", deny), rule("a", "*", "*", "a*", allow)}}, nil},
		{config.Access{Default: allow}, []string{"access.default is allow"}},
		{config.Access{Default: deny, Rules: []config.AccessRule{rule("wide", "a", "b", "x *", allow)}}, []string{"allows every tool", "rule=wide"}},
	} {
		var logs bytes.Buffer
		if _, err := NewAccessList(c.access, slog.New(slog.NewTextHandler(&logs, nil))); err != nil {
			t.Fatal(err)
		}
		lines := strings.Count(logs.String(), "level=WARN")
		if len(c.want) == 0 && logs.Len() != 0 || len(c.want) > 0 && lines != 1 {
			t.Errorf("%+v: log %q", c.access, logs.String())
		}
		for _, w := range c.want {
			if !strings.Contains(logs.String(), w) {
				t.Errorf("log %q, want %q", logs.String(), w)
			}
		}
	}
}

// TestAccessListKeepsItsState: a later change of the configuration has no
// effect.
func TestAccessListKeepsItsState(t *testing.T) {
	access := config.Access{Default: deny, Rules: []config.AccessRule{rule("r", "claude", "fs", "a", allow)}}
	a := accessList(t, access)
	access.Rules[0].Tools[0] = "*"
	if d, _ := a.Evaluate(context.Background(), Input{Identity: pipeline.Identity{Agent: "claude"}, Server: "fs", Tool: "b"}); d.Verdict != pipeline.VerdictDeny {
		t.Errorf("decision %v", d)
	}
}
