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
	"unicode"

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

		// Deny rules ignore case, allow rules do not.
		{"deny, upper case name", allow, []config.AccessRule{rule("d", "*", "*", "push", deny)}, "PUSH", "access.d", `access rule "d" denies tool "PUSH"`},
		{"deny, upper case pattern", allow, []config.AccessRule{rule("d", "*", "*", "PUSH", deny)}, "push", "access.d", ""},
		{"deny prefix, case variant", allow, []config.AccessRule{noDelete}, "Delete_Repo", "access.no-delete", ""},
		{"deny prefix, upper case pattern", allow, []config.AccessRule{rule("d", "*", "*", "DELETE_*", deny)}, "delete_repo", "access.d", ""},
		{"deny prefix covers itself", allow, []config.AccessRule{noDelete}, "DELETE_", "access.no-delete", ""},
		{"deny variant over allow all", deny, []config.AccessRule{allowAll, noDelete}, "DELETE_repo", "access.no-delete", ""},
		{"deny variant over exact allow", deny, []config.AccessRule{rule("a", "*", "*", "Push", allow), rule("d", "*", "*", "push", deny)}, "Push", "access.d", ""},
		{"deny, Kelvin sign in name", allow, []config.AccessRule{rule("d", "*", "*", "kill", deny)}, "\u212aill", "access.d", `access rule "d" denies tool "\u212aill"`},
		{"deny, Kelvin sign in pattern", allow, []config.AccessRule{rule("d", "*", "*", "\u212aill", deny)}, "kill", "access.d", ""},
		{"deny, long s in name", allow, []config.AccessRule{rule("d", "*", "*", "push", deny)}, "pu\u017fh", "access.d", ""},
		{"deny, long s in pattern", allow, []config.AccessRule{rule("d", "*", "*", "pu\u017fh", deny)}, "PUSH", "access.d", ""},
		{"deny prefix, Kelvin sign in name", allow, []config.AccessRule{rule("d", "*", "*", "disk_*", deny)}, "dis\u212a_wipe", "access.d", ""},
		{"deny prefix, Kelvin sign in pattern", allow, []config.AccessRule{rule("d", "*", "*", "dis\u212a*", deny)}, "disk", "access.d", ""},
		{"deny prefix, long s in name", allow, []config.AccessRule{rule("d", "*", "*", "secret*", deny)}, "\u017fecret", "access.d", ""},
		{"deny prefix, long s in pattern", allow, []config.AccessRule{rule("d", "*", "*", "\u017fecret*", deny)}, "Secrets", "access.d", ""},
		{"deny, Greek sigmas", allow, []config.AccessRule{rule("d", "*", "*", "\u03c3*", deny)}, "\u03c2x", "access.d", ""},
		{"deny, longer name", allow, []config.AccessRule{rule("d", "*", "*", "push", deny)}, "PUSHES", "", ""},
		{"deny prefix, shorter name", allow, []config.AccessRule{noDelete}, "DELETE", "", ""},
		{"deny, other letter", allow, []config.AccessRule{rule("d", "*", "*", "kill", deny)}, "\u043aill", "", ""}, // Cyrillic
		{"deny, agent case", allow, []config.AccessRule{rule("d", "Claude", "*", "push", deny)}, "push", "", ""},
		{"allow prefix, case variant", deny, []config.AccessRule{allowRead}, "Get_issue", unlisted, ""},
		{"allow, Kelvin sign", deny, []config.AccessRule{rule("a", "*", "*", "kill k*", allow)}, "\u212aill", unlisted, ""},
		{"allow prefix, long s", deny, []config.AccessRule{rule("a", "*", "*", "push s*", allow)}, "\u017fet", unlisted, ""},
		{"allow exact, long s", deny, []config.AccessRule{rule("a", "*", "*", "push", allow)}, "pu\u017fh", unlisted, ""},

		// Names that no rule can hold are denied, whatever else is allowed.
		{"empty", allow, []config.AccessRule{allowAll}, "", ruleInvalidName, `invalid tool name "" (tools.invalid_name)`},
		{"line break", allow, []config.AccessRule{allowAll, noDelete}, "x\ndelete_repo", ruleInvalidName, `invalid tool name "x\ndelete_repo" (tools.invalid_name)`},
		{"escape", allow, []config.AccessRule{allowAll}, "\x1b[31mx", ruleInvalidName, `invalid tool name "\x1b[31mx" (tools.invalid_name)`},
		{"NUL", allow, []config.AccessRule{allowAll}, "delete_repo\x00", ruleInvalidName, ""},
		{"space", allow, []config.AccessRule{allowAll}, " delete_repo", ruleInvalidName, ""},
		{"zero width", allow, []config.AccessRule{allowAll}, "delete\u200b_repo", ruleInvalidName, `invalid tool name "delete\u200b_repo" (tools.invalid_name)`},
		{"variation selector", allow, []config.AccessRule{noDelete}, "delete_repo\ufe0f", ruleInvalidName, `invalid tool name "delete_repo\ufe0f" (tools.invalid_name)`},
		{"Hangul filler", allow, []config.AccessRule{rule("d", "*", "*", "delete_repo", deny)}, "delete_repo\u3164", ruleInvalidName, ""},
		{"grapheme joiner, allow all", deny, []config.AccessRule{allowAll, noDelete}, "delete\u034f_repo", ruleInvalidName, ""},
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

// TestReasonFitsInMessage: the tool name is cut, never the rule. The transport
// keeps 512 bytes of a reason.
func TestReasonFitsInMessage(t *testing.T) {
	id := strings.Repeat("r", 64)
	denyAll := config.Access{Default: deny, Rules: []config.AccessRule{rule(id, "*", "*", "*", deny)}}
	for _, c := range []struct {
		access     config.Access
		unit, want string // the name is unit, repeated
	}{
		{config.Access{Default: allow}, "\x01", `invalid tool name "` + strings.Repeat(`\x01`, 63) + `"... (tools.invalid_name)`},
		{config.Access{Default: allow}, "\U000e0100", `invalid tool name "` + strings.Repeat(`\U000e0100`, 25) + `"... (tools.invalid_name)`},
		{config.Access{Default: deny}, "\u0430", `no access rule allows tool "` + strings.Repeat(`\u0430`, 42) + `"... for this agent (tools.unlisted)`},
		{config.Access{Default: deny}, "a", `no access rule allows tool "` + strings.Repeat("a", 128) + `"... for this agent (tools.unlisted)`},
		// 128 bytes end inside the last character, which is dropped.
		{config.Access{Default: deny}, "a\u20ac", `no access rule allows tool "` + strings.Repeat(`a\u20ac`, 32) + `"... for this agent (tools.unlisted)`},
		{denyAll, "\U0001f600", `access rule "` + id + `" denies tool "` + strings.Repeat(`\U0001f600`, 25) + `"...`},
	} {
		d, err := accessList(t, c.access).Evaluate(context.Background(), Input{Identity: pipeline.Identity{Agent: "claude"}, Server: "fs", Tool: strings.Repeat(c.unit, 200)})
		if err != nil || d.Reason != c.want || len(d.Reason) > 512 {
			t.Errorf("%+q: %d bytes\n%s\nwant\n%s", c.unit, len(d.Reason), d.Reason, c.want)
		}
	}
}

// matchFold is the definition of a deny pattern, by characters: folding can
// change the number of bytes.
func matchFold(pattern, name string) bool {
	prefix, ok := strings.CutSuffix(pattern, "*")
	if n, r := len([]rune(prefix)), []rune(name); ok && len(r) > n {
		name = string(r[:n])
	}
	return strings.EqualFold(prefix, name)
}

// TestFold compares fold with strings.EqualFold for every character that has a
// case variant.
func TestFold(t *testing.T) {
	variants := 0
	for r := rune(0); r <= unicode.MaxRune; r++ {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			variants++
			if a, b := string(r), string(f); !strings.EqualFold(a, b) || fold(a) != fold(b) {
				t.Errorf("%q and %q: folded %q and %q", a, b, fold(a), fold(b))
			}
		}
		if s := string(r); !strings.EqualFold(s, fold(s)) {
			t.Errorf("%q folds to %q", s, fold(s))
		}
	}
	if variants < 2000 {
		t.Errorf("only %d variants", variants)
	}
}

// TestDenyWinsInAnyOrder compares random rule lists with the definition: deny
// when any matching rule denies, else allow when any allows, else the default.
func TestDenyWinsInAnyOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	patterns := []string{"*", "a*", "ab*", "a", "ab", "b", "b*", "A*", "aB", "AB*"}
	names := []string{"a", "ab", "abc", "b", "c", "A", "aB", "ABc"}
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
			for _, tool := range append([]string{"zzz", "azzz", "abzzz", "bzzz", "Azzz", "ABzzz"}, names...) {
				anyAllow, anyDeny := access.Default == allow, false
				for _, r := range access.Rules {
					match := config.MatchName
					if r.Action == deny {
						match = matchFold
					}
					if config.MatchName(r.Agents[0], in.Identity.Agent) && config.MatchName(r.Servers[0], in.Server) &&
						(match(r.Tools[0], tool) || match(r.Tools[1], tool)) {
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
		{"allowed tool is denied, case variant", get(deny, rule("a", "*", "*", "Get_a", allow), rule("d", "*", "*", "get_a", deny)), "tools.unlisted", ""},
		{"allowed prefix is denied, case variant", get(deny, rule("a", "*", "*", "Tas\u212a_a*", allow), rule("d", "*", "*", "task_*", deny)), "tools.unlisted", ""},
		{"deny ignores case", get(allow, rule("d", "*", "*", "DELETE_* Read_File", deny)), "tools.hidden",
			`{"tools":[{"name":"get_a","inputSchema":{}}],"nextCursor":"c","ttlMs":5}`},
		{"allow is exact", get(deny, rule("a", "*", "*", "Read_file get_*", allow)), "tools.hidden",
			`{"tools":[{"name":"get_a","inputSchema":{}}],"nextCursor":"c","ttlMs":5}`},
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

// TestToolsListHidesCaseVariants: every variant of a denied name is hidden,
// also when a rule allows one of them by name.
func TestToolsListHidesCaseVariants(t *testing.T) {
	a := accessList(t, config.Access{Default: allow, Rules: []config.AccessRule{
		rule("a", "*", "*", "Kill", allow), rule("d", "*", "*", "kill push_*", deny),
	}})
	const list = `{"tools":[{"name":"kill","inputSchema":{}},{"name":"Kill","inputSchema":{}},{"name":"\u212aill","inputSchema":{}},` +
		`{"name":"PUSH_x","inputSchema":{}},{"name":"pu\u017fh_x","inputSchema":{}},{"name":"skill","inputSchema":{}}]}`
	r := run(t, pipeline.ModeEnforce, a, "tools/list", "", list)
	if want := `{"tools":[{"name":"skill","inputSchema":{}}]}`; string(r.out.Result) != want {
		t.Errorf("%v, result %s, want %s", r.out, r.out.Result, want)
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

// TestFilterKeepsUsableTools: a tool that can be called with approval or with
// masking stays in the list. Only a denied tool is removed.
func TestFilterKeepsUsableTools(t *testing.T) {
	const list = `{"tools":[{"name":"plain","inputSchema":{}},{"name":"held","inputSchema":{}},{"name":"masked","inputSchema":{}},{"name":"denied","inputSchema":{}}]}`
	f := NewFilter(evaluatorFunc(func(in Input) (pipeline.Decision, error) {
		if in.List || in.Server != "fs" || in.Identity.Agent != "claude" {
			t.Errorf("input %+v", in)
		}
		switch in.Tool {
		case "plain":
			return pipeline.Allow(), nil
		case "held":
			return pipeline.RequireApproval("r", "needs approval"), nil
		case "masked":
			return pipeline.RedactFindings("r", "mask findings"), nil
		default:
			return pipeline.Deny("r", "no"), nil
		}
	}))
	handle := func(list string) pipeline.Decision {
		t.Helper()
		d, err := f.Handle(context.Background(), &pipeline.CallContext{Method: "tools/list", Server: "fs", Identity: pipeline.Identity{Agent: "claude"}, Result: json.RawMessage(list)})
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := handle(list)
	want := `{"tools":[{"name":"plain","inputSchema":{}},{"name":"held","inputSchema":{}},{"name":"masked","inputSchema":{}}]}`
	if string(d.Content) != want || d.Verdict != pipeline.VerdictRedact || d.RuleID != ruleHiddenTools || len(d.Detections) != 0 {
		t.Errorf("%v with %d detections, content\n%s\nwant\n%s", d, len(d.Detections), d.Content, want)
	}
	if d := handle(want); d.Verdict != pipeline.VerdictAllow {
		t.Errorf("nothing to hide, but %v", d)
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
