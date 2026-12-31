// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/audit"
	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/identity"
	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/policy"
	"github.com/abdullahkureshi/agentgate/internal/proxy"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

const (
	wireTrace  = "0123456789abcdef0123456789abcdef"
	wireMeta   = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	wireAccess = `
access:
  rules:
    - { id: all, agents: [alice], servers: [fs], tools: ["*"], action: allow }
    - { id: bob-reads, agents: [bob], servers: [fs], tools: [read_file], action: allow }
    - { id: no-delete, agents: ["*"], servers: ["*"], tools: ["delete_*"], action: deny }
`
)

// wireGateway is the smallest transport around the real stages: bytes in, bytes
// out, and an MCP server that answers every request with the same result.
type wireGateway struct {
	pipeline *pipeline.Pipeline
	audit    auditStub
	logs     bytes.Buffer
	keys     map[string]string // by agent
	secrets  []string
	answer   string
	sent     []string // what the MCP server got
}

// newGateway builds the gateway for wireAccess or other sections of gateway.yaml.
// It writes a real audit log when they have the file sink.
func newGateway(t *testing.T, mode pipeline.Mode, access string) *wireGateway {
	t.Helper()
	g := &wireGateway{keys: map[string]string{}}
	text := "upstreams: [ { name: fs, transport: stdio, command: [x] } ]\nagents:\n"
	for _, name := range []string{"alice", "bob"} {
		key, hash := identity.GenerateKey()
		g.keys[name] = key
		g.secrets = append(g.secrets, key, hash)
		text += fmt.Sprintf("  - { name: %s, key_sha256: ['%s'] }\n", name, hash)
	}
	cfg, err := config.Load(writeConfig(t, text+access))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewJSONHandler(&g.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	auth, err := identity.NewStatic(cfg.Agents, log)
	if err != nil {
		t.Fatal(err)
	}
	list, err := policy.NewAccessList(cfg.Access, log)
	if err != nil {
		t.Fatal(err)
	}
	recorders := []pipeline.Recorder{&g.audit}
	if cfg.Audit.File != nil {
		rec, err := audit.OpenFile(cfg.Audit.File.Path, audit.Options{Mode: mode, Logger: log})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rec.Close() })
		recorders = append(recorders, rec)
	}
	g.pipeline, err = pipeline.New(pipeline.Options{Mode: mode, Logger: log},
		[]pipeline.Interceptor{policy.NewFilter(list), policy.NewInterceptor(list), auth}, recorders)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// era is a protocol era on the wire.
type era struct {
	name, meta string // meta goes first in the params
	conn       func(opener string) proxy.Conn
}

var eras = []era{
	{"modern", wireMeta + ",", func(string) proxy.Conn {
		return proxy.Conn{ID: "conn-1", Era: mcp.EraModern, Version: "2026-07-28",
			Upstream: proxy.Upstream{Name: "fs", Era: mcp.EraModern, Versions: []string{"2026-07-28"}}}
	}},
	{"legacy", "", func(opener string) proxy.Conn {
		return proxy.Conn{ID: "conn-1", Era: mcp.EraLegacy, Version: "2025-11-25", Upstream: proxy.Upstream{Name: "fs", Era: mcp.EraLegacy},
			BoundSession: pipeline.SessionKey(pipeline.Identity{Agent: opener}, "conn-1")}
	}},
}

func (g *wireGateway) exchange(t *testing.T, conn proxy.Conn, key, raw string) string {
	t.Helper()
	g.sent = nil
	encode := func(m jsonrpc.Message, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		b, err := jsonrpc.Encode(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	parsed, err := jsonrpc.Parse([]byte(raw), jsonrpc.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	req, ok := parsed.Message.(*jsonrpc.Request)
	if !ok {
		t.Fatalf("%s is no request", raw)
	}
	cc, refusal := proxy.NewCall(req, conn, pipeline.Credentials{APIKey: key}, wireTrace, time.Now())
	if refusal != nil {
		return encode(jsonrpc.NewErrorResponse(req.ID, refusal))
	}
	out := g.pipeline.Run(context.Background(), cc, proxy.NewForwarder(func(_ context.Context, cc *pipeline.CallContext) (*jsonrpc.Response, error) {
		m, err := proxy.UpstreamRequest(jsonrpc.IntID(9), cc)
		if err != nil {
			return nil, err
		}
		g.sent = append(g.sent, encode(m, nil))
		answer, err := jsonrpc.Parse([]byte(`{"jsonrpc":"2.0","id":9,"result":`+g.answer+`}`), jsonrpc.Limits{})
		if err != nil {
			return nil, err
		}
		return answer.Message.(*jsonrpc.Response), nil
	}))
	answer := encode(proxy.Response(req.ID, wireTrace, out))
	shown := answer + g.logs.String() + fmt.Sprintf("%v %+v %#v %+v %+v", out, *out, *out, cc, g.audit.last)
	for i, secret := range g.secrets {
		if strings.Contains(shown, secret) {
			t.Errorf("secret %d is in the answer, the log or the outcome", i)
		}
	}
	return answer
}

func wireRequest(method, params string) string {
	return `{"jsonrpc":"2.0","id":"q\/1","method":"` + method + `","params":{` + params + `}}`
}

func wireBlocked(message, rule string) string {
	return `{"jsonrpc":"2.0","id":"q\/1","error":{"code":-31001,"message":"blocked: ` + message + `","data":{"rule":"` + rule + `","trace_id":"` + wireTrace + `"}}}`
}

// TestWireToolsCall goes from the bytes of the client to the bytes it gets, and
// checks what the MCP server and the recorder got.
func TestWireToolsCall(t *testing.T) {
	g := newGateway(t, pipeline.ModeEnforce, wireAccess)
	g.answer = `{ "content":[ ], "x":1.0}`
	alice, bob := g.keys["alice"], g.keys["bob"]
	badKey := wireBlocked("authentication failed: missing or unknown agent key", "identity.unauthenticated")
	for _, e := range eras {
		for _, c := range []struct {
			name, key, opener, tool string // the tool as written in JSON
			want                    string // empty: allowed
		}{
			{"allowed", alice, "alice", "read_file", ""},
			{"allowed by name", bob, "bob", "read_file", ""},
			{"allowed, escaped", bob, "bob", `read\u005ffile`, ""},
			{"no key", "", "alice", "read_file", badKey},
			{"unknown key", alice[:55] + "!", "alice", "read_file", badKey},
			{"hash as key", g.secrets[1], "alice", "read_file", badKey},
			{"newline", alice + "\n", "alice", "read_file", badKey},
			{"denied", alice, "alice", "delete_repo", wireBlocked(`access rule \"no-delete\" denies tool \"delete_repo\"`, "access.no-delete")},
			{"denied, escaped", alice, "alice", `delete\u005frepo`, wireBlocked(`access rule \"no-delete\" denies tool \"delete_repo\"`, "access.no-delete")},
			{"denied, case variant", alice, "alice", "Delete_Repo", wireBlocked(`access rule \"no-delete\" denies tool \"Delete_Repo\"`, "access.no-delete")},
			{"unlisted", bob, "bob", "write_file", wireBlocked(`no access rule allows tool \"write_file\" for this agent (tools.unlisted)`, "tools.unlisted")},
			{"allow is exact", bob, "bob", "Read_file", wireBlocked(`no access rule allows tool \"Read_file\" for this agent (tools.unlisted)`, "tools.unlisted")},
			{"invalid name", alice, "alice", `delete\u200b_repo`, wireBlocked(`invalid tool name \"delete\\u200b_repo\" (tools.invalid_name)`, "tools.invalid_name")},
			{"invalid name, cut", alice, "alice", strings.Repeat(`\u0001`, 200), wireBlocked(`invalid tool name \"`+strings.Repeat(`\\x01`, 63)+`\"... (tools.invalid_name)`, "tools.invalid_name")},
			{"variation selector", alice, "alice", `delete_repo\ufe0f`, wireBlocked(`invalid tool name \"delete_repo\\ufe0f\" (tools.invalid_name)`, "tools.invalid_name")},
		} {
			t.Run(e.name+" "+c.name, func(t *testing.T) {
				params := e.meta + `"name":"` + c.tool + `","arguments":{"n":1.50}`
				got := g.exchange(t, e.conn(c.opener), c.key, wireRequest("tools/call", params))
				if c.want != "" {
					if got != c.want || len(g.sent) != 0 {
						t.Errorf("client got\n%s\nwant\n%s\nserver got %q", got, c.want, g.sent)
					}
					var answer struct {
						Error struct {
							Message string
							Data    struct{ Rule string }
						}
					}
					if err := json.Unmarshal([]byte(got), &answer); err != nil {
						t.Fatal(err)
					}
					if d := g.audit.last.Decision; d.RuleID != answer.Error.Data.Rule || "blocked: "+d.Reason != answer.Error.Message {
						t.Errorf("recorded %v", d)
					}
					return
				}
				if want := `{"jsonrpc":"2.0","id":"q\/1","result":` + g.answer + `}`; got != want {
					t.Errorf("client got\n%s\nwant\n%s", got, want)
				}
				if want := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{` + params + `}}`; len(g.sent) != 1 || g.sent[0] != want {
					t.Errorf("server got %q, want %s", g.sent, want)
				}
				if !g.audit.last.Allowed() {
					t.Errorf("recorded %v", g.audit.last)
				}
			})
		}
	}
}

// TestWireOtherAgentsSession: a valid key does not open the legacy session of
// another agent.
func TestWireOtherAgentsSession(t *testing.T) {
	g := newGateway(t, pipeline.ModeEnforce, wireAccess)
	g.answer = `{"content":[]}`
	got := g.exchange(t, eras[1].conn("alice"), g.keys["bob"], wireRequest("tools/call", `"name":"read_file"`))
	if want := `{"jsonrpc":"2.0","id":"q\/1","error":{"code":-31001,"message":"session not found"}}`; got != want || len(g.sent) != 0 {
		t.Errorf("client got %s, server got %q", got, g.sent)
	}
}

// Tools of the wire tests, with members the gateway does not know.
const (
	readTool   = `{ "name":"read_file","inputSchema":{"type":"object"},"x-new":[1.0,"\u003c"] }`
	secondRead = `{"name":"read_file","inputSchema":{},"description":"again"}`
	writeTool  = `{"name":"write_file","inputSchema":{}}`
	deleteTool = `{"name":"delete\u005frepo","inputSchema":{}}`
	shoutTool  = `{"inputSchema":{},"name":"DELETE_ALL"}`
)

// TestWireToolsList: denied tools are gone, everything else stays byte-exact,
// and a tool that was hidden is denied when it is called.
func TestWireToolsList(t *testing.T) {
	for _, mode := range []pipeline.Mode{pipeline.ModeEnforce, pipeline.ModeShadow} {
		g := newGateway(t, mode, wireAccess)
		page := func(tools ...string) string {
			return `{"x-first":{"a":1.0},"tools":[` + strings.Join(tools, ",") + `],"nextCursor":"p\/2","x-last":null`
		}
		g.answer = page(readTool, deleteTool, secondRead, writeTool, shoutTool, deleteTool) + "}"
		for _, e := range eras {
			for agent, visible := range map[string]string{
				"alice": page(readTool, secondRead, writeTool), "bob": page(readTool, secondRead),
			} {
				if mode == pipeline.ModeShadow {
					visible = strings.TrimSuffix(g.answer, "}")
				}
				params := e.meta + `"cursor":"p\u002f1"`
				got := g.exchange(t, e.conn(agent), g.keys[agent], wireRequest("tools/list", params))
				if e.name == "modern" {
					visible += `,"cacheScope":"private"` // ADR-005, rule 8
				}
				if want := `{"jsonrpc":"2.0","id":"q\/1","result":` + visible + `}}`; got != want {
					t.Errorf("%s, %s, mode %d: client got\n%s\nwant\n%s", e.name, agent, mode, got, want)
				}
				if want := `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{` + params + `}}`; len(g.sent) != 1 || g.sent[0] != want {
					t.Errorf("%s, %s: server got %q, want %s", e.name, agent, g.sent, want)
				}
				if out := g.audit.last; out.Evaluated.RuleID != "tools.hidden" || out.Evaluated.Verdict != pipeline.VerdictRedact || !out.Allowed() {
					t.Errorf("%s, %s, mode %d: recorded %+v", e.name, agent, mode, out)
				}
			}
			for _, hidden := range []string{`delete\u005frepo`, "delete_repo", "DELETE_ALL"} {
				answer := g.answer
				g.answer = `{"content":[]}`
				got := g.exchange(t, e.conn("alice"), g.keys["alice"], wireRequest("tools/call", e.meta+`"name":"`+hidden+`"`))
				g.answer = answer
				blocked := strings.Contains(got, `"rule":"access.no-delete"`) && len(g.sent) == 0
				if blocked != (mode == pipeline.ModeEnforce) || g.audit.last.Evaluated.RuleID != "access.no-delete" {
					t.Errorf("%s, mode %d: hidden tool %s: client got %s, server got %q", e.name, mode, hidden, got, g.sent)
				}
			}
		}
	}
}

// TestWireToolsListEdges: pages without a visible tool, and lists that cannot
// be checked.
func TestWireToolsListEdges(t *testing.T) {
	g := newGateway(t, pipeline.ModeEnforce, wireAccess)
	invalid := wireBlocked("the MCP server returned an invalid result", "upstream.invalid_result")
	for _, c := range []struct{ name, answer, want string }{
		{"whole page hidden", `{"tools":[` + deleteTool + `],"nextCursor":"p2"}`, `{"jsonrpc":"2.0","id":"q\/1","result":{"tools":[],"nextCursor":"p2"}}`},
		{"empty page", `{"tools":[ ]}`, `{"jsonrpc":"2.0","id":"q\/1","result":{"tools":[ ]}}`},
		{"escaped member", `{"too\u006cs":[` + deleteTool + `]}`, `{"jsonrpc":"2.0","id":"q\/1","result":{"too\u006cs":[]}}`},
		{"second list", `{"tools":[],"Tools":[` + deleteTool + `]}`, invalid},
		{"second name", `{"tools":[{"name":"read_file","Name":"delete_repo","inputSchema":{}}]}`, invalid},
		{"no name", `{"tools":[{"inputSchema":{}}]}`, invalid},
		{"number as name", `{"tools":[{"name":1,"inputSchema":{}}]}`, invalid},
		{"no list", `{"x":1}`, invalid},
		{"null list", `{"tools":null}`, invalid},
	} {
		g.answer = c.answer
		got := g.exchange(t, eras[1].conn("alice"), g.keys["alice"], wireRequest("tools/list", ""))
		if got != c.want {
			t.Errorf("%s: client got\n%s\nwant\n%s", c.name, got, c.want)
		}
	}
}
