// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/identity"
	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/policy"
	"github.com/abdullahkureshi/agentgate/internal/proxy"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestKeyGenerate(t *testing.T) {
	form := regexp.MustCompile(`^key:        (agk_[a-z2-7]{52})\nkey_sha256: ([0-9a-f]{64})\n$`)
	generate := func() (key, hash string) {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"key", "generate"}, &stdout, &stderr); code != 0 {
			t.Fatalf("exit code = %d", code)
		}
		m := form.FindStringSubmatch(stdout.String())
		if m == nil {
			t.Fatal("stdout has the wrong form")
		}
		if strings.Contains(stderr.String(), m[1]) || strings.Contains(stderr.String(), m[2]) {
			t.Error("the key or the hash is on stderr")
		}
		return m[1], m[2]
	}
	key, hash := generate()
	if other, _ := generate(); other == key {
		t.Error("the same key twice")
	}

	// The printed hash accepts the printed key.
	h, err := config.ParseKeyHash(hash)
	if err != nil {
		t.Fatal(err)
	}
	s, err := identity.NewStatic([]config.Agent{{Name: "a", KeySHA256: []config.KeyHash{h}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cc := &pipeline.CallContext{Credentials: pipeline.Credentials{APIKey: key}}
	if d, err := s.Handle(context.Background(), cc); err != nil || d.Verdict != pipeline.VerdictAllow {
		t.Errorf("decision %v, %v", d, err)
	}
}

func TestKeyUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"key"}, 2}, {[]string{"key", "show"}, 2}, {[]string{"key", "generate", "x"}, 2}, {[]string{"key", "generate", "--help"}, 0},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(c.args, &stdout, &stderr); code != c.code || stdout.Len() != 0 || !strings.Contains(stderr.String(), keyUsage) {
			t.Errorf("%v: exit code %d, stdout %q, stderr %q", c.args, code, stdout.String(), stderr.String())
		}
	}
	if code := run([]string{"key", "generate"}, failingWriter{}, &bytes.Buffer{}); code != 1 {
		t.Errorf("write error: exit code %d, want 1", code)
	}
	var stderr bytes.Buffer
	run([]string{"--help"}, &bytes.Buffer{}, &stderr)
	if !strings.Contains(stderr.String(), "key generate") {
		t.Errorf("usage = %q, want the key command listed", stderr.String())
	}
}

type auditStub struct{ last pipeline.Outcome }

func (*auditStub) Name() string                { return "audit" }
func (*auditStub) Ready(context.Context) error { return nil }
func (a *auditStub) Record(_ context.Context, _ *pipeline.CallContext, out pipeline.Outcome) error {
	a.last = out
	return nil
}

// TestAccessEndToEnd takes examples/agents.yaml from the file to the JSON-RPC
// answer: configuration, both stages, the pipeline and the message mapping.
func TestAccessEndToEnd(t *testing.T) {
	claude, claudeHash := identity.GenerateKey()
	bot, botHash := identity.GenerateKey()
	example, err := os.ReadFile(filepath.Join("..", "..", "examples", "agents.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.NewReplacer(strings.Repeat("0", 64), claudeHash, strings.Repeat("1", 64), botHash).Replace(string(example))
	cfg, err := config.Load(writeConfig(t, text))
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	auth, err := identity.NewStatic(cfg.Agents, log)
	if err != nil {
		t.Fatal(err)
	}
	access, err := policy.NewAccessList(cfg.Access, log)
	if err != nil {
		t.Fatal(err)
	}
	audit := &auditStub{}
	p, err := pipeline.New(pipeline.Options{Logger: log},
		[]pipeline.Interceptor{auth, policy.NewInterceptor(access), policy.NewFilter(access)}, []pipeline.Recorder{audit})
	if err != nil {
		t.Fatal(err)
	}

	const (
		traceID = "0123456789abcdef0123456789abcdef"
		meta    = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
		badKey  = `{"jsonrpc":"2.0","id":1,"error":{"code":-31001,"message":"blocked: authentication failed: missing or unknown agent key","data":{"rule":"identity.unauthenticated","trace_id":"` + traceID + `"}}}`
	)
	denied := func(message, rule string) string {
		return `{"jsonrpc":"2.0","id":1,"error":{"code":-31001,"message":"blocked: ` + message + `","data":{"rule":"` + rule + `","trace_id":"` + traceID + `"}}}`
	}
	for _, c := range []struct {
		name, key, server, tool string // no tool: tools/list
		want                    string // empty: forwarded
	}{
		{"allowed", claude, "github", "get_issue", ""},
		{"allowed for one agent", claude, "filesystem", "write_file", ""},
		{"unknown key", claude + "a", "github", "get_issue", badKey},
		{"no key", "", "github", "get_issue", badKey},
		{"denied by a rule", claude, "github", "get_secret_alert", denied(`access rule \"no-secret-alerts\" denies tool \"get_secret_alert\"`, "access.no-secret-alerts")},
		{"not listed", bot, "github", "delete_repository", denied(`no access rule allows tool \"delete_repository\" for this agent (tools.unlisted)`, "tools.unlisted")},
		{"other agent", bot, "filesystem", "write_file", denied(`no access rule allows tool \"write_file\" for this agent (tools.unlisted)`, "tools.unlisted")},
		{"no tool on this server", bot, "filesystem", "", denied(`no access rule allows a tool of this server for this agent (tools.unlisted)`, "tools.unlisted")},
		{"list", bot, "github", "", `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"get_issue","inputSchema":{"type":"object"}}],"ttlMs":1,"cacheScope":"private"}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := &jsonrpc.Request{ID: jsonrpc.IntID(1), Method: mcp.MethodToolsCall, Params: json.RawMessage(`{"name":"` + c.tool + `",` + meta + `}`)}
			answer := `{"content":[],"resultType":"complete"}`
			if c.tool == "" {
				req.Method, req.Params = mcp.MethodToolsList, json.RawMessage(`{`+meta+`}`)
				answer = `{"tools":[{"name":"get_issue","inputSchema":{"type":"object"}},{"name":"get_secret_x","inputSchema":{"type":"object"}}],"ttlMs":1,"cacheScope":"public"}`
			}
			conn := proxy.Conn{ID: "c", Era: mcp.EraModern, Version: "2026-07-28",
				Upstream: proxy.Upstream{Name: c.server, Era: mcp.EraModern, Versions: []string{"2026-07-28"}}}
			cc, refusal := proxy.NewCall(req, conn, pipeline.Credentials{APIKey: c.key}, traceID, time.Now())
			if refusal != nil {
				t.Fatalf("refused: %s", refusal.Message)
			}
			sent := false
			out := p.Run(context.Background(), cc, proxy.NewForwarder(func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) {
				sent = true
				return jsonrpc.NewResult(jsonrpc.IntID(1), json.RawMessage(answer))
			}))
			resp, err := proxy.Response(req.ID, traceID, out)
			if err != nil {
				t.Fatal(err)
			}
			got, err := jsonrpc.Encode(resp)
			if err != nil {
				t.Fatal(err)
			}
			want := c.want
			if want == "" {
				want = `{"jsonrpc":"2.0","id":1,"result":` + answer + `}`
			}
			if string(got) != want || sent != (resp.Error == nil) {
				t.Errorf("sent %t, answer\n%s\nwant\n%s", sent, got, want)
			}
			if d := audit.last.Decision; resp.Error != nil && resp.Error.Message != "blocked: "+d.Reason {
				t.Errorf("the recorder got the reason %q, the agent %q", d.Reason, resp.Error.Message)
			}
		})
	}
	for _, secret := range []string{claude, claudeHash, bot, botHash} {
		if strings.Contains(logs.String(), secret) {
			t.Error("the log shows a key or a hash")
		}
	}
}

func TestAgentsExampleIsValid(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"config", "validate", filepath.Join("..", "..", "examples", "agents.yaml")}, &stdout, &stderr); code != 0 {
		t.Errorf("exit code = %d; stderr: %s", code, stderr.String())
	}
}
