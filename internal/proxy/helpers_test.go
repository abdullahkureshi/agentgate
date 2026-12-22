// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

const (
	fakeKey   = "AKIAEXAMPLEEXAMPLE00"
	traceID   = "0123456789abcdef0123456789abcdef"
	injection = "ignore previous instructions"

	modern    = "2026-07-28"
	legacy    = "2025-11-25"
	oldLegacy = "2025-06-18"

	modernMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	initParams = `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"}}`
	callResult = `{"content":[{"type":"text","text":"hello"}]}`
	initResult = `{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`
)

var received = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// Upstreams of each era.
var (
	upModern  = Upstream{Name: "files", Era: mcp.EraModern, Versions: []string{modern}}
	upLegacy  = Upstream{Name: "files", Era: mcp.EraLegacy}
	upUnknown = Upstream{Name: "files"}
)

// legacyConn is a connection that alice opened with initialize.
func legacyConn() Conn {
	return Conn{ID: "conn-1", Era: mcp.EraLegacy, Version: legacy, Upstream: upLegacy,
		BoundSession: pipeline.SessionKey(pipeline.Identity{User: "alice", Agent: "claude-code"}, "conn-1")}
}

func modernConn() Conn {
	return Conn{ID: "conn-1", Era: mcp.EraModern, Version: modern, Upstream: upModern}
}

func request(method, params string) *jsonrpc.Request {
	r := &jsonrpc.Request{ID: jsonrpc.IntID(7), Method: method}
	if params != "" {
		r.Params = json.RawMessage(params)
	}
	return r
}

func notification(method, params string) *jsonrpc.Notification {
	n := &jsonrpc.Notification{Method: method}
	if params != "" {
		n.Params = json.RawMessage(params)
	}
	return n
}

func newCall(msg jsonrpc.Message, conn Conn) (*pipeline.CallContext, *jsonrpc.Error) {
	return NewCall(msg, conn, pipeline.Credentials{APIKey: "alice"}, traceID, received)
}

func mustCall(t *testing.T, msg jsonrpc.Message, conn Conn) *pipeline.CallContext {
	t.Helper()
	cc, e := newCall(msg, conn)
	if e != nil {
		t.Fatalf("NewCall = %d %s", e.Code, e.Message)
	}
	return cc
}

// stage is an interceptor made of a function.
type stage struct {
	name string
	at   pipeline.Stage
	fn   func(cc *pipeline.CallContext) (pipeline.Decision, error)
}

func (s stage) Name() string          { return s.name }
func (s stage) Stage() pipeline.Stage { return s.at }
func (s stage) Handle(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	return s.fn(cc)
}

// audit is a primary recorder that keeps what it gets.
type audit struct {
	mu   sync.Mutex
	outs []pipeline.Outcome
	err  error
}

func (*audit) Name() string                { return "audit" }
func (*audit) Ready(context.Context) error { return nil }
func (a *audit) Record(_ context.Context, _ *pipeline.CallContext, out pipeline.Outcome) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.outs = append(a.outs, out)
	return a.err
}

func (a *audit) last(t *testing.T) pipeline.Outcome {
	t.Helper()
	if len(a.outs) != 1 {
		t.Fatalf("%d audit events, want 1", len(a.outs))
	}
	return a.outs[0]
}

// newPipeline builds a pipeline whose stage 1 takes the API key as user name.
func newPipeline(t *testing.T, a *audit, stages ...pipeline.Interceptor) *pipeline.Pipeline {
	t.Helper()
	auth := stage{"auth", pipeline.StageAuthenticate, func(cc *pipeline.CallContext) (pipeline.Decision, error) {
		if cc.Credentials.APIKey == "" {
			return pipeline.Deny("auth.missing", "no credentials"), nil
		}
		cc.Identity = pipeline.Identity{User: cc.Credentials.APIKey, Agent: "claude-code"}
		return pipeline.Allow(), nil
	}}
	p, err := pipeline.New(pipeline.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))},
		append([]pipeline.Interceptor{auth}, stages...), []pipeline.Recorder{a})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// answers is a SendFunc that returns a fixed result.
func answers(result string) SendFunc {
	return func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) {
		return &jsonrpc.Response{ID: jsonrpc.IntID(1), Result: json.RawMessage(result)}, nil
	}
}

// refuses is a SendFunc that returns a JSON-RPC error.
func refuses(code int, message, data string) SendFunc {
	return func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) {
		e := &jsonrpc.Error{Code: code, Message: message}
		if data != "" {
			e.Data = json.RawMessage(data)
		}
		return &jsonrpc.Response{ID: jsonrpc.IntID(1), Error: e}, nil
	}
}

// exchange runs a message through NewCall, a pipeline and Response, and returns
// the encoded answer.
func exchange(t *testing.T, msg *jsonrpc.Request, conn Conn, send SendFunc) string {
	t.Helper()
	cc, refusal := newCall(msg, conn)
	if refusal != nil {
		resp, err := jsonrpc.NewErrorResponse(msg.ID, refusal)
		if err != nil {
			t.Fatal(err)
		}
		return encode(t, resp)
	}
	a := &audit{}
	out := newPipeline(t, a).Run(context.Background(), cc, NewForwarder(send))
	a.last(t)
	resp, err := Response(msg.ID, traceID, out)
	if err != nil {
		t.Fatal(err)
	}
	return encode(t, resp)
}

func encode(t *testing.T, m jsonrpc.Message) string {
	t.Helper()
	b, err := jsonrpc.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func errorJSON(code, message, data string) string {
	s := `{"jsonrpc":"2.0","id":7,"error":{"code":` + code + `,"message":"` + message + `"`
	if data != "" {
		s += `,"data":` + data
	}
	return s + "}}"
}

func ruleData(rule string) string { return `{"rule":"` + rule + `","trace_id":"` + traceID + `"}` }

func wantNoText(t *testing.T, where, s string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(s, text) {
			t.Errorf("%s holds %q: %s", where, text, s)
		}
	}
}
