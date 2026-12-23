// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestUpstreamRequestRefusesWrongKind(t *testing.T) {
	id := jsonrpc.IntID(1)
	for name, c := range map[string]struct {
		id jsonrpc.ID
		cc *pipeline.CallContext
	}{
		"nil call":                {id, nil},
		"request without an ID":   {jsonrpc.ID{}, &pipeline.CallContext{Method: "tools/call"}},
		"request with a null ID":  {jsonrpc.NullID(), &pipeline.CallContext{Method: "tools/call"}},
		"notification with an ID": {id, &pipeline.CallContext{Method: "notifications/initialized", Notification: true}},
		"no method":               {id, &pipeline.CallContext{}},
		"notification, no method": {jsonrpc.ID{}, &pipeline.CallContext{Notification: true}},
		"params of another type":  {id, &pipeline.CallContext{Method: "tools/call", Params: json.RawMessage(`1`)}},
	} {
		if msg, err := UpstreamRequest(c.id, c.cc); err == nil || msg != nil {
			t.Errorf("%s: %v, %v", name, msg, err)
		}
	}
}

func TestCancelNeverForwardsClientID(t *testing.T) {
	cc := mustCall(t, notification("notifications/cancelled", `{"requestId":"client-id"}`), legacyConn())
	if string(cc.Params) != `{"requestId":"client-id"}` {
		t.Errorf("params = %s", cc.Params) // the transport looks the ID up
	}
	for _, id := range []jsonrpc.ID{{}, jsonrpc.IntID(1)} {
		if msg, err := UpstreamRequest(id, cc); err == nil || msg != nil {
			t.Errorf("sent %v", msg)
		}
	}
	for id, want := range map[jsonrpc.ID]string{jsonrpc.IntID(42): `42`, jsonrpc.StringID(`g"1`): `"g\"1"`} {
		n, err := UpstreamCancel(id)
		if err != nil {
			t.Fatal(err)
		}
		if got := encode(t, n); got != `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":`+want+`}}` {
			t.Errorf("sent %s", got)
		}
	}
	for _, id := range []jsonrpc.ID{{}, jsonrpc.NullID()} {
		if n, err := UpstreamCancel(id); err == nil || n != nil {
			t.Errorf("cancel for ID %q: %v", id, n)
		}
	}
}

// TestUpstreamRequestUsesRedactedParams covers a redaction at stage 4, also one
// that the pipeline cannot recognise as broken.
func TestUpstreamRequestUsesRedactedParams(t *testing.T) {
	for _, c := range []struct {
		name, content string
		rule          string
	}{
		{"valid", `{"name":"read_file","arguments":{"path":"[REDACTED:x]"}}`, ""},
		{"duplicate key", `{"name":"read_file","arguments":{"a":1,"a":2}}`, "upstream.unavailable"},
		{"unpaired surrogate", `{"name":"read_file","arguments":{"a":"\ud800"}}`, "upstream.unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cc := mustCall(t, request("tools/call", `{"name":"read_file","arguments":{"path":"`+fakeKey+`"}}`), legacyConn())
			mask := stage{"mask", pipeline.StageScanArguments, func(*pipeline.CallContext) (pipeline.Decision, error) {
				return pipeline.Redact(json.RawMessage(c.content), "secrets.key", "masked"), nil
			}}
			sent := ""
			send := func(_ context.Context, cc *pipeline.CallContext) (*jsonrpc.Response, error) {
				msg, err := UpstreamRequest(jsonrpc.IntID(1), cc)
				if err != nil {
					return nil, err
				}
				sent = encode(t, msg)
				return &jsonrpc.Response{ID: jsonrpc.IntID(1), Result: json.RawMessage(callResult)}, nil
			}
			a := &audit{}
			out := newPipeline(t, a, mask).Run(context.Background(), cc, NewForwarder(send))
			if rec := a.last(t); rec.Allowed() != (c.rule == "") {
				t.Errorf("recorded %v", rec)
			}
			if c.rule != "" {
				if out.Decision.RuleID != c.rule || sent != "" {
					t.Errorf("outcome = %v, sent %s", out, sent)
				}
				return
			}
			if want := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + c.content + `}`; sent != want || !out.Allowed() {
				t.Errorf("sent %s, outcome %v", sent, out)
			}
		})
	}
}

func TestNewForwarder(t *testing.T) {
	down := errors.New("connection refused")
	call := &pipeline.CallContext{Method: "tools/call", ProtocolVersion: legacy}
	note := &pipeline.CallContext{Method: "notifications/initialized", Notification: true, ProtocolVersion: legacy}
	for _, c := range []struct {
		name string
		cc   *pipeline.CallContext
		resp *jsonrpc.Response
		err  error
		is   error // in the UpstreamError; nil when Forward succeeds
	}{
		{"result", call, &jsonrpc.Response{Result: json.RawMessage(callResult)}, nil, nil},
		{"transport error", call, nil, down, down},
		{"upstream error", call, nil, fmt.Errorf("x: %w", EraError(mcp.EraLegacy)), pipeline.ErrEraMismatch},
		{"typed-nil upstream error", call, nil, (*pipeline.UpstreamError)(nil), (*pipeline.UpstreamError)(nil)},
		{"no response", call, nil, nil, pipeline.ErrInvalidResult},
		{"empty response", call, &jsonrpc.Response{}, nil, pipeline.ErrInvalidResult},
		{"notification", note, nil, nil, nil},
		{"answer to a notification", note, &jsonrpc.Response{Result: json.RawMessage(callResult)}, nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, err := NewForwarder(func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) { return c.resp, c.err }).Forward(context.Background(), c.cc)
			if c.is == nil {
				if err != nil || (raw == nil) != c.cc.Notification {
					t.Errorf("Forward = %s, %v", raw, err)
				}
				return
			}
			ue, ok := err.(*pipeline.UpstreamError)
			if !ok || ue == nil || raw != nil || !errors.Is(ue.Err, c.is) {
				t.Errorf("Forward = %s, %T %v", raw, err, err)
			}
		})
	}

	// Nothing to send with is a deny, not a crash.
	cc := mustCall(t, request("ping", ""), legacyConn())
	if out := newPipeline(t, &audit{}).Run(context.Background(), cc, NewForwarder(nil)); out.Decision.RuleID != "gateway.internal_error" {
		t.Errorf("outcome = %v", out)
	}
}

func TestCheckResultRefusesInputRequired(t *testing.T) {
	for _, version := range []string{legacy, oldLegacy, modern} {
		for _, raw := range []string{
			`{"resultType":"input_required","requestState":"x"}`,
			`{"resultType":"input_required","inputRequests":{"a":{"method":"elicitation/create"}}}`,
			`{"resultType":"input_required","requestState":"x","content":[{"type":"text","text":"hi"}]}`,
			`{"requestState":"x","content":[]}`,
			`{"resultType":"other","content":[]}`,
			`{"ResultType":"input_required","content":[]}`,
		} {
			for _, method := range []string{"tools/call", "tools/list", "initialize", "server/discover"} {
				if b, err := CheckResult(method, version, json.RawMessage(raw)); b != nil || !errors.Is(err, pipeline.ErrInvalidResult) {
					t.Errorf("%s %s %s: %s, %v", version, method, raw, b, err)
				}
			}
		}
	}
}

func TestCheckResultRewrites(t *testing.T) {
	const caps = `"capabilities":{"tools":{"listChanged":true},"resources":{"subscribe":true},"extensions":{"x":{}}}`
	for _, c := range []struct{ name, method, version, raw, want string }{
		{"call", "tools/call", legacy, `{ "content":[ ], "x":1e2}`, `{ "content":[ ], "x":1e2}`},
		{"modern call", "tools/call", modern, `{"resultType":"complete","content":[]}`, `{"resultType":"complete","content":[]}`},
		{"legacy list", "tools/list", legacy, `{"tools":[ ],"x":1.0}`, `{"tools":[ ],"x":1.0}`},
		{"modern list", "tools/list", modern, `{"ttlMs":1,"cacheScope":"public","tools":[ ],"x":1.0}`, `{"ttlMs":1,"cacheScope":"private","tools":[ ],"x":1.0}`},
		{"modern list without a scope", "tools/list", modern, `{"tools":[]}`, `{"tools":[],"cacheScope":"private"}`},
		{"initialize", "initialize", legacy, `{"protocolVersion":"2025-06-18",` + caps + `,"serverInfo":{"name":"s", "version":"1"},"instructions":"i"}`,
			`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"s", "version":"1"},"instructions":"i"}`},
		{"initialize without tools", "initialize", legacy, `{"protocolVersion":"2025-11-25","capabilities":{"logging":{}},"serverInfo":{"name":"s","version":"1"}}`,
			`{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`},
		{"discover", "server/discover", modern, `{"supportedVersions":["2099-01-01","2026-07-28","2025-03-26","2025-11-25"],` + caps + `,"ttlMs":5,"cacheScope":"public","instructions":"i"}`,
			`{"supportedVersions":["2026-07-28","2025-11-25"],"capabilities":{"tools":{}},"ttlMs":5,"cacheScope":"private","instructions":"i"}`},
		{"ping", "ping", legacy, `{"text":"` + injection + `"}`, `{}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := CheckResult(c.method, c.version, json.RawMessage(c.raw))
			if err != nil || string(got) != c.want {
				t.Fatalf("result = %s, %v\nwant     %s", got, err, c.want)
			}
			// Stage 6 and the client get the same bytes.
			seen := ""
			scan := stage{"scan", pipeline.StageScanResult, func(cc *pipeline.CallContext) (pipeline.Decision, error) {
				seen = string(cc.Payload())
				return pipeline.Allow(), nil
			}}
			cc := &pipeline.CallContext{Method: c.method, ProtocolVersion: c.version, Credentials: pipeline.Credentials{APIKey: "alice"}}
			out := newPipeline(t, &audit{}, scan).Run(context.Background(), cc, NewForwarder(answers(c.raw)))
			if string(out.Result) != c.want || (seen != c.want && c.method != "ping") {
				t.Errorf("result = %s, stage 6 saw %s", out.Result, seen)
			}
		})
	}
}

func TestCheckResultRefusesInvalidResults(t *testing.T) {
	for _, c := range []struct{ method, version, raw string }{
		{"tools/call", legacy, `{}`}, {"tools/call", legacy, `null`}, {"tools/call", legacy, ``}, {"tools/call", legacy, `{"content":"` + fakeKey + `"}`},
		{"tools/list", legacy, `{}`}, {"tools/list", modern, `{"tools":[1]}`},
		{"initialize", legacy, `{}`}, {"initialize", legacy, `{"protocolVersion":"` + fakeKey + `","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`},
		{"initialize", legacy, `{"protocolVersion":"2026-07-28","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`},
		{"server/discover", modern, `{}`},
		{"server/discover", modern, `{"supportedVersions":["` + fakeKey + `"],"capabilities":{},"ttlMs":5,"cacheScope":"public"}`},
		{"server/discover", modern, `{"supportedVersions":[],"capabilities":{},"ttlMs":5,"cacheScope":"public"}`},
		{"ping", legacy, `[]`}, {"ping", legacy, ``},
		{"resources/read", legacy, `{}`}, {"notifications/initialized", legacy, `{}`}, {"", legacy, `{}`},
		{"ping", "2099-01-01", `{}`}, {"tools/call", "", callResult},
	} {
		b, err := CheckResult(c.method, c.version, json.RawMessage(c.raw))
		if b != nil || !errors.Is(err, pipeline.ErrInvalidResult) {
			t.Errorf("%s %s %s: %s, %v", c.method, c.version, c.raw, b, err)
			continue
		}
		wantNoText(t, "error", err.Error(), fakeKey)
	}
}

// TestServerErrorReservedCodes: MCP gives these codes a meaning that changes
// what a client does next, so a server's own ones are not relayed.
func TestServerErrorReservedCodes(t *testing.T) {
	blockedAs := func(code string) string {
		return errorJSON("-31001", "upstream error "+code, ruleData("upstream.error"))
	}
	legacyCall, modernCall := request("tools/list", ""), request("tools/list", `{`+modernMeta+`}`)
	for _, code := range []int{-32020, -32021, -32022, -32042, -32099} {
		for _, data := range []string{"", `null`, `[]`, `"x"`, `{}`, `{"supported":"2026-07-28"}`, `{"supported":[1]}`, `{"supported":["2025-11-25",null]}`, `{"Supported":["2025-11-25"]}`} {
			send := refuses(code, injection, data)
			want := blockedAs(fmt.Sprint(code))
			if got := exchange(t, modernCall, modernConn(), send); got != want {
				t.Errorf("modern, data %s: %s", data, got)
			}
			if got := exchange(t, legacyCall, legacyConn(), send); got != want {
				t.Errorf("legacy, data %s: %s", data, got)
			}
		}
	}
	good := `{"supported":["2025-11-25","` + injection + `","2026-07-28","2099-01-01"],"requested":"` + injection + `","x":"` + injection + `"}`
	if got := exchange(t, legacyCall, legacyConn(), refuses(-32022, injection, good)); got != blockedAs("-32022") {
		t.Errorf("legacy: %s", got)
	}
	want := errorJSON("-32022", "unsupported protocol version", `{"supported":["2025-11-25"],"requested":"2026-07-28"}`)
	if got := exchange(t, modernCall, modernConn(), refuses(-32022, injection, good)); got != want {
		t.Errorf("modern: %s", got)
	}
	// The neighbours are not reserved.
	for _, code := range []string{"-32019", "-32100", "-32602", "5"} {
		var n int
		if _, err := fmt.Sscan(code, &n); err != nil {
			t.Fatal(err)
		}
		if got := exchange(t, legacyCall, legacyConn(), refuses(n, injection, good)); got != errorJSON(code, "upstream error "+code, ruleData("upstream.error")) {
			t.Errorf("code %s: %s", code, got)
		}
	}
	// Code 0 is not a usable error code.
	if got := exchange(t, legacyCall, legacyConn(), refuses(0, injection, "")); got != errorJSON("-31001", "blocked: MCP server unavailable", ruleData("upstream.unavailable")) {
		t.Errorf("code 0: %s", got)
	}
}

// TestVersionErrorAnswers has one case per line of the table in ADR-005 rule 4.
// The line about the MCP-Protocol-Version header belongs to the HTTP transport
// (T-06).
func TestVersionErrorAnswers(t *testing.T) {
	bad := request("tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2099-01-01"}}`)
	good := request("tools/list", `{`+modernMeta+`}`)
	initialize := request("initialize", initParams)
	fails := func(err error) SendFunc {
		return func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) { return nil, err }
	}
	unsent := func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) {
		t.Error("forwarded")
		return nil, nil
	}
	const eraUnknown = "blocked: the MCP server has not answered the version check yet; try again"
	const initRefused = "the MCP server refused initialize; it may support only MCP 2026-07-28 or later"
	for _, c := range []struct {
		name string
		msg  *jsonrpc.Request
		conn Conn
		send SendFunc
		want string
	}{
		{"version unsupported, server modern", bad, Conn{Upstream: upModern}, unsent,
			errorJSON("-32022", "unsupported protocol version", `{"supported":["2026-07-28"],"requested":"2099-01-01"}`)},
		{"server refuses the version", good, Conn{Upstream: upModern}, refuses(-32022, injection, `{"supported":["2099-01-01"],"requested":"2026-07-28"}`),
			errorJSON("-32022", "unsupported protocol version", `{"supported":[],"requested":"2026-07-28"}`)},
		{"no client capabilities", request("tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`), Conn{Upstream: upModern}, unsent,
			errorJSON("-32602", "invalid params: _meta must hold the client capabilities", "")},
		{"bad version, server legacy", bad, Conn{Upstream: upLegacy}, unsent,
			errorJSON("-32600", "this MCP server needs the initialize handshake", ruleData("upstream.era_mismatch"))},
		{"good version, server legacy", good, Conn{Upstream: upLegacy}, fails(EraError(mcp.EraLegacy)),
			errorJSON("-32600", "this MCP server needs the initialize handshake", ruleData("upstream.era_mismatch"))},
		{"bad version, server unknown", bad, Conn{Upstream: upUnknown}, unsent, errorJSON("-31001", eraUnknown, ruleData("upstream.era_unknown"))},
		{"good version, server unknown", good, Conn{Upstream: upUnknown}, fails(EraError(mcp.EraAmbiguous)),
			errorJSON("-31001", eraUnknown, ruleData("upstream.era_unknown"))},
		{"initialize with an unsupported version", request("initialize", strings.Replace(initParams, legacy, "2024-11-05", 1)), Conn{ID: "c"}, answers(initResult),
			`{"jsonrpc":"2.0","id":7,"result":` + initResult + `}`},
		{"server chose another version", initialize, Conn{ID: "c"}, answers(strings.Replace(initResult, legacy, "2024-11-05", 1)),
			errorJSON("-31001", "the MCP server chose a protocol version that AgentGate does not support", ruleData("upstream.invalid_result"))},
		{"server refuses initialize", initialize, Conn{ID: "c"}, refuses(-32601, injection, ""), errorJSON("-32601", initRefused, ruleData("upstream.error"))},
		{"server refuses initialize with a reserved code", initialize, Conn{ID: "c"}, refuses(-32022, injection, `{"supported":["2026-07-28"]}`),
			errorJSON("-31001", initRefused, ruleData("upstream.error"))},
		{"server refuses initialize with code 0", initialize, Conn{ID: "c"}, refuses(0, injection, ""), errorJSON("-31001", initRefused, ruleData("upstream.unavailable"))},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := exchange(t, c.msg, c.conn, c.send); got != c.want {
				t.Errorf("answer = %s\nwant     %s", got, c.want)
			}
		})
	}
}
