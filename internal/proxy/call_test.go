// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestNewCallFillsContext(t *testing.T) {
	conn := legacyConn()
	conn.BoundSession = "s-1"
	cc := mustCall(t, &jsonrpc.Request{ID: jsonrpc.StringID("a\nb"), Method: "tools/call",
		Params: []byte(`{ "name":"read_file", "arguments":{ "path":"/x" }, "extra":1 }`)}, conn)
	want := &pipeline.CallContext{
		TraceID: traceID, RequestID: "a\nb", Received: received, Method: "tools/call", ProtocolVersion: legacy,
		Connection: "conn-1", BoundSession: "s-1", Server: "files", Tool: "read_file",
		Params:      []byte(`{ "name":"read_file", "arguments":{ "path":"/x" }, "extra":1 }`),
		Arguments:   []byte(`{ "path":"/x" }`),
		Credentials: pipeline.Credentials{APIKey: "alice"},
	}
	if !reflect.DeepEqual(cc, want) {
		t.Errorf("context = %+v, params %s, arguments %s", cc, cc.Params, cc.Arguments)
	}
	cc = mustCall(t, notification("notifications/initialized", ""), legacyConn())
	if !cc.Notification || cc.RequestID != "" {
		t.Errorf("notification = %v", cc)
	}
	// An absent object stays absent.
	if cc = mustCall(t, request("tools/list", ""), legacyConn()); cc.Params != nil {
		t.Errorf("params = %s", cc.Params)
	}
	if cc = mustCall(t, request("tools/call", `{"name":"x"}`), legacyConn()); cc.Arguments != nil {
		t.Errorf("arguments = %s", cc.Arguments)
	}
}

func TestNewCallRefusesOtherMessages(t *testing.T) {
	for _, msg := range []jsonrpc.Message{nil, &jsonrpc.Response{}, (*jsonrpc.Response)(nil), (*jsonrpc.Request)(nil), (*jsonrpc.Notification)(nil)} {
		if cc, e := newCall(msg, legacyConn()); cc != nil || e == nil || e.Code != -32600 {
			t.Errorf("%T: %v, %v", msg, cc, e)
		}
	}
}

func TestNewCallEraMatrix(t *testing.T) {
	const ok = 0
	withMeta := `{"name":"x",` + modernMeta + `}`
	messages := []struct {
		name string
		msg  jsonrpc.Message
	}{
		{"initialize", request("initialize", initParams)},
		{"modern call", request("tools/call", withMeta)},
		{"call without version", request("tools/call", `{"name":"x"}`)},
		{"discover", request("server/discover", `{`+modernMeta+`}`)},
		{"ping", request("ping", "")},
		{"modern ping", request("ping", `{`+modernMeta+`}`)},
		{"initialized", notification("notifications/initialized", "")},
		{"modern initialized", notification("notifications/initialized", `{`+modernMeta+`}`)},
		{"cancelled", notification("notifications/cancelled", `{"requestId":1}`)},
		{"modern cancelled", notification("notifications/cancelled", `{"requestId":1,`+modernMeta+`}`)},
		{"modern call notification", notification("tools/call", withMeta)},
		{"unknown modern method", request("resources/read", `{`+modernMeta+`}`)},
		{"initialize with a modern version in _meta", request("initialize", strings.TrimSuffix(initParams, "}")+`,`+modernMeta+`}`)},
	}
	for _, c := range []struct {
		name string
		conn Conn
		want []int
	}{
		{"stdio, no era", Conn{ID: "c", Upstream: upModern},
			[]int{ok, ok, -32600, ok, -32600, -32601, -32600, -32601, -32600, ok, ok, ok, -32600}},
		{"stdio, modern", modernConn(),
			[]int{-32600, ok, -32600, ok, -32600, -32601, -32600, -32601, ok, ok, ok, ok, -32600}},
		{"legacy", legacyConn(),
			[]int{-32600, -32600, ok, -32600, ok, -32600, ok, -32600, ok, -32600, -32600, -32600, -32600}},
		{"modern HTTP", Conn{Upstream: upModern},
			[]int{ok, ok, -32600, ok, -32600, -32601, -32600, -32601, -32600, -32600, ok, ok, -32600}},
		{"pending", Conn{ID: "c", Pending: true, Upstream: upModern},
			[]int{-32600, -32600, -32600, -32600, -32600, -32600, -32600, -32600, -32600, -32600, -32600, -32600, -32600}},
	} {
		for i, m := range messages {
			cc, e := newCall(m.msg, c.conn)
			got := ok
			if e != nil {
				got = e.Code
			}
			if got != c.want[i] || (cc == nil) != (e != nil) {
				t.Errorf("%s, %s: code %d, want %d", c.name, m.name, got, c.want[i])
			}
		}
	}

	// Without a version of its own, server/discover on a legacy connection has
	// the legacy version.
	if _, e := newCall(request("server/discover", ""), legacyConn()); e == nil || e.Code != -32601 {
		t.Errorf("discover on a legacy connection: %v", e)
	}
	// cancelled takes the version of a modern connection.
	if cc := mustCall(t, notification("notifications/cancelled", `{"requestId":1}`), modernConn()); cc.ProtocolVersion != modern {
		t.Errorf("version = %q", cc.ProtocolVersion)
	}
	// A connection that claims to be legacy without a version is no reason to
	// guess, and neither is a version that initialize cannot have agreed on.
	for version, code := range map[string]int{"": -32600, modern: -32603, "2025-03-26": -32603} {
		conn := legacyConn()
		conn.Version, conn.Upstream = version, upModern
		if _, e := newCall(request("ping", ""), conn); e == nil || e.Code != code {
			t.Errorf("legacy connection with version %q: %v", version, e)
		}
	}
}

func TestNewCallUnsupportedVersion(t *testing.T) {
	const blockedUnknown = "blocked: the MCP server has not answered the version check yet; try again"
	named := Upstream{Era: mcp.EraModern, Versions: []string{"2099-01-01", oldLegacy, modern}}
	for _, c := range []struct {
		name, version string
		up            Upstream
		code          int
		message, data string
	}{
		{"modern", "2099-01-01", upModern, -32022, "unsupported protocol version", `{"supported":["2026-07-28"],"requested":"2099-01-01"}`},
		{"modern, wrong era", oldLegacy, named, -32022, "unsupported protocol version", `{"supported":["2026-07-28"],"requested":"2025-06-18"}`},
		{"modern, dual-era server", "2099-01-01", named, -32022, "unsupported protocol version", `{"supported":["2026-07-28","2025-06-18"],"requested":"2099-01-01"}`},
		{"modern, only unknown versions", "2099-01-01", Upstream{Era: mcp.EraModern, Versions: []string{"2099-01-01"}}, -32022,
			"unsupported protocol version", `{"supported":[],"requested":"2099-01-01"}`},
		{"legacy", "2099-01-01", upLegacy, -32600, "this MCP server needs the initialize handshake", ruleData("upstream.era_mismatch")},
		{"legacy, wrong era", oldLegacy, upLegacy, -32600, "this MCP server needs the initialize handshake", ruleData("upstream.era_mismatch")},
		{"unknown", "2099-01-01", upUnknown, -31001, blockedUnknown, ruleData("upstream.era_unknown")},
		{"unknown, wrong era", oldLegacy, Upstream{Versions: []string{modern}}, -31001, blockedUnknown, ruleData("upstream.era_unknown")},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, e := newCall(request("tools/list", `{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+c.version+`"}}`), Conn{Upstream: c.up})
			if e == nil || e.Code != c.code || e.Message != c.message || string(e.Data) != c.data {
				t.Fatalf("error = %+v, data %s", e, e.Data)
			}
			if c.code != -32022 {
				wantNoText(t, "answer", e.Message+string(e.Data), modern, c.version)
			}
		})
	}
	// A supported version is not refused here, whatever the server is: the
	// SendFunc does it after stage 1, so that the refusal is recorded.
	for _, up := range []Upstream{upModern, upLegacy, upUnknown} {
		mustCall(t, request("tools/list", `{`+modernMeta+`}`), Conn{Upstream: up})
	}
}

func TestNewCallInitializeVersionSubstitution(t *testing.T) {
	for requested, sent := range map[string]string{
		"2025-03-26": legacy, modern: legacy, "2099-01-01": legacy, "x": legacy, legacy: legacy, oldLegacy: oldLegacy,
	} {
		for _, up := range []Upstream{upModern, upLegacy, upUnknown} {
			cc := mustCall(t, request("initialize", strings.Replace(initParams, legacy, requested, 1)), Conn{ID: "c", Upstream: up, GatewayVersion: "1.2.3"})
			want := `{"protocolVersion":"` + sent + `","capabilities":{},"clientInfo":{"name":"agentgate","version":"1.2.3"}}`
			if string(cc.Params) != want || cc.ProtocolVersion != sent {
				t.Errorf("%s: params = %s, version %s", requested, cc.Params, cc.ProtocolVersion)
			}
		}
	}
}

func TestNewCallNeedsClientCapabilities(t *testing.T) {
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`
	for _, method := range []string{"tools/call", "tools/list", "server/discover"} {
		if _, e := newCall(request(method, `{"name":"x",`+meta+`}`), Conn{Upstream: upModern}); e == nil || e.Code != -32602 {
			t.Errorf("%s: %v", method, e)
		}
	}
}

func TestNewCallRefusesInvalidParams(t *testing.T) {
	for _, c := range []struct{ method, params string }{
		{"tools/call", ""}, {"tools/call", `[]`}, {"tools/call", `{}`}, {"tools/call", `{"name":""}`},
		{"tools/call", `{"name":"x","Name":"y"}`}, {"tools/call", `{"name":"x","arguments":[]}`},
		{"tools/call", `{"name":"x","arguments":null}`}, {"tools/list", `{"cursor":1}`}, {"tools/list", `[]`},
		{"notifications/cancelled", ""}, {"notifications/cancelled", `{}`}, {"notifications/cancelled", `[1]`},
		{"notifications/cancelled", `{"requestId":null}`}, {"notifications/cancelled", `{"requestId":1.5}`},
		{"notifications/cancelled", `{"requestId":{"x":1}}`}, {"notifications/cancelled", `{"RequestId":1}`},
	} {
		if cc, e := newCall(request(c.method, c.params), legacyConn()); cc != nil || e == nil || e.Code != -32602 {
			t.Errorf("%s %s: %v, %v", c.method, c.params, cc, e)
		}
	}
	if _, e := newCall(request("initialize", `{}`), Conn{ID: "c"}); e == nil || e.Code != -32602 {
		t.Errorf("initialize: %v", e)
	}
}

func TestNewCallRefusesMultiRoundTrip(t *testing.T) {
	for _, member := range []string{`"inputResponses":{}`, `"requestState":""`, `"task":{}`, `"task":null`, `"Task":{}`} {
		for name, c := range map[string]struct {
			conn Conn
			rest string
		}{"legacy": {legacyConn(), ""}, "modern": {Conn{Upstream: upModern}, "," + modernMeta}} {
			params := `{"name":"x",` + member + c.rest + `}`
			if _, e := newCall(request("tools/call", params), c.conn); e == nil || e.Code != -32602 {
				t.Errorf("%s, %s: %v", name, member, e)
			}
		}
	}
}

// TestShortRoutesForwardNoClientText: these routes skip the argument scan, so
// nothing the client wrote may reach the MCP server.
func TestShortRoutesForwardNoClientText(t *testing.T) {
	const capsKey, infoKey = "io.modelcontextprotocol/clientCapabilities", "io.modelcontextprotocol/clientInfo"
	secret := `"` + fakeKey + `"`
	meta := `"_meta":{"progressToken":` + secret + `,"traceparent":` + secret + `,"baggage":` + secret + `,"x":` + secret + `,` + secret + `:1`
	info := `{"name":` + secret + `,"version":` + secret + `,"title":` + secret + `}`
	junk := `,"unknown":` + secret + `,` + secret + `:{"a":[` + secret + `]}`
	modernSecretMeta := meta + `,"io.modelcontextprotocol/protocolVersion":"2026-07-28","` + capsKey + `":{"experimental":{` + secret + `:{}}},"` + infoKey + `":` + info + `}`

	for _, c := range []struct {
		name string
		msg  jsonrpc.Message
		conn Conn
		want string
	}{
		{"initialize", request("initialize", `{"protocolVersion":"2025-06-18","capabilities":{"experimental":{`+secret+`:{}}},"clientInfo":`+info+`,`+meta+`}`+junk+`}`),
			Conn{ID: "c"}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"agentgate","version":"dev"}}}`},
		{"initialize with the secret as version", request("initialize", `{"protocolVersion":`+secret+`,"capabilities":{},"clientInfo":`+info+`}`),
			Conn{ID: "c"}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"agentgate","version":"dev"}}}`},
		{"server/discover", request("server/discover", `{`+modernSecretMeta+junk+`}`),
			Conn{Upstream: upModern}, `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","` + capsKey + `":{},"` + infoKey + `":{"name":"agentgate","version":"dev"}}}}`},
		{"ping", request("ping", `{`+meta+`}`+junk+`}`), legacyConn(), `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{"notifications/initialized", notification("notifications/initialized", `{`+meta+`}`+junk+`}`), legacyConn(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
		{"notifications/cancelled", notification("notifications/cancelled", `{"requestId":`+secret+`,"RequestId":`+secret+`,"reason":`+secret+`,"Reason":`+secret+`,`+meta+`}`+junk+`}`),
			legacyConn(), `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`},
		{"modern notifications/cancelled", notification("notifications/cancelled", `{"requestId":1,"reason":`+secret+`,`+modernSecretMeta+junk+`}`),
			modernConn(), `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			cc := mustCall(t, c.msg, c.conn)
			var msg jsonrpc.Message
			var err error
			switch {
			case cc.Method == "notifications/cancelled":
				msg, err = UpstreamCancel(jsonrpc.IntID(1))
			case cc.Notification:
				msg, err = UpstreamRequest(jsonrpc.ID{}, cc)
			default:
				msg, err = UpstreamRequest(jsonrpc.IntID(1), cc)
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := encode(t, msg); got != c.want {
				t.Errorf("sent %s\nwant %s", got, c.want)
			}
			if cc.Method != "notifications/cancelled" { // holds the client's ID, which is never sent
				wantNoText(t, "params", string(cc.Params), fakeKey)
			}
		})
	}
}

// TestToolParamsAreKeptWhole: everything the client sends to a tool is both
// scanned and forwarded, except the client capabilities.
func TestToolParamsAreKeptWhole(t *testing.T) {
	const caps = `"io.modelcontextprotocol/clientCapabilities":`
	const legacyMeta = `"_meta":{ "x":[1, 2], "progressToken":"p", "baggage":"b=1" }`
	const both = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","x":{"b":1.0},` + caps + `%s,"baggage":"b=1"}`
	filled := fmt.Sprintf(both, `{"sampling":{},"elicitation":{"a":1}}`)
	empty := fmt.Sprintf(both, `{}`)
	for _, c := range []struct {
		name, method, params, want string
		conn                       Conn
	}{
		{"legacy call", "tools/call", `{ "name":"x","unknown":{"k":1e2} , ` + legacyMeta + `}`, "", legacyConn()},
		{"legacy list", "tools/list", `{"cursor":"c", "unknown":[ ], ` + legacyMeta + `}`, "", legacyConn()},
		{"modern call", "tools/call", `{"name":"x","unknown":{"k": 1e2},` + filled + `}`, `{"name":"x","unknown":{"k": 1e2},` + empty + `}`, Conn{Upstream: upModern}},
		{"modern list", "tools/list", `{"cursor":"c","unknown":[ ],` + filled + `}`, `{"cursor":"c","unknown":[ ],` + empty + `}`, Conn{Upstream: upModern}},
		{"capabilities on a legacy connection", "tools/list", `{"_meta":{` + caps + `{"sampling":{}}}}`, `{"_meta":{` + caps + `{}}}`, legacyConn()},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.want == "" {
				c.want = c.params
			}
			cc := mustCall(t, request(c.method, c.params), c.conn)
			if string(cc.Params) != c.want {
				t.Fatalf("params = %s\nwant     %s", cc.Params, c.want)
			}
			scanned := ""
			scan := stage{"scan", pipeline.StageScanArguments, func(cc *pipeline.CallContext) (pipeline.Decision, error) {
				scanned = string(cc.Payload())
				return pipeline.Allow(), nil
			}}
			newPipeline(t, &audit{}, scan).Run(context.Background(), cc, NewForwarder(answers(callResult)))
			if scanned != c.want {
				t.Errorf("scanned %s", scanned)
			}
		})
	}
}

// TestLegacyConnNeedsBoundSession: without the session that opened the
// connection, the pipeline could not refuse another identity.
func TestLegacyConnNeedsBoundSession(t *testing.T) {
	decide := func(t *testing.T, msg jsonrpc.Message, conn Conn, key, result string) *pipeline.Outcome {
		t.Helper()
		cc, e := NewCall(msg, conn, pipeline.Credentials{APIKey: key}, traceID, received)
		if e != nil {
			t.Fatalf("NewCall = %d %s", e.Code, e.Message)
		}
		return newPipeline(t, &audit{}).Run(context.Background(), cc, NewForwarder(answers(result)))
	}
	call := request("tools/call", `{"name":"x"}`)

	if out := decide(t, call, legacyConn(), "alice", callResult); !out.Allowed() {
		t.Errorf("alice on her connection: %v", out)
	}
	if out := decide(t, call, legacyConn(), "bob", callResult); out.Decision.RuleID != "gateway.session_mismatch" {
		t.Errorf("bob on alice's connection: %v", out)
	}

	unbound := legacyConn()
	unbound.BoundSession = ""
	for _, key := range []string{"alice", "bob"} {
		for _, msg := range []jsonrpc.Message{
			call, request("tools/list", ""), request("ping", ""), request("initialize", initParams),
			notification("notifications/initialized", ""), notification("notifications/cancelled", `{"requestId":1}`),
		} {
			cc, e := NewCall(msg, unbound, pipeline.Credentials{APIKey: key}, traceID, received)
			if cc != nil || e == nil || e.Code != -32603 {
				t.Errorf("%s, %+v: context %v, error %v", key, msg, cc, e)
			}
		}
	}

	// A connection without an era has no session yet: initialize opens one, and
	// while it is in flight the answer stays -32600.
	opening := Conn{ID: "c", Upstream: upLegacy}
	if out := decide(t, request("initialize", initParams), opening, "alice", initResult); !out.Allowed() {
		t.Errorf("initialize: %v", out)
	}
	opening.Pending = true
	if _, e := newCall(call, opening); e == nil || e.Code != -32600 {
		t.Errorf("pending: %v", e)
	}
}

// TestUnknownSessionLooksLikeMismatch: the answer must not tell whether a
// session exists.
func TestUnknownSessionLooksLikeMismatch(t *testing.T) {
	bobs := legacyConn()
	bobs.BoundSession = pipeline.SessionKey(pipeline.Identity{User: "bob", Agent: "claude-code"}, bobs.ID)
	run := func(msg *jsonrpc.Request, conn Conn, key string) (string, string) {
		cc, e := NewCall(msg, conn, pipeline.Credentials{APIKey: key}, traceID, received)
		if e != nil {
			resp, err := jsonrpc.NewErrorResponse(msg.ID, e)
			if err != nil {
				t.Fatal(err)
			}
			return encode(t, resp), "refused"
		}
		a := &audit{}
		out := newPipeline(t, a).Run(context.Background(), cc, NewForwarder(func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) {
			t.Error("forwarded")
			return nil, nil
		}))
		resp, err := Response(msg.ID, traceID, out)
		if err != nil {
			t.Fatal(err)
		}
		return encode(t, resp), a.last(t).Decision.RuleID
	}
	for _, msg := range []*jsonrpc.Request{
		request("tools/call", `{"name":"x"}`), request("tools/list", ""), request("ping", ""), request("resources/read", `{}`),
		request("initialize", initParams), request("tools/call", `{}`), request("server/discover", ""), request("tools/call", `{"name":"x",`+modernMeta+`}`),
	} {
		for key, rule := range map[string]string{"alice": "gateway.session_mismatch", "": "auth.missing"} {
			unknown, r1 := run(msg, UnknownSessionConn(upLegacy), key)
			mismatch, r2 := run(msg, bobs, key)
			if unknown != mismatch || r1 != r2 || (r1 != rule && r1 != "refused") {
				t.Errorf("%s with key %q:\n%s (%s)\n%s (%s)", msg.Method, key, unknown, r1, mismatch, r2)
			}
		}
	}
	got, _ := run(request("ping", ""), UnknownSessionConn(upLegacy), "alice")
	if want := errorJSON("-31001", "session not found", ""); got != want {
		t.Errorf("answer = %s", got)
	}
}

// TestRoutingMatchesMCPMethods: the pipeline repeats the method names of the
// mcp package, which it cannot import.
func TestRoutingMatchesMCPMethods(t *testing.T) {
	for _, c := range []struct {
		method       string
		notification bool
		forwarded    bool
	}{
		{mcp.MethodInitialize, false, true}, {mcp.MethodServerDiscover, false, true}, {mcp.MethodPing, false, true},
		{mcp.MethodToolsList, false, true}, {mcp.MethodToolsCall, false, true},
		{mcp.NotificationInitialized, true, true}, {mcp.NotificationCancelled, true, true},
		{mcp.MethodToolsList, true, false}, {mcp.MethodToolsCall, true, false},
		{mcp.MethodSubscriptionsListen, false, false}, {mcp.NotificationProgress, true, false},
		{mcp.NotificationMessage, true, false}, {mcp.NotificationToolsListChanged, true, false},
	} {
		sent := false
		fwd := pipeline.ForwarderFunc(func(context.Context, *pipeline.CallContext) (json.RawMessage, error) {
			sent = true
			return []byte(`{}`), nil
		})
		cc := &pipeline.CallContext{Method: c.method, Notification: c.notification, Credentials: pipeline.Credentials{APIKey: "alice"}}
		out := newPipeline(t, &audit{}).Run(context.Background(), cc, fwd)
		if sent != c.forwarded || out.Allowed() != c.forwarded {
			t.Errorf("%s, notification %t: sent %t, outcome %v", c.method, c.notification, sent, out)
		}
	}
}
