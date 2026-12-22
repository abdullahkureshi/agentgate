// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestResponse(t *testing.T) {
	id := jsonrpc.IntID(7)
	reply := &pipeline.UpstreamError{Code: 5, Reply: &pipeline.Reply{Code: -5, Message: "fixed", Data: json.RawMessage(`{"x":1}`)}}
	for _, c := range []struct {
		name string
		out  *pipeline.Outcome
		want string
		err  error
	}{
		{"no outcome", nil, errorJSON("-32603", "internal error", ruleData("gateway.internal_error")), errNoOutcome},
		{"no result", &pipeline.Outcome{Decision: pipeline.Allow()}, errorJSON("-32603", "internal error", ruleData("gateway.internal_error")), errNoResult},
		{"allow", &pipeline.Outcome{Decision: pipeline.Allow(), Result: json.RawMessage(`{"a": 1}`)}, `{"jsonrpc":"2.0","id":7,"result":{"a": 1}}`, nil},
		{"redact", &pipeline.Outcome{Decision: pipeline.RedactFindings("r", "x"), Result: json.RawMessage(`{}`)}, `{"jsonrpc":"2.0","id":7,"result":{}}`, nil},
		{"deny", &pipeline.Outcome{Decision: pipeline.Deny("tools.unlisted", "tool not allowed"), Result: json.RawMessage(`{}`)},
			errorJSON("-31001", "blocked: tool not allowed", ruleData("tools.unlisted")), nil},
		{"zero outcome", &pipeline.Outcome{Result: json.RawMessage(`{}`)}, errorJSON("-31001", "blocked: ", ruleData("")), nil},
		{"approval", &pipeline.Outcome{Decision: pipeline.RequireApproval("w", "x")}, errorJSON("-31001", "blocked: x", ruleData("w")), nil},
		{"method", &pipeline.Outcome{Decision: pipeline.Deny("gateway.method_not_allowed", "method not allowed")},
			errorJSON("-32601", "blocked: method not allowed", ruleData("gateway.method_not_allowed")), nil},
		{"session", &pipeline.Outcome{Decision: pipeline.Deny("gateway.session_mismatch", "the session belongs to another identity")},
			errorJSON("-31001", "session not found", ""), nil},
		{"reply", &pipeline.Outcome{Decision: pipeline.Deny("upstream.error", "x"), UpstreamErr: reply}, errorJSON("-5", "fixed", `{"x":1}`), nil},
		{"reply, but another rule", &pipeline.Outcome{Decision: pipeline.Deny("gateway.cancelled", "request cancelled"), UpstreamErr: reply},
			errorJSON("-31001", "blocked: request cancelled", ruleData("gateway.cancelled")), nil},
		{"server code", &pipeline.Outcome{Decision: pipeline.Deny("upstream.error", "x"), UpstreamErr: &pipeline.UpstreamError{Code: -32602, Message: injection}},
			errorJSON("-32602", "upstream error -32602", ruleData("upstream.error")), nil},
		{"reserved code without a reply", &pipeline.Outcome{Decision: pipeline.Deny("upstream.error", "x"), UpstreamErr: &pipeline.UpstreamError{Code: -32022}},
			errorJSON("-31001", "upstream error -32022", ruleData("upstream.error")), nil},
		{"code with another upstream rule", &pipeline.Outcome{Decision: pipeline.Deny("upstream.invalid_result", "invalid"), UpstreamErr: &pipeline.UpstreamError{Code: 5}},
			errorJSON("-31001", "blocked: invalid", ruleData("upstream.invalid_result")), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp, err := Response(id, traceID, c.out)
			if !errors.Is(err, c.err) || (err == nil) != (c.err == nil) {
				t.Errorf("err = %v, want %v", err, c.err)
			}
			if got := encode(t, resp); got != c.want {
				t.Errorf("response = %s\nwant       %s", got, c.want)
			}
		})
	}
}

// TestResponseFollowsRule: the audit write fails after an upstream error.
func TestResponseFollowsRule(t *testing.T) {
	for _, send := range []SendFunc{refuses(-32602, injection, ""), refuses(-32022, injection, "")} {
		a := &audit{err: errors.New("disk full")}
		cc := mustCall(t, request("tools/list", ""), legacyConn())
		out := newPipeline(t, a).Run(context.Background(), cc, NewForwarder(send))
		if out.UpstreamErr == nil {
			t.Fatal("no upstream error")
		}
		resp, err := Response(jsonrpc.IntID(7), traceID, out)
		if err != nil {
			t.Fatal(err)
		}
		if got := encode(t, resp); got != errorJSON("-31001", "blocked: audit log unavailable", ruleData("audit.unavailable")) {
			t.Errorf("response = %s", got)
		}
	}
}

func TestResponseUnencodableResult(t *testing.T) {
	const internal = `{"jsonrpc":"2.0","id":7,"error":{"code":-32603,"message":"internal error"}}`
	for _, result := range []string{`{"a":1,"a":2}`, `{"a":"\ud800"}`, `{`, ``} {
		out := &pipeline.Outcome{Decision: pipeline.Allow(), Result: json.RawMessage(result)}
		resp, err := Response(jsonrpc.IntID(7), traceID, out)
		if err == nil || encode(t, resp) != internal {
			t.Errorf("%s: %s, %v", result, encode(t, resp), err)
		}
	}
	// A result without a usable ID, and a reply that is not JSON.
	resp, err := Response(jsonrpc.ID{}, traceID, &pipeline.Outcome{Decision: pipeline.Allow(), Result: json.RawMessage(`{}`)})
	if err == nil || encode(t, resp) != strings.Replace(internal, `7`, `null`, 1) {
		t.Errorf("no ID: %s, %v", encode(t, resp), err)
	}
	resp, err = Response(jsonrpc.IntID(7), traceID, &pipeline.Outcome{Decision: pipeline.Deny("upstream.error", "x"),
		UpstreamErr: &pipeline.UpstreamError{Reply: &pipeline.Reply{Code: 1, Data: json.RawMessage(`{`)}}})
	if err == nil || encode(t, resp) != internal {
		t.Errorf("bad reply: %s, %v", encode(t, resp), err)
	}
}

func TestResponseNeverLeaksUpstreamText(t *testing.T) {
	data := `{"supported":["` + injection + `"],"requested":"` + injection + `","x":"` + fakeKey + `"}`
	for _, code := range []int{-32700, -32602, -32022, -32021, -32042, -31001, 0, 1} {
		for _, c := range []struct {
			msg  *jsonrpc.Request
			conn Conn
		}{
			{request("initialize", initParams), Conn{ID: "c"}},
			{request("tools/call", `{"name":"x"}`), legacyConn()},
			{request("tools/call", `{"name":"x",`+modernMeta+`}`), modernConn()},
			{request("server/discover", `{`+modernMeta+`}`), modernConn()},
		} {
			wantNoText(t, "answer", exchange(t, c.msg, c.conn, refuses(code, injection+fakeKey, data)), injection, fakeKey)
		}
	}
	failed := func(context.Context, *pipeline.CallContext) (*jsonrpc.Response, error) {
		return nil, errors.New(injection + fakeKey)
	}
	wantNoText(t, "answer", exchange(t, request("ping", ""), legacyConn(), failed), injection, fakeKey)
}

func TestResponseCutsReason(t *testing.T) {
	out := &pipeline.Outcome{Decision: pipeline.Deny("x", strings.Repeat("é", 1000)+"\n")}
	resp, err := Response(jsonrpc.IntID(7), traceID, out)
	if err != nil {
		t.Fatal(err)
	}
	if m := resp.Error.Message; m != "blocked: "+strings.Repeat("é", 256) {
		t.Errorf("message of %d bytes", len(m))
	}
	out.Decision.Reason = "a" + strings.Repeat("é", 1000)
	resp, _ = Response(jsonrpc.IntID(7), traceID, out)
	if m := resp.Error.Message; len(m) != len("blocked: ")+511 || !utf8.ValidString(m) {
		t.Errorf("message of %d bytes", len(m))
	}
}
