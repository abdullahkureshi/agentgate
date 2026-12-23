// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// FuzzNewCall parses a message and gives it to NewCall on connections of every
// kind. Properties: no panic; exactly one of context and error; every refusal
// can be encoded; a message without a clear era is never accepted; an accepted
// version fits the era; an accepted tools/call names the tool that a strict
// decode of the body finds, and its Params hold the same call; on a route that
// skips the argument scan, the bytes for the MCP server depend only on the
// method and the accepted version.
func FuzzNewCall(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":` + initParams + `}`,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"},` + modernMeta + `}}`,
		`{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"x","arguments":{"a":[1]},` + modernMeta + `}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","task":{}}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"cursor":"c","_meta":{"io.modelcontextprotocol\/protocolVersion":"2099-01-01"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{` + modernMeta + `}}`,
		`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"x":1}}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"r","reason":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"resources/read","params":[1]}`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
	} {
		for kind := range uint8(6) {
			f.Add([]byte(s), kind)
		}
	}
	f.Fuzz(func(t *testing.T, body []byte, kind uint8) {
		parsed, err := jsonrpc.Parse(body, jsonrpc.Limits{})
		if err != nil || parsed.IsBatch() {
			return
		}
		conns := []Conn{
			{Upstream: upModern}, {ID: "c", Upstream: upUnknown}, legacyConn(), modernConn(),
			{ID: "c", Pending: true}, UnknownSessionConn(upLegacy),
		}
		conn := conns[int(kind)%len(conns)]
		cc, refusal := newCall(parsed.Message, conn)
		if (cc == nil) == (refusal == nil) {
			t.Fatalf("NewCall = %v, %v", cc, refusal)
		}
		if refusal != nil {
			if _, err := jsonrpc.NewErrorResponse(jsonrpc.IntID(1), refusal); err != nil {
				t.Fatalf("refusal cannot be encoded: %v", err)
			}
			return
		}
		checkAccepted(t, parsed.Message, conn, cc)
	})
}

func checkAccepted(t *testing.T, msg jsonrpc.Message, conn Conn, cc *pipeline.CallContext) {
	t.Helper()
	var params json.RawMessage
	switch m := msg.(type) {
	case *jsonrpc.Request:
		params = m.Params
	case *jsonrpc.Notification:
		params = m.Params
	default:
		t.Fatalf("accepted a %T", msg)
	}
	if conn.Pending {
		t.Fatal("accepted while initialize is pending")
	}

	negotiated := ""
	if conn.Era == mcp.EraLegacy {
		negotiated = conn.Version
	}
	_, era, err := mcp.ResolveProtocolVersion(cc.Method, params, negotiated)
	if err != nil {
		t.Fatalf("accepted params that do not decode: %v", err)
	}
	if era == mcp.EraAmbiguous {
		if cc.Method != mcp.NotificationCancelled || conn.Era != mcp.EraModern {
			t.Fatal("accepted a message without a clear era")
		}
		era = mcp.EraModern
	}
	if !mcp.AcceptsVersion(cc.ProtocolVersion, era) {
		t.Fatalf("version %q in era %v", cc.ProtocolVersion, era)
	}

	if cc.Method == mcp.MethodToolsCall {
		body, err := mcp.DecodeCallToolParams(params)
		if err != nil {
			t.Fatal(err)
		}
		kept, err := mcp.DecodeCallToolParams(cc.Params)
		if err != nil {
			t.Fatalf("Params do not decode: %v", err)
		}
		if cc.Tool != body.Name() || kept.Name() != cc.Tool || string(kept.Arguments()) != string(cc.Arguments) || string(body.Arguments()) != string(cc.Arguments) {
			t.Fatalf("tool %q, body %q, params %q", cc.Tool, body.Name(), kept.Name())
		}
	}

	want, short := map[string]string{
		mcp.MethodInitialize:        `{"protocolVersion":"` + cc.ProtocolVersion + `","capabilities":{},"clientInfo":{"name":"agentgate","version":"dev"}}`,
		mcp.MethodServerDiscover:    `{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + cc.ProtocolVersion + `","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"agentgate","version":"dev"}}}`,
		mcp.MethodPing:              "",
		mcp.NotificationInitialized: "",
	}[cc.Method]
	if short && string(cc.Params) != want {
		t.Fatalf("%s sends %s", cc.Method, cc.Params)
	}
	id := jsonrpc.IntID(1)
	if cc.Notification {
		id = jsonrpc.ID{}
	}
	if _, err := UpstreamRequest(id, cc); (err != nil) != (cc.Method == mcp.NotificationCancelled) {
		t.Fatalf("UpstreamRequest: %v", err)
	}
}
