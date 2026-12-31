// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestNewProbe(t *testing.T) {
	r, err := NewProbe(jsonrpc.IntID(3), "v1")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",` +
		`"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"agentgate","version":"v1"}}}}`
	if got := encode(t, r); got != want {
		t.Errorf("probe =\n%s\nwant\n%s", got, want)
	}
}

func TestProbeResult(t *testing.T) {
	const discover = `{"supportedVersions":["2099-01-01","2026-07-28","` + injection + `","2025-11-25"],"capabilities":{},"ttlMs":1,"cacheScope":"public"}`
	fails := func(code int, data string) *jsonrpc.Response {
		e := &jsonrpc.Error{Code: code, Message: injection}
		if data != "" {
			e.Data = json.RawMessage(data)
		}
		return &jsonrpc.Response{ID: jsonrpc.IntID(1), Error: e}
	}
	result := func(raw string) *jsonrpc.Response {
		return &jsonrpc.Response{ID: jsonrpc.IntID(1), Result: json.RawMessage(raw)}
	}
	for name, c := range map[string]struct {
		resp     *jsonrpc.Response
		era      mcp.Era
		versions []string
	}{
		"discover result":      {result(discover), mcp.EraModern, []string{modern, legacy}},
		"unsupported version":  {fails(-32022, `{"supported":["2025-11-25","x"]}`), mcp.EraModern, []string{legacy}},
		"version, no list":     {fails(-32022, `{"supported":[1]}`), mcp.EraModern, nil},
		"version, no data":     {fails(-32022, ""), mcp.EraModern, nil},
		"header mismatch":      {fails(-32020, ""), mcp.EraModern, nil},
		"missing capability":   {fails(-32021, ""), mcp.EraModern, nil},
		"method not found":     {fails(-32601, ""), mcp.EraLegacy, nil},
		"not initialized":      {fails(-32002, ""), mcp.EraLegacy, nil},
		"other reserved code":  {fails(-32042, ""), mcp.EraLegacy, nil},
		"no answer":            {nil, mcp.EraAmbiguous, nil},
		"empty answer":         {&jsonrpc.Response{}, mcp.EraAmbiguous, nil},
		"other result":         {result(`{}`), mcp.EraAmbiguous, nil},
		"result of another":    {result(callResult), mcp.EraAmbiguous, nil},
		"not an object":        {result(`[]`), mcp.EraAmbiguous, nil},
		"result, case variant": {result(strings.Replace(discover, "{", `{"SupportedVersions":[],`, 1)), mcp.EraAmbiguous, nil},
	} {
		era, versions := ProbeResult(c.resp)
		if era != c.era || !slices.Equal(versions, c.versions) {
			t.Errorf("%s: %v %q, want %v %q", name, era, versions, c.era, c.versions)
		}
	}
}

func TestProgress(t *testing.T) {
	for in, want := range map[string]string{
		`{"progressToken":"a\/b","progress":0.50,"message":"` + injection + `"}`:                             `{"progressToken":"a\/b","progress":0.50}`,
		`{"progressToken":7,"progress":1,"total":2,"_meta":{"x":"` + injection + `"},"` + injection + `":1}`: `{"progressToken":7,"progress":1,"total":2}`,
	} {
		p, err := mcp.DecodeProgressParams([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		n, err := Progress(p)
		if err != nil {
			t.Fatal(err)
		}
		if got := encode(t, n); got != `{"jsonrpc":"2.0","method":"notifications/progress","params":`+want+`}` {
			t.Errorf("progress = %s", got)
		}
	}
	if n, err := Progress(mcp.ProgressParams{}); err == nil {
		t.Errorf("empty progress = %v", n)
	}
}

func TestAnswerServer(t *testing.T) {
	for method, want := range map[string]string{
		"ping":                   `"result":{}}`,
		"sampling/createMessage": `"error":{"code":-32601,"message":"method not found"}}`,
		"elicitation/create":     `"error":{"code":-32601,"message":"method not found"}}`,
		"roots/list":             `"error":{"code":-32601,"message":"method not found"}}`,
		"Ping":                   `"error":{"code":-32601,"message":"method not found"}}`,
	} {
		if got := encode(t, AnswerServer(request(method, `{"x":"`+injection+`"}`))); got != `{"jsonrpc":"2.0","id":7,`+want {
			t.Errorf("%s: %s", method, got)
		}
	}
}

func TestRefusals(t *testing.T) {
	for want, e := range map[string]*jsonrpc.Error{
		errorJSON("-31001", "blocked: too many calls are running; try again when one has ended", ruleData("gateway.too_many_calls")): Busy(traceID),
		errorJSON("-32600", "invalid request: a request with this ID is still running", ""):                                          DuplicateID(),
	} {
		resp, err := jsonrpc.NewErrorResponse(jsonrpc.IntID(7), e)
		if err != nil {
			t.Fatal(err)
		}
		if got := encode(t, resp); got != want {
			t.Errorf("got %s\nwant %s", got, want)
		}
	}
}
