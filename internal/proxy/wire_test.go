// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// wire is the smallest transport: bytes from the client in, bytes for the
// client out, and an MCP server that is a function from bytes to bytes.
type wire struct {
	conn   Conn
	stages []pipeline.Interceptor
	server func(request []byte) []byte

	sent      []string // what the MCP server got
	inspected []string // what the last stage before forwarding saw
	scanned   []string // what the last stage before the client saw
	recorded  []pipeline.Outcome
}

const gatewayID = 9001 // the gateway's own ID for the MCP server

// roundTrip returns nil when the client gets nothing.
func (w *wire) roundTrip(t *testing.T, raw string) []byte {
	t.Helper()
	parsed, err := jsonrpc.Parse([]byte(raw), jsonrpc.Limits{})
	if err != nil {
		var rej *jsonrpc.Rejection
		if !errors.As(err, &rej) {
			t.Fatalf("Parse: %T", err)
		}
		return []byte(encode(t, rej.Response()))
	}
	if parsed.IsBatch() {
		return []byte(encode(t, jsonrpc.RejectBatch()))
	}
	req, isRequest := parsed.Message.(*jsonrpc.Request)
	cc, refusal := newCall(parsed.Message, w.conn)
	if refusal != nil {
		if !isRequest {
			return nil
		}
		resp, err := jsonrpc.NewErrorResponse(req.ID, refusal)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(encode(t, resp))
	}

	look := func(into *[]string) func(*pipeline.CallContext) (pipeline.Decision, error) {
		return func(cc *pipeline.CallContext) (pipeline.Decision, error) {
			*into = append(*into, string(cc.Payload()))
			return pipeline.Allow(), nil
		}
	}
	stages := append(append([]pipeline.Interceptor{}, w.stages...),
		stage{"look.request", pipeline.StageForward, look(&w.inspected)},
		stage{"look.result", pipeline.StageScanResult, look(&w.scanned)})
	a := &audit{}
	out := newPipeline(t, a, stages...).Run(context.Background(), cc, NewForwarder(w.send))
	w.recorded = append(w.recorded, a.last(t))
	if !isRequest {
		return nil
	}
	resp, err := Response(req.ID, traceID, out)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(encode(t, resp))
}

func (w *wire) send(_ context.Context, cc *pipeline.CallContext) (*jsonrpc.Response, error) {
	var msg jsonrpc.Message
	var err error
	switch {
	case cc.Method == "notifications/cancelled":
		msg, err = UpstreamCancel(jsonrpc.IntID(gatewayID))
	case cc.Notification:
		msg, err = UpstreamRequest(jsonrpc.ID{}, cc)
	default:
		msg, err = UpstreamRequest(jsonrpc.IntID(gatewayID), cc)
	}
	if err != nil {
		return nil, err
	}
	b, err := jsonrpc.Encode(msg)
	if err != nil {
		return nil, err
	}
	w.sent = append(w.sent, string(b))
	if cc.Notification {
		return nil, nil
	}
	answer, err := jsonrpc.Parse(w.server(b), jsonrpc.Limits{})
	if err != nil {
		return nil, err
	}
	resp, ok := answer.Message.(*jsonrpc.Response)
	if !ok {
		return nil, errors.New("not a response")
	}
	return resp, nil
}

// serverResult answers every request with a result.
func serverResult(result string) func([]byte) []byte {
	return func([]byte) []byte {
		return fmt.Appendf(nil, `{"jsonrpc":"2.0","id":%d,"result":%s}`, gatewayID, result)
	}
}

func toolCall(id, params string) string {
	return `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":` + params + `}`
}

func sentCall(method, params string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"%s","params":%s}`, gatewayID, method, params)
}

func (w *wire) wantSent(t *testing.T, want ...string) {
	t.Helper()
	if len(w.sent) != len(want) || (len(want) > 0 && !reflect.DeepEqual(w.sent, want)) {
		t.Errorf("MCP server got %q\nwant           %q", w.sent, want)
	}
}

func TestWireAllow(t *testing.T) {
	const discoverResult = `{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}},"ttlMs":1,"cacheScope":"public"}`
	for _, c := range []struct {
		name, raw, result string
		conn              Conn
		sent, answer      string // bodies; the envelope is added below
	}{
		{"legacy call", toolCall(`"a\/b"`, `{ "name" : "read_file", "arguments":{"path":"/x\u0041","n":1.50} }`), `{ "content":[ ],"n":1.0}`, legacyConn(),
			sentCall("tools/call", `{ "name" : "read_file", "arguments":{"path":"/x\u0041","n":1.50} }`), `{ "content":[ ],"n":1.0}`},
		{"modern call", toolCall(`"a\/b"`, `{"name":"read_file",`+modernMeta+`}`), callResult, modernConn(),
			sentCall("tools/call", `{"name":"read_file",`+modernMeta+`}`), callResult},
		{"line breaks", toolCall(`"a\/b"`, "{\r\n\"name\":\"x\",\n\"arguments\":{\"t\":\"a\\nb\"}}"), "{\n\"content\":[]\r\n}", legacyConn(),
			sentCall("tools/call", `{  "name":"x", "arguments":{"t":"a\nb"}}`), `{ "content":[]  }`},
		{"initialize", `{"jsonrpc":"2.0","id":"a\/b","method":"initialize","params":` + initParams + `}`, initResult, Conn{ID: "c"},
			sentCall("initialize", `{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"agentgate","version":"dev"}}`), initResult},
		{"server/discover", `{"jsonrpc":"2.0","id":"a\/b","method":"server/discover","params":{` + modernMeta + `}}`, discoverResult, Conn{Upstream: upModern},
			sentCall("server/discover", `{`+strings.TrimSuffix(modernMeta, "}")+`,"io.modelcontextprotocol/clientInfo":{"name":"agentgate","version":"dev"}}}`),
			`{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":1,"cacheScope":"private"}`},
		{"ping", `{"jsonrpc":"2.0","id":"a\/b","method":"ping","params":{"x":"` + injection + `"}}`, `{"x":"` + injection + `"}`, legacyConn(),
			`{"jsonrpc":"2.0","id":9001,"method":"ping"}`, `{}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &wire{conn: c.conn, server: serverResult(c.result)}
			got := string(w.roundTrip(t, c.raw))
			w.wantSent(t, c.sent)
			// The client gets its own ID back, as it wrote it.
			if want := `{"jsonrpc":"2.0","id":"a\/b","result":` + c.answer + `}`; got != want {
				t.Errorf("client got %s\nwant       %s", got, want)
			}
			if !w.recorded[0].Allowed() {
				t.Errorf("recorded %v", w.recorded)
			}
		})
	}
}

func TestWireDeny(t *testing.T) {
	policy := stage{"policy", pipeline.StagePolicy, func(cc *pipeline.CallContext) (pipeline.Decision, error) {
		if cc.Tool == "delete_all" {
			// A careless reason: line breaks and bytes that are not UTF-8.
			return pipeline.Deny("tools.unlisted", "tool \"not\"\nallowed \xff"), nil
		}
		return pipeline.Allow(), nil
	}}
	for name, c := range map[string]struct {
		conn Conn
		rest string
	}{"legacy": {legacyConn(), ""}, "modern": {modernConn(), "," + modernMeta}} {
		t.Run(name, func(t *testing.T) {
			w := &wire{conn: c.conn, stages: []pipeline.Interceptor{policy}, server: serverResult(callResult)}
			// The name is escaped; policy sees the decoded one.
			got := w.roundTrip(t, toolCall("7", `{"name":"delete\u005fall"`+c.rest+`}`))
			w.wantSent(t)
			var answer struct {
				ID    int
				Error struct {
					Code    int
					Message string
					Data    map[string]string
				}
				Result json.RawMessage
			}
			if err := json.Unmarshal(got, &answer); err != nil {
				t.Fatal(err)
			}
			if answer.ID != 7 || answer.Error.Code != CodeBlocked || !strings.HasPrefix(answer.Error.Message, "blocked: tool \"not\"\nallowed ") ||
				answer.Error.Data["rule"] != "tools.unlisted" || answer.Result != nil || bytes.ContainsAny(got, "\r\n") {
				t.Errorf("client got %s", got)
			}
			if len(w.recorded) != 1 || w.recorded[0].Allowed() {
				t.Errorf("recorded %v", w.recorded)
			}
		})
	}
}

// maskKey is a redactor that masks the fake key wherever it is.
func maskKey(name string, at pipeline.Stage) stage {
	return stage{name, at, func(cc *pipeline.CallContext) (pipeline.Decision, error) {
		if !bytes.Contains(cc.Payload(), []byte(fakeKey)) {
			return pipeline.Allow(), nil
		}
		return pipeline.Redact(bytes.ReplaceAll(cc.Payload(), []byte(fakeKey), []byte("[REDACTED:key]")), "secrets.key", "masked"), nil
	}}
}

func TestWireRedact(t *testing.T) {
	for name, c := range map[string]struct {
		conn Conn
		rest string
	}{"legacy": {legacyConn(), ""}, "modern": {modernConn(), "," + modernMeta}} {
		t.Run(name, func(t *testing.T) {
			w := &wire{conn: c.conn, server: serverResult(`{"content":[{"type":"text","text":"key ` + fakeKey + `"}]}`),
				stages: []pipeline.Interceptor{maskKey("mask.request", pipeline.StageScanArguments), maskKey("mask.result", pipeline.StageScanResult)}}
			got := string(w.roundTrip(t, toolCall("7", `{"name":"x","arguments":{"k":"`+fakeKey+`"},"extra":"`+fakeKey+`"`+c.rest+`}`)))
			w.wantSent(t, sentCall("tools/call", `{"name":"x","arguments":{"k":"[REDACTED:key]"},"extra":"[REDACTED:key]"`+c.rest+`}`))
			if want := `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"key [REDACTED:key]"}]}}`; got != want {
				t.Errorf("client got %s\nwant       %s", got, want)
			}
			if w.recorded[0].Decision.Verdict != pipeline.VerdictRedact {
				t.Errorf("recorded %v", w.recorded)
			}
		})
	}
}

func TestWireNotification(t *testing.T) {
	for _, c := range []struct {
		name, method, params string
		conn                 Conn
		sent                 string
		recorded             bool
	}{
		{"initialized", "notifications/initialized", `{"x":"` + injection + `"}`, legacyConn(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`, true},
		{"cancelled", "notifications/cancelled", `{"requestId":"client","reason":"` + injection + `"}`, legacyConn(),
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9001}}`, true},
		{"modern cancelled", "notifications/cancelled", `{"requestId":"client"}`, modernConn(),
			`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9001}}`, true},
		{"tool call", "tools/call", `{"name":"delete_all"}`, legacyConn(), "", true},
		{"modern tool call", "tools/call", `{"name":"delete_all",` + modernMeta + `}`, modernConn(), "", true},
		{"tool list", "tools/list", `{}`, legacyConn(), "", true},
		{"unknown", "notifications/progress", `{"message":"` + injection + `"}`, legacyConn(), "", true},
		{"no era", "tools/call", `{"name":"delete_all"}`, Conn{ID: "c"}, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &wire{conn: c.conn, server: serverResult(callResult)}
			if got := w.roundTrip(t, `{"jsonrpc":"2.0","method":"`+c.method+`","params":`+c.params+`}`); got != nil {
				t.Errorf("client got %s", got)
			}
			if c.sent == "" {
				w.wantSent(t)
			} else {
				w.wantSent(t, c.sent)
			}
			if (len(w.recorded) == 1) != c.recorded {
				t.Errorf("recorded %v", w.recorded)
			}
		})
	}
}

// TestWireHostileServer: whatever the MCP server sends, the client gets one
// valid answer to its own request without a word of the server's text, and the
// call is recorded as denied.
func TestWireHostileServer(t *testing.T) {
	deep := strings.Repeat(`[`, 5000) + strings.Repeat(`]`, 5000)
	raw := func(s string) func([]byte) []byte { return func([]byte) []byte { return []byte(s) } }
	text := `{"type":"text","text":"` + injection + `"}`
	servers := map[string]func([]byte) []byte{
		"nothing":              raw(""),
		"text":                 raw(injection),
		"truncated":            raw(`{"jsonrpc":"2.0","id":9001,"result":{"content":[` + text),
		"two messages":         raw(`{"jsonrpc":"2.0","id":9001,"result":{"content":[]}}` + "\n" + `{"jsonrpc":"2.0","id":7,"result":{"content":[` + text + `]}}`),
		"batch":                raw(`[{"jsonrpc":"2.0","id":9001,"result":{"content":[` + text + `]}}]`),
		"request":              raw(`{"jsonrpc":"2.0","id":9001,"method":"sampling/createMessage","params":{"x":"` + injection + `"}}`),
		"echo":                 func(b []byte) []byte { return b },
		"result and error":     raw(`{"jsonrpc":"2.0","id":9001,"result":{"content":[` + text + `]},"error":{"code":1,"message":"` + injection + `"}}`),
		"no version":           raw(`{"id":9001,"result":{"content":[` + text + `]}}`),
		"null result":          serverResult(`null`),
		"string result":        serverResult(`"` + injection + `"`),
		"array result":         serverResult(`[` + text + `]`),
		"no content":           serverResult(`{"x":"` + injection + `"}`),
		"duplicate content":    serverResult(`{"content":[],"content":[` + text + `]}`),
		"escaped duplicate":    serverResult(`{"content":[],"\u0063ontent":[` + text + `]}`),
		"case variant":         serverResult(`{"content":[],"Content":[` + text + `]}`),
		"case variant of text": serverResult(`{"content":[{"type":"text","text":"","Text":"` + injection + `"}]}`),
		"content of numbers":   serverResult(`{"content":[1]}`),
		"input_required":       serverResult(`{"resultType":"input_required","requestState":"` + injection + `"}`),
		"input and content":    serverResult(`{"content":[` + text + `],"inputRequests":{}}`),
		"unpaired surrogate":   serverResult(`{"content":[{"type":"text","text":"\ud800"}]}`),
		"invalid UTF-8":        serverResult("{\"content\":[{\"type\":\"text\",\"text\":\"\xff\"}]}"),
		"deep":                 serverResult(`{"content":[],"x":` + deep + `}`),
		"error":                raw(`{"jsonrpc":"2.0","id":9001,"error":{"code":-32000,"message":"` + injection + `","data":{"x":"` + injection + `"}}}`),
		"reserved error":       raw(`{"jsonrpc":"2.0","id":9001,"error":{"code":-32042,"message":"` + injection + `","data":{"elicitations":[{"url":"` + injection + `"}]}}}`),
		"blocked error":        raw(`{"jsonrpc":"2.0","id":9001,"error":{"code":-31001,"message":"` + injection + `"}}`),
		"error with an ID":     raw(`{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"` + injection + `"}}`),
		"huge error code":      raw(`{"jsonrpc":"2.0","id":9001,"error":{"code":99999999999999999999,"message":"` + injection + `"}}`),
	}
	for name, server := range servers {
		for era, c := range map[string]struct {
			conn Conn
			rest string
		}{"legacy": {legacyConn(), ""}, "modern": {modernConn(), "," + modernMeta}} {
			t.Run(name+" "+era, func(t *testing.T) {
				w := &wire{conn: c.conn, server: server}
				got := w.roundTrip(t, toolCall(`"mine"`, `{"name":"read_file"`+c.rest+`}`))
				parsed, err := jsonrpc.Parse(got, jsonrpc.Limits{})
				if err != nil {
					t.Fatalf("client got %s: %v", got, err)
				}
				resp, ok := parsed.Message.(*jsonrpc.Response)
				if !ok || resp.ID != jsonrpc.StringID("mine") || resp.Error == nil || resp.Error.Data == nil {
					t.Fatalf("client got %s", got)
				}
				wantNoText(t, "answer", string(got), injection, "9001", "sampling", "elicitations")
				if len(w.sent) != 1 {
					t.Errorf("sent %d times", len(w.sent))
				}
				if len(w.recorded) != 1 || w.recorded[0].Allowed() || w.recorded[0].UpstreamErr == nil {
					t.Errorf("recorded %v", w.recorded)
				}
				if len(w.scanned) != 0 {
					t.Errorf("stage 6 ran on %q", w.scanned)
				}
			})
		}
	}
}

// randomJSON writes a random object with random white space, number forms and
// escapes, all of which must survive.
func randomJSON(rng *rand.Rand, depth int) string {
	pick := func(s ...string) string { return s[rng.Intn(len(s))] }
	ws := func() string { return pick("", "", "", " ", "\t", "\n", "\r\n", "  ") }
	str := func() string {
		var b strings.Builder
		for range rng.Intn(5) {
			b.WriteString(pick("a", "é", "\u200b", `\n`, `\u0000`, `\"`, `\/`, `\u003c`, "<", "\u2028", `\ud83d\ude00`, "😀", injection))
		}
		return `"` + b.String() + `"`
	}
	var value func(d int) string
	value = func(d int) string {
		n := 8
		if d == 0 {
			n = 6
		}
		switch rng.Intn(n) {
		case 0:
			return pick("0", "-0", "1.0", "1e2", "1E+2", "123456789012345678901234567890", "0.10")
		case 1:
			return pick("true", "false", "null")
		case 6:
			s := "[" + ws()
			for i := range rng.Intn(3) {
				if i > 0 {
					s += ws() + "," + ws()
				}
				s += value(d - 1)
			}
			return s + ws() + "]"
		case 7:
			s := "{" + ws()
			for i := range rng.Intn(4) {
				if i > 0 {
					s += "," + ws()
				}
				s += fmt.Sprintf(`"k%d%s`, i, str()[1:]) + ws() + ":" + ws() + value(d-1)
			}
			return s + ws() + "}"
		default:
			return str()
		}
	}
	return "{" + ws() + `"v"` + ws() + ":" + value(depth) + ws() + "}"
}

// TestWireBytesInspectedAreBytesSent: for random calls, what the last stage saw
// is what the MCP server or the client gets. Only a raw line break between two
// tokens becomes a space, because one message is one line on stdio.
func TestWireBytesInspectedAreBytesSent(t *testing.T) {
	oneLine := strings.NewReplacer("\n", " ", "\r", " ")
	const workers, calls = 8, 250
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			rng := rand.New(rand.NewSource(int64(worker)))
			for n := range calls {
				modernEra := rng.Intn(2) == 0
				conn, meta := legacyConn(), `"_meta":`+randomJSON(rng, 1)
				if modernEra {
					conn, meta = modernConn(), modernMeta
				}
				params := `{"name":"read_file","arguments":` + randomJSON(rng, 4) + `,"extra":` + randomJSON(rng, 2) + "," + meta + "}"
				result := `{"content":[{"type":"text","text":"x"}],"structuredContent":` + randomJSON(rng, 4) + `}`
				w := &wire{conn: conn, server: serverResult(result)}
				if rng.Intn(2) == 0 {
					masked := `{"name":"read_file","arguments":` + randomJSON(rng, 2) + "," + meta + "}"
					w.stages = append(w.stages, stage{"mask", pipeline.StageScanArguments, func(*pipeline.CallContext) (pipeline.Decision, error) {
						return pipeline.Redact(json.RawMessage(masked), "r", "x"), nil
					}})
					params = masked
				}
				got := string(w.roundTrip(t, toolCall("7", params)))
				if len(w.inspected) != 1 || len(w.scanned) != 1 || len(w.sent) != 1 {
					t.Errorf("worker %d, call %d: %d, %d, %d for %s\nclient got %s", worker, n, len(w.inspected), len(w.scanned), len(w.sent), params, got)
					return
				}
				if w.inspected[0] != params || w.sent[0] != sentCall("tools/call", oneLine.Replace(params)) {
					t.Errorf("worker %d, call %d:\nwanted    %q\ninspected %q\nsent      %q", worker, n, params, w.inspected[0], w.sent[0])
				}
				if w.scanned[0] != result || got != `{"jsonrpc":"2.0","id":7,"result":`+oneLine.Replace(result)+`}` {
					t.Errorf("worker %d, call %d:\nwanted  %q\nscanned %q\nclient  %q", worker, n, result, w.scanned[0], got)
				}
			}
		})
	}
	wg.Wait()
}

// TestWireRefusesBeforeThePipeline: hostile client bytes that never become a
// call reach neither the MCP server nor the audit trail.
func TestWireRefusesBeforeThePipeline(t *testing.T) {
	for name, c := range map[string]struct {
		raw  string
		code int
	}{
		"batch":              {`[` + toolCall("7", `{"name":"x"}`) + `]`, -32600},
		"duplicate name":     {toolCall("7", `{"name":"read_file","name":"delete_all"}`), -32700},
		"escaped duplicate":  {toolCall("7", `{"name":"read_file","n\u0061me":"delete_all"}`), -32700},
		"case variant":       {toolCall("7", `{"name":"read_file","NAME":"delete_all"}`), -32602},
		"two messages":       {toolCall("7", `{"name":"x"}`) + "\n" + toolCall("8", `{"name":"y"}`), -32700},
		"null ID":            {toolCall("null", `{"name":"x"}`), -32600},
		"array params":       {toolCall("7", `["x"]`), -32602},
		"response":           {`{"jsonrpc":"2.0","id":7,"result":{}}`, 0},
		"modern in a legacy": {toolCall("7", `{"name":"x",`+modernMeta+`}`), -32600},
	} {
		t.Run(name, func(t *testing.T) {
			w := &wire{conn: legacyConn(), server: serverResult(callResult)}
			got := w.roundTrip(t, c.raw)
			w.wantSent(t)
			if len(w.recorded) != 0 {
				t.Errorf("recorded %v", w.recorded)
			}
			if c.code == 0 {
				if got != nil {
					t.Errorf("client got %s", got)
				}
				return
			}
			if want := fmt.Sprintf(`"error":{"code":%d,`, c.code); !strings.Contains(string(got), want) {
				t.Errorf("client got %s, want code %d", got, c.code)
			}
		})
	}
}
