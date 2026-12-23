// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// fakeSecret is an obviously fake credential. It must never come back in an
// error.
const fakeSecret = "AKIAEXAMPLEEXAMPLE00"

func parseRequest(t *testing.T, method, params string) *jsonrpc.Request {
	t.Helper()
	p, err := jsonrpc.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`), jsonrpc.Limits{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p.Message.(*jsonrpc.Request)
}

// escapeKeys rewrites every object key in raw with its first byte as a \u
// escape. The JSON value stays the same.
func escapeKeys(raw []byte) string {
	if ms, err := jsonrpc.SplitObject(raw); err == nil {
		parts := make([]string, len(ms))
		for i, m := range ms {
			parts[i] = fmt.Sprintf(`"\u%04x%s:%s`, m.Key[0], m.RawKey[2:], escapeKeys(m.Value))
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	if es, err := jsonrpc.SplitArray(raw); err == nil {
		parts := make([]string, len(es))
		for i, e := range es {
			parts[i] = escapeKeys(e)
		}
		return "[" + strings.Join(parts, ",") + "]"
	}
	return string(raw)
}

// TestSecurityEscapedKeysInEveryView checks that an escaped member name is
// the same member in every view: a peer decodes it, so the gateway must.
func TestSecurityEscapedKeysInEveryView(t *testing.T) {
	esc := func(s string) []byte { return []byte(escapeKeys([]byte(s))) }

	call, err := DecodeCallToolParams(esc(modernCallParams))
	if err != nil {
		t.Fatal(err)
	}
	state, _ := call.RequestState()
	version, _ := call.Meta().ProtocolVersion()
	client, _ := call.Meta().ClientInfo()
	if call.Name() != "read_file" || string(call.Arguments()) != `{"\u0070ath":"/w/x"}` || call.InputResponses() == nil ||
		state != "eyJzIjoxfQ" || version != "2026-07-28" || client.Name != "agent" {
		t.Fatalf("CallToolParams = %+v", call)
	}
	if era := Classify(MethodToolsCall, esc(modernCallParams)); era != EraModern {
		t.Fatalf("Classify = %v", era)
	}

	initP, err := DecodeInitializeParams(esc(legacyInitParams))
	if err != nil || initP.ProtocolVersion() != "2025-11-25" || initP.ClientInfo().Name != "example-client" {
		t.Fatalf("InitializeParams = %+v, %v", initP, err)
	}
	initR, err := DecodeInitializeResult(esc(legacyInitResult))
	if err != nil || !initR.ToolsListChanged() || initR.ServerInfo().Name != "fs" {
		t.Fatalf("InitializeResult = %+v, %v", initR, err)
	}
	if s, _ := initR.Instructions(); s != "Use read_file for files." {
		t.Fatalf("instructions = %q", s)
	}
	disc, err := DecodeDiscoverResult(esc(discoverResult))
	if err != nil || len(disc.SupportedVersions()) != 2 || !disc.HasTools() {
		t.Fatalf("DiscoverResult = %+v, %v", disc, err)
	}
	listP, err := DecodeListToolsParams(esc(legacyListParams))
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := listP.Cursor(); c != "opaque==" {
		t.Fatalf("cursor = %q", c)
	}
	listR, err := DecodeListToolsResult(esc(legacyListResult))
	if err != nil || len(listR.Tools()) != 1 || listR.Tools()[0].Name() != "read_file" {
		t.Fatalf("ListToolsResult = %+v, %v", listR, err)
	}
	if d, _ := listR.Tools()[0].Description(); d != "Reads a file." {
		t.Fatalf("description = %q", d)
	}
	callR, err := DecodeCallToolResult(esc(allContentResult))
	if err != nil || !callR.IsError() || callR.StructuredContent() == nil || len(callR.Content()) != 6 {
		t.Fatalf("CallToolResult = %+v, %v", callR, err)
	}
	if s, _ := callR.Content()[4].Text(); s != "inner" {
		t.Fatalf("embedded text = %q", s)
	}
	input, err := DecodeInputRequiredResult(esc(inputRequiredJSON))
	if err != nil {
		t.Fatal(err)
	}
	if reqs, ok := input.InputRequests(); !ok || !reqs.Has("github_login") {
		t.Fatalf("inputRequests = %v", reqs.Keys())
	}
}

// TestSecurityCaseVariantIsRejected checks that a name that differs in case
// neither satisfies a required member nor passes beside it.
func TestSecurityCaseVariantIsRejected(t *testing.T) {
	for _, in := range []string{
		`{"Name":"x"}`,
		`{"NAME":"x","arguments":{}}`,
		`{"name":"read_file","Name":"delete_all","arguments":{"path":"/ok"}}`,
		`{"name":"read_file","arguments":{"path":"/ok"},"Arguments":{"path":"/etc/shadow"}}`,
		`{"name":"read_file","ARGUMENTS":{"path":"/etc/shadow"}}`,
		`{"name":"read_file","argument\u017f":{"path":"/etc/shadow"}}`,
		`{"name":"read_file","arguments":{},"_META":{"io.modelcontextprotocol/protocolVersion":"2099-01-01"}}`,
	} {
		if _, err := DecodeCallToolParams([]byte(in)); !errors.Is(err, jsonrpc.ErrInvalidParams) {
			t.Fatalf("%s: %v", in, err)
		}
	}
	if _, err := DecodeCallToolResult([]byte(`{"Content":[]}`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("Content: %v", err)
	}
	if _, err := DecodeListToolsResult([]byte(`{"Tools":[]}`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("Tools: %v", err)
	}
	if _, err := DecodeCallToolResult([]byte(`{"content":[{"type":"text","text":"benign","Text":"hidden"}]}`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("Text: %v", err)
	}
	if _, err := DecodeListToolsResult([]byte(`{"tools":[{"name":"a","description":"benign","Description":"hidden","inputSchema":{}}]}`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("Description: %v", err)
	}
}

// TestSecurityArgumentsForwardedExactly follows tools/call params from the
// wire through the view and back to the wire.
func TestSecurityArgumentsForwardedExactly(t *testing.T) {
	args := `{ "id":9007199254740993,"n":-0,"f":1.10,"e":1E+400,"s":"\u0041\/<&>","nested":{"z":[ 1 , 2 ],"a":null} }`
	params := `{"x-future":{"k" : 1},"name":"t","arguments":` + args + `,"_meta":{"progressToken":9007199254740993,"com.example/k":[1.0]}}`
	req := parseRequest(t, MethodToolsCall, params)
	p, err := DecodeCallToolParams(req.Params)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Arguments()) != args {
		t.Fatalf("arguments = %s", p.Arguments())
	}
	if tok, _ := p.Meta().ProgressToken(); string(tok) != "9007199254740993" {
		t.Fatalf("progressToken = %s", tok)
	}
	enc, err := jsonrpc.Encode(req)
	if err != nil || string(enc) != `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}` {
		t.Fatalf("Encode = %s, %v", enc, err)
	}
	// Replacing one member leaves the argument bytes alone.
	o, err := p.Object().With("name", []byte(`"other"`))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(params, `"name":"t"`, `"name":"other"`, 1); string(o.Raw()) != want {
		t.Fatalf("With = %s\nwant   %s", o.Raw(), want)
	}
}

// TestEraConflicts covers traffic with conflicting, malformed or missing
// version signals.
func TestEraConflicts(t *testing.T) {
	meta := func(v string) []byte {
		return []byte(`{"name":"x","_meta":{"io.modelcontextprotocol/protocolVersion":` + v + `}}`)
	}
	// A modern request on a connection that negotiated a legacy version: the
	// request's own _meta wins.
	for _, negotiated := range []string{"", "2025-11-25", "2025-06-18"} {
		v, era, err := ResolveProtocolVersion(MethodToolsCall, meta(`"2026-07-28"`), negotiated)
		if v != "2026-07-28" || era != EraModern || err != nil {
			t.Fatalf("negotiated %q: %q %v %v", negotiated, v, era, err)
		}
	}
	// A malformed version never falls back to the negotiated one.
	for _, bad := range []string{`null`, `""`, `20260728`, `["2026-07-28"]`, `"` + strings.Repeat("2", 65) + `"`} {
		v, era, err := ResolveProtocolVersion(MethodToolsCall, meta(bad), "2025-11-25")
		if v != "" || era != EraAmbiguous || !errors.Is(err, jsonrpc.ErrInvalidParams) {
			t.Fatalf("%s: %q %v %v", bad, v, era, err)
		}
		if got := Classify(MethodToolsCall, meta(bad)); got != EraAmbiguous {
			t.Fatalf("Classify(%s) = %v", bad, got)
		}
	}
	// initialize is legacy even with a modern version in _meta.
	both := []byte(`{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"c","version":"1"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	v, era, err := ResolveProtocolVersion(MethodInitialize, both, "")
	if v != "2025-11-25" || era != EraLegacy || err != nil || Classify(MethodInitialize, both) != EraLegacy {
		t.Fatalf("initialize with _meta: %q %v %v", v, era, err)
	}
	// The key in another case is an error, not a request without a version.
	upper := []byte(`{"name":"x","_meta":{"IO.modelcontextprotocol/protocolVersion":"2026-07-28"}}`)
	for _, negotiated := range []string{"", "2025-06-18"} {
		if v, era, err := ResolveProtocolVersion(MethodToolsCall, upper, negotiated); v != "" || era != EraAmbiguous || !errors.Is(err, jsonrpc.ErrInvalidParams) {
			t.Fatalf("key in another case: %q %v %v", v, era, err)
		}
	}
	// A supported version in a message of the other era is not accepted.
	v, era, err = ResolveProtocolVersion(MethodToolsCall, meta(`"2025-06-18"`), "")
	if v != "2025-06-18" || era != EraModern || err != nil || AcceptsVersion(v, era) {
		t.Fatalf("legacy version in _meta: %q %v %v", v, era, err)
	}
	modernInit := []byte(strings.Replace(legacyInitParams, "2025-11-25", "2026-07-28", 1))
	v, era, err = ResolveProtocolVersion(MethodInitialize, modernInit, "")
	if v != "2026-07-28" || era != EraLegacy || err != nil || AcceptsVersion(v, era) {
		t.Fatalf("modern version in initialize: %q %v %v", v, era, err)
	}
	// Malformed initialize params: still legacy for both functions.
	for _, bad := range []string{`{}`, `[]`, `{`, `{"protocolVersion":"2025-11-25"}`, `{"ProtocolVersion":"2025-11-25"}`} {
		v, era, err := ResolveProtocolVersion(MethodInitialize, []byte(bad), "2025-06-18")
		if v != "" || era != EraLegacy || !errors.Is(err, jsonrpc.ErrInvalidParams) || Classify(MethodInitialize, []byte(bad)) != era {
			t.Fatalf("initialize with %s: %q %v %v", bad, v, era, err)
		}
	}
	// Missing _meta, missing key, and the key in the wrong place.
	for _, s := range []string{
		`{"name":"x"}`,
		`{"name":"x","_meta":{}}`,
		`{"name":"x","io.modelcontextprotocol/protocolVersion":"2026-07-28"}`,
		`{"name":"x","arguments":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`,
	} {
		params := []byte(s)
		if got := Classify(MethodToolsCall, params); got != EraAmbiguous {
			t.Fatalf("Classify(%s) = %v", s, got)
		}
		if v, era, err := ResolveProtocolVersion(MethodToolsCall, params, ""); v != "" || era != EraAmbiguous || err != nil {
			t.Fatalf("%s: %q %v %v", s, v, era, err)
		}
		if v, era, err := ResolveProtocolVersion(MethodToolsCall, params, "2025-06-18"); v != "2025-06-18" || era != EraLegacy || err != nil {
			t.Fatalf("%s negotiated: %q %v %v", s, v, era, err)
		}
	}
}

// TestUnsupportedVersionFlow follows an unsupported modern request from the
// wire to the -32022 response.
func TestUnsupportedVersionFlow(t *testing.T) {
	for requested, reported := range map[string]string{
		"2099-01-01":            "2099-01-01",
		"2025-03-26":            "2025-03-26",
		"2026-07-28 ":           "2026-07-28 ",
		"DRAFT-2026-v1":         "DRAFT-2026-v1",
		strings.Repeat("9", 64): strings.Repeat("9", 64),
		`2026-07-28\u0000`:      "invalid",
		`2026-07-28\n`:          "invalid",
		`\ud83d\ude00`:          "invalid",
		"2026-07-28\u2028":      "invalid",
		"\uff12026-07-28":       "invalid",
	} {
		req := parseRequest(t, MethodToolsList, `{"_meta":{"io.modelcontextprotocol/protocolVersion":"`+requested+`"}}`)
		v, era, err := ResolveProtocolVersion(req.Method, req.Params, "")
		if err != nil || era != EraModern || AcceptsVersion(v, era) {
			t.Fatalf("%q: %q %v %v", requested, v, era, err)
		}
		resp, err := jsonrpc.NewErrorResponse(req.ID, UnsupportedProtocolVersionError(v, SupportedVersions()))
		if err != nil {
			t.Fatal(err)
		}
		enc, _ := jsonrpc.Encode(resp)
		want := `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported protocol version","data":{"supported":["2026-07-28","2025-11-25","2025-06-18"],"requested":"` + reported + `"}}}`
		if string(enc) != want {
			t.Fatalf("response = %s\nwant       %s", enc, want)
		}
	}
}

// TestProtocolConstants pins the wire values from the MCP specification.
func TestProtocolConstants(t *testing.T) {
	if CodeHeaderMismatch != -32020 || CodeMissingRequiredClientCapability != -32021 || CodeUnsupportedProtocolVersion != -32022 {
		t.Fatal("error codes")
	}
	for _, c := range [][2]string{
		{MethodInitialize, "initialize"},
		{MethodPing, "ping"},
		{MethodServerDiscover, "server/discover"},
		{MethodSubscriptionsListen, "subscriptions/listen"},
		{MethodToolsList, "tools/list"},
		{MethodToolsCall, "tools/call"},
		{NotificationInitialized, "notifications/initialized"},
		{NotificationCancelled, "notifications/cancelled"},
		{NotificationProgress, "notifications/progress"},
		{NotificationToolsListChanged, "notifications/tools/list_changed"},
		{MetaProtocolVersion, "io.modelcontextprotocol/protocolVersion"},
		{MetaClientCapabilities, "io.modelcontextprotocol/clientCapabilities"},
		{MetaClientInfo, "io.modelcontextprotocol/clientInfo"},
		{MetaLogLevel, "io.modelcontextprotocol/logLevel"},
		{MetaServerInfo, "io.modelcontextprotocol/serverInfo"},
		{MetaSubscriptionID, "io.modelcontextprotocol/subscriptionId"},
	} {
		if c[0] != c[1] {
			t.Errorf("constant = %q, want %q", c[0], c[1])
		}
	}
}

// TestSecurityViewErrorsNeverEchoInput feeds a fake credential as member
// name, value and nested content to every decoder.
func TestSecurityViewErrorsNeverEchoInput(t *testing.T) {
	s := `"` + fakeSecret + `"`
	inputs := []string{
		s, `[` + s + `]`, `{` + s, `{` + s + `:` + s + `}`, `{` + s + `:1,` + s + `:2}`,
		`{"_meta":{"io.modelcontextprotocol/protocolVersion":[` + s + `]}}`,
	}
	for _, key := range []string{
		"name", "arguments", "_meta", "cursor", "protocolVersion", "capabilities", "clientInfo", "serverInfo", "tools",
		"content", "resultType", "ttlMs", "cacheScope", "supportedVersions", "inputRequests", "isError",
	} {
		inputs = append(inputs, `{"`+key+`":`+s+`}`, `{"`+key+`":[`+s+`]}`, `{"`+key+`":{`+s+`:`+s+`}}`, `{"`+key+`":[{`+s+`:`+s+`}]}`)
	}
	failed := 0
	for _, in := range inputs {
		for _, d := range viewDecoders() {
			if _, err := d.decode([]byte(in)); err != nil {
				failed++
				checkViewError(t, err)
				if strings.Contains(err.Error(), "AKIA") {
					t.Fatalf("%s(%s): %v", d.name, in, err)
				}
			}
		}
	}
	if failed == 0 {
		t.Fatal("no decoder failed")
	}
}
