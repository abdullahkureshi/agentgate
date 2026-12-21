// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Hand-written fixtures. Members are written without whitespace between
// them, so MarshalJSON of an unmodified view equals the input byte for byte;
// whitespace inside values is kept on purpose.
const (
	legacyInitParams = `{"protocolVersion":"2025-11-25","capabilities":{"roots":{"listChanged":true}},"clientInfo":{"name":"example-client","title":"Example","version":"1.0.0","icons":[{"src":"https://example.test/i.png"}]},"_meta":{"x":1}}`
	legacyInitResult = `{"protocolVersion":"2025-06-18","capabilities":{"tools":{"listChanged":true},"logging":{}},"serverInfo":{"name":"fs","version":"0.1.0","websiteUrl":"https://example.test","description":"files"},"instructions":"Use read_file for files."}`

	modernMeta       = `{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{"elicitation":{}},"io.modelcontextprotocol/clientInfo":{"name":"agent","version":"2.0"},"io.modelcontextprotocol/logLevel":"info","traceparent":"00-abc-def-01","tracestate":"k=v","baggage":"b=1","progressToken":7,"io.modelcontextprotocol/subscriptionId":"s-1","com.example/custom":{"a":[1]}}`
	modernDiscoverRP = `{"_meta":` + modernMeta + `}`
	discoverResult   = `{"resultType":"complete","supportedVersions":["2026-07-28","2025-11-25"],"capabilities":{"tools":{"listChanged":false},"extensions":{"io.modelcontextprotocol/tasks":{}}},"instructions":"hi","ttlMs":60000,"cacheScope":"public","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"srv","version":"3"}}}`

	legacyListParams  = `{"cursor":"opaque=="}`
	legacyListResult  = `{"tools":[{"name":"read_file","title":"Read","description":"Reads a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}},"annotations":{"title":"Read file","readOnlyHint":true,"destructiveHint":false}}],"nextCursor":"page2"}`
	modernListResult  = `{"resultType":"complete","tools":[{"name":"write_file","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"ok":{"type":"boolean"}}},"icons":[{"src":"https://example.test/w.png","sizes":["48x48"]}],"execution":{"taskSupport":"optional"},"_meta":{"com.example/k":"v"}}],"ttlMs":1500.5,"cacheScope":"private","x-unknown":{"keep":[1, 2]},"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"srv","version":"3"}}}`
	legacyCallParams  = `{"name":"read_file","arguments":{ "path" : "/w/x" }}`
	modernCallParams  = `{"name":"read_file","arguments":{"path":"/w/x"},"_meta":` + modernMeta + `,"inputResponses":{"github_login":{"action":"accept","content":{"name":"octo"}}},"requestState":"eyJzIjoxfQ","task":{"ttl":1000}}`
	allContentResult  = `{"content":[{"type":"text","text":"hello","annotations":{"audience":["user"],"priority":0.5}},{"type":"image","data":"aGk=","mimeType":"image/png"},{"type":"audio","data":"aGk=","mimeType":"audio/wav"},{"type":"resource_link","uri":"file:///w/x","name":"x","title":"The X","description":"about x","mimeType":"text/plain"},{"type":"resource","resource":{"uri":"file:///w/y","mimeType":"text/plain","text":"inner"}},{"type":"resource","resource":{"uri":"file:///w/z","blob":"AAE="}}],"structuredContent":{"ok":true},"isError":true}`
	inputRequiredJSON = `{"resultType":"input_required","inputRequests":{"github_login":{"method":"elicitation/create","params":{"mode":"form","message":"Please provide your GitHub username"}}},"requestState":"abc"}`
)

// assertByteExact checks that Raw() is the input and MarshalJSON of the
// unmodified object writes every member back unchanged.
func assertByteExact(t *testing.T, obj Object, raw []byte, input string) {
	t.Helper()
	if string(raw) != input {
		t.Fatalf("Raw() = %s\nwant %s", raw, input)
	}
	out, err := obj.MarshalJSON()
	if err != nil || string(out) != input {
		t.Fatalf("MarshalJSON = %s, %v\nwant %s", out, err, input)
	}
}

func TestVersions(t *testing.T) {
	// A version is accepted in its own era only, and never when ambiguous.
	accepted := map[string]Era{"2026-07-28": EraModern, "2025-11-25": EraLegacy, "2025-06-18": EraLegacy}
	for _, v := range []string{"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05", "2099-01-01", ""} {
		for _, era := range []Era{EraAmbiguous, EraLegacy, EraModern, Era(99)} {
			want, ok := accepted[v]
			if got := AcceptsVersion(v, era); got != (ok && era == want) {
				t.Fatalf("AcceptsVersion(%q, %v) = %v", v, era, got)
			}
		}
	}
	if LatestVersion() != "2026-07-28" {
		t.Fatalf("LatestVersion = %s", LatestVersion())
	}
	if got := SupportedVersions(); !reflect.DeepEqual(got, []string{"2026-07-28", "2025-11-25", "2025-06-18"}) {
		t.Fatalf("SupportedVersions = %v", got)
	}
	vs := Versions()
	if len(vs) != 5 {
		t.Fatalf("Versions = %v", vs)
	}
	for _, v := range vs {
		if BatchAllowed(v.Version) {
			t.Fatalf("BatchAllowed(%s)", v.Version)
		}
	}
	if BatchAllowed("2099-01-01") {
		t.Fatal("BatchAllowed(unknown)")
	}
	vs[0].Version = "changed"
	if Versions()[0].Version != "2026-07-28" {
		t.Fatal("Versions returned the table itself")
	}
	if EraOf("2026-07-28") != EraModern || EraOf("2025-06-18") != EraLegacy || EraOf("2024-11-05") != EraLegacy || EraOf("x") != EraAmbiguous {
		t.Fatal("EraOf")
	}
	if EraModern.String() != "modern" || EraLegacy.String() != "legacy" || EraAmbiguous.String() != "ambiguous" {
		t.Fatal("Era.String")
	}
}

func TestUnsupportedProtocolVersionError(t *testing.T) {
	e := UnsupportedProtocolVersionError("1900-01-01")
	if e.Code != -32022 || e.Message != "unsupported protocol version" {
		t.Fatalf("error = %+v", e)
	}
	want := `{"supported":["2026-07-28","2025-11-25","2025-06-18"],"requested":"1900-01-01"}`
	if string(e.Data) != want {
		t.Fatalf("data = %s", e.Data)
	}
	resp, err := jsonrpc.NewErrorResponse(jsonrpc.IntID(1), e)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := jsonrpc.Encode(resp)
	if string(b) != `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"unsupported protocol version","data":`+want+`}}` {
		t.Fatalf("encoded = %s", b)
	}
	l := LegacyUnsupportedProtocolVersionError("2024-11-05")
	if l.Code != jsonrpc.CodeInvalidParams || !strings.Contains(string(l.Data), `"requested":"2024-11-05"`) {
		t.Fatalf("legacy = %+v %s", l, l.Data)
	}
	if !strings.Contains(string(UnsupportedProtocolVersionError(strings.Repeat("9", 100)).Data), `"requested":"`+strings.Repeat("9", 64)+`"`) {
		t.Fatal("not capped at 64 bytes")
	}
	for _, bad := range []string{"a\nb", "caf\xc3\xa9", "\x7f", "x\x00"} {
		if !strings.Contains(string(UnsupportedProtocolVersionError(bad).Data), `"requested":"invalid"`) {
			t.Fatalf("%q not replaced", bad)
		}
	}
	if err := jsonrpc.Valid(UnsupportedProtocolVersionError(`"\`).Data, 0); err != nil {
		t.Fatalf("quotes not escaped: %v", err)
	}
}

func TestObject(t *testing.T) {
	in := []byte(`{"b":1,"a":{"x" : [1, 2]},"c\/d":"v"}`)
	o, err := ParseObject(in)
	if err != nil {
		t.Fatal(err)
	}
	if o.Len() != 3 || !reflect.DeepEqual(o.Keys(), []string{"b", "a", "c/d"}) || !o.Has("c/d") || o.Has("B") {
		t.Fatalf("object = %v", o.Keys())
	}
	if v, _ := o.Get("a"); string(v) != `{"x" : [1, 2]}` {
		t.Fatalf("Get = %s", v)
	}
	if out, _ := o.MarshalJSON(); string(out) != string(in) {
		t.Fatalf("MarshalJSON = %s", out)
	}
	// With replaces one member, keeps the rest byte-exact, leaves o alone.
	o2, err := o.With("a", []byte(` "redacted" `))
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := o2.MarshalJSON(); string(out) != `{"b":1,"a":"redacted","c\/d":"v"}` {
		t.Fatalf("With replace = %s", out)
	}
	if string(o2.Raw()) != `{"b":1,"a":"redacted","c\/d":"v"}` {
		t.Fatalf("Raw after With = %s", o2.Raw())
	}
	if string(o.Raw()) != string(in) {
		t.Fatal("With modified the receiver")
	}
	o3, _ := o.With("new\"key", []byte(`[true]`))
	if out, _ := o3.MarshalJSON(); string(out) != `{"b":1,"a":{"x" : [1, 2]},"c\/d":"v","new\"key":[true]}` {
		t.Fatalf("With append = %s", out)
	}
	if _, err := o.With("k", []byte(`{"a":1,"a":2}`)); !errors.Is(err, ErrInvalidMember) {
		t.Fatalf("With invalid = %v", err)
	}
	// Encoded, the invalid byte would become U+FFFD and duplicate that key.
	fffd, _ := ParseObject([]byte(`{"\ufffd":1}`))
	if o, err := fffd.With("\xff", []byte(`2`)); !errors.Is(err, ErrInvalidMember) {
		t.Fatalf("With a key that is not UTF-8 = %s, %v", o.Raw(), err)
	}
	// The input buffer may be reused by the caller after parsing.
	for i := range in {
		in[i] = 'Z'
	}
	if v, _ := o.Get("b"); string(v) != "1" {
		t.Fatal("Object aliases the caller's buffer")
	}
	var zero Object
	if out, _ := zero.MarshalJSON(); string(out) != "{}" || zero.Len() != 0 || string(zero.Raw()) != "{}" {
		t.Fatal("zero Object")
	}
	if _, err := ParseObject([]byte(`[1]`)); !errors.Is(err, jsonrpc.ErrNotObject) {
		t.Fatalf("array: %v", err)
	}
	if _, err := ParseObject([]byte(`{`)); !errors.Is(err, jsonrpc.ErrParse) {
		t.Fatalf("invalid: %v", err)
	}
}

func TestInitialize(t *testing.T) {
	p, err := DecodeInitializeParams([]byte(legacyInitParams))
	if err != nil {
		t.Fatal(err)
	}
	ci := p.ClientInfo()
	if p.ProtocolVersion() != "2025-11-25" || ci.Name != "example-client" || ci.Title != "Example" || ci.Version != "1.0.0" ||
		!ci.Object().Has("icons") || !p.Capabilities().Has("roots") || !p.Meta().Present() || !p.Object().Has("_meta") {
		t.Fatalf("params = %+v", p)
	}
	assertByteExact(t, p.Object(), p.Raw(), legacyInitParams)

	r, err := DecodeInitializeResult([]byte(legacyInitResult))
	if err != nil {
		t.Fatal(err)
	}
	si := r.ServerInfo()
	if r.ProtocolVersion() != "2025-06-18" || si.Name != "fs" || si.WebsiteURL != "https://example.test" || si.Description != "files" ||
		!r.HasTools() || !r.ToolsListChanged() || r.ResultType() != ResultComplete || !r.Capabilities().Has("logging") || r.Meta().Present() {
		t.Fatalf("result = %+v", r)
	}
	if s, ok := r.Instructions(); !ok || s != "Use read_file for files." {
		t.Fatal("instructions")
	}
	assertByteExact(t, r.Object(), r.Raw(), legacyInitResult)

	r, err = DecodeInitializeResult([]byte(`{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`))
	if err != nil || r.HasTools() || r.ToolsListChanged() {
		t.Fatalf("no tools: %+v %v", r, err)
	}
	if _, ok := r.Instructions(); ok {
		t.Fatal("instructions present")
	}
}

func TestDiscover(t *testing.T) {
	p, err := DecodeDiscoverParams([]byte(modernDiscoverRP))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := p.Meta().ProtocolVersion(); v != "2026-07-28" {
		t.Fatalf("meta = %+v", p.Meta())
	}
	assertByteExact(t, p.Object(), p.Raw(), modernDiscoverRP)
	if _, err := DecodeDiscoverParams(nil); err != nil {
		t.Fatalf("absent params: %v", err)
	}

	r, err := DecodeDiscoverResult([]byte(discoverResult))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r.SupportedVersions(), []string{"2026-07-28", "2025-11-25"}) || !r.HasTools() || r.ToolsListChanged() ||
		r.ResultType() != ResultComplete || !r.Capabilities().Has("extensions") {
		t.Fatalf("result = %+v", r)
	}
	if ttl, ok := r.TTLMs(); !ok || ttl != 60000 {
		t.Fatalf("ttl = %d", ttl)
	}
	if s, ok := r.CacheScope(); !ok || s != CachePublic {
		t.Fatalf("scope = %s", s)
	}
	if s, ok := r.Instructions(); !ok || s != "hi" {
		t.Fatal("instructions")
	}
	if si, ok := r.Meta().ServerInfo(); !ok || si.Name != "srv" || si.Version != "3" {
		t.Fatalf("serverInfo = %+v", si)
	}
	assertByteExact(t, r.Object(), r.Raw(), discoverResult)
}

func TestListTools(t *testing.T) {
	p, err := DecodeListToolsParams([]byte(legacyListParams))
	if err != nil {
		t.Fatal(err)
	}
	if c, ok := p.Cursor(); !ok || c != "opaque==" {
		t.Fatal("cursor")
	}
	assertByteExact(t, p.Object(), p.Raw(), legacyListParams)
	p, err = DecodeListToolsParams(nil)
	if err != nil || p.Object().Len() != 0 || p.Meta().Present() {
		t.Fatalf("absent params: %v", err)
	}
	if _, ok := p.Cursor(); ok {
		t.Fatal("cursor present")
	}

	// Legacy fixture: no resultType, ttlMs or cacheScope.
	r, err := DecodeListToolsResult([]byte(legacyListResult))
	if err != nil {
		t.Fatal(err)
	}
	tools := r.Tools()
	if len(tools) != 1 || r.ResultType() != ResultComplete {
		t.Fatalf("tools = %+v", tools)
	}
	tl := tools[0]
	if tl.Name() != "read_file" || string(tl.InputSchema()) != `{"type":"object","properties":{"path":{"type":"string"}}}` || tl.OutputSchema() != nil {
		t.Fatalf("tool = %+v", tl)
	}
	if s, ok := tl.Title(); !ok || s != "Read" {
		t.Fatal("title")
	}
	if s, ok := tl.Description(); !ok || s != "Reads a file." {
		t.Fatal("description")
	}
	a := tl.Annotations()
	if a == nil || a.Title != "Read file" || !a.HasTitle || a.ReadOnlyHint == nil || !*a.ReadOnlyHint ||
		a.DestructiveHint == nil || *a.DestructiveHint || a.IdempotentHint != nil || a.OpenWorldHint != nil || a.Object().Len() != 3 {
		t.Fatalf("annotations = %+v", a)
	}
	if c, ok := r.NextCursor(); !ok || c != "page2" {
		t.Fatal("nextCursor")
	}
	if _, ok := r.TTLMs(); ok {
		t.Fatal("legacy ttl present")
	}
	if _, ok := r.CacheScope(); ok {
		t.Fatal("legacy scope present")
	}
	assertByteExact(t, r.Object(), r.Raw(), legacyListResult)

	// Modern fixture (unknown members and the cache fields).
	r, err = DecodeListToolsResult([]byte(modernListResult))
	if err != nil {
		t.Fatal(err)
	}
	tl = r.Tools()[0]
	if !reflect.DeepEqual(tl.Object().Keys(), []string{"name", "inputSchema", "outputSchema", "icons", "execution", "_meta"}) ||
		tl.Annotations() != nil || string(tl.OutputSchema()) != `{"type":"object","properties":{"ok":{"type":"boolean"}}}` {
		t.Fatalf("tool keys = %v", tl.Object().Keys())
	}
	if v, _ := tl.Object().Get("icons"); string(v) != `[{"src":"https://example.test/w.png","sizes":["48x48"]}]` {
		t.Fatalf("icons = %s", v)
	}
	if v, _ := tl.Object().Get("execution"); string(v) != `{"taskSupport":"optional"}` {
		t.Fatalf("execution = %s", v)
	}
	if v, _ := tl.Meta().Object().Get("com.example/k"); string(v) != `"v"` {
		t.Fatalf("tool _meta = %s", v)
	}
	if string(tl.Raw()) != `{"name":"write_file","inputSchema":{"type":"object"},"outputSchema":{"type":"object","properties":{"ok":{"type":"boolean"}}},"icons":[{"src":"https://example.test/w.png","sizes":["48x48"]}],"execution":{"taskSupport":"optional"},"_meta":{"com.example/k":"v"}}` {
		t.Fatalf("tool raw = %s", tl.Raw())
	}
	if v, _ := r.Object().Get("x-unknown"); string(v) != `{"keep":[1, 2]}` {
		t.Fatalf("unknown member = %s", v)
	}
	if ttl, _ := r.TTLMs(); ttl != 1500 {
		t.Fatalf("ttl = %d", ttl)
	}
	if s, _ := r.CacheScope(); s != CachePrivate {
		t.Fatal("scope")
	}
	if si, ok := r.Meta().ServerInfo(); !ok || si.Name != "srv" {
		t.Fatal("serverInfo")
	}
	assertByteExact(t, r.Object(), r.Raw(), modernListResult)

	// With on a tool list result keeps the rest.
	filtered, err := r.Object().With("tools", []byte(`[]`))
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := filtered.MarshalJSON(); !strings.Contains(string(out), `"tools":[]`) || !strings.Contains(string(out), `"x-unknown":{"keep":[1, 2]}`) {
		t.Fatalf("filtered = %s", out)
	}

	r, err = DecodeListToolsResult([]byte(`{"tools":[],"ttlMs":1e400,"cacheScope":"public"}`))
	if err != nil {
		t.Fatal(err)
	}
	if ttl, _ := r.TTLMs(); ttl != 1<<63-1 {
		t.Fatalf("huge ttl = %d", ttl)
	}
}

func TestCallToolParams(t *testing.T) {
	// V2: arguments byte-exact.
	p, err := DecodeCallToolParams([]byte(legacyCallParams))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "read_file" || string(p.Arguments()) != `{ "path" : "/w/x" }` || !p.HasArguments() || p.InputResponses() != nil || p.Meta().Present() {
		t.Fatalf("params = %+v", p)
	}
	if _, ok := p.RequestState(); ok {
		t.Fatal("requestState present")
	}
	assertByteExact(t, p.Object(), p.Raw(), legacyCallParams)

	p, err = DecodeCallToolParams([]byte(`{"name":"ping_tool"}`))
	if err != nil || p.HasArguments() || p.Arguments() != nil {
		t.Fatalf("no arguments: %+v %v", p, err)
	}

	// Modern fixture: _meta, MRTR retry members and an unknown task member.
	p, err = DecodeCallToolParams([]byte(modernCallParams))
	if err != nil {
		t.Fatal(err)
	}
	if string(p.InputResponses()) != `{"github_login":{"action":"accept","content":{"name":"octo"}}}` {
		t.Fatalf("inputResponses = %s", p.InputResponses())
	}
	if s, ok := p.RequestState(); !ok || s != "eyJzIjoxfQ" {
		t.Fatal("requestState")
	}
	if v, _ := p.Object().Get("task"); string(v) != `{"ttl":1000}` {
		t.Fatalf("task = %s", v)
	}
	assertByteExact(t, p.Object(), p.Raw(), modernCallParams)
	assertModernMeta(t, p.Meta())
}

func assertModernMeta(t *testing.T, m Meta) {
	t.Helper()
	if v, ok := m.ProtocolVersion(); !ok || v != "2026-07-28" {
		t.Fatal("protocolVersion")
	}
	if c, ok := m.ClientCapabilities(); !ok || !c.Has("elicitation") {
		t.Fatal("clientCapabilities")
	}
	if ci, ok := m.ClientInfo(); !ok || ci.Name != "agent" || ci.Version != "2.0" {
		t.Fatal("clientInfo")
	}
	if v, ok := m.LogLevel(); !ok || v != "info" {
		t.Fatal("logLevel")
	}
	if v, ok := m.Traceparent(); !ok || v != "00-abc-def-01" {
		t.Fatal("traceparent")
	}
	if v, ok := m.Tracestate(); !ok || v != "k=v" {
		t.Fatal("tracestate")
	}
	if v, ok := m.Baggage(); !ok || v != "b=1" {
		t.Fatal("baggage")
	}
	if v, ok := m.ProgressToken(); !ok || string(v) != "7" {
		t.Fatal("progressToken")
	}
	if v, ok := m.SubscriptionID(); !ok || string(v) != `"s-1"` {
		t.Fatal("subscriptionId")
	}
	if _, ok := m.ServerInfo(); ok {
		t.Fatal("serverInfo on a request")
	}
	if v, _ := m.Object().Get("com.example/custom"); string(v) != `{"a":[1]}` {
		t.Fatalf("custom key = %s", v)
	}
}

func TestRequestMeta(t *testing.T) {
	m, err := DecodeRequestMeta([]byte(modernDiscoverRP))
	if err != nil {
		t.Fatal(err)
	}
	assertModernMeta(t, m)
	m, err = DecodeRequestMeta(nil)
	if err != nil || m.Present() {
		t.Fatalf("absent: %+v %v", m, err)
	}
	if _, ok := m.ProtocolVersion(); ok {
		t.Fatal("absent protocolVersion present")
	}
	m, err = DecodeRequestMeta([]byte(`{"_meta":{}}`))
	if err != nil || !m.Present() {
		t.Fatalf("empty _meta: %v", err)
	}
	for _, bad := range []string{
		`{"_meta":[]}`,
		`{"_meta":{"io.modelcontextprotocol/protocolVersion":1}}`,
		`{"_meta":{"io.modelcontextprotocol/protocolVersion":""}}`,
		`{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + strings.Repeat("x", 65) + `"}}`,
		`{"_meta":{"io.modelcontextprotocol/clientCapabilities":true}}`,
		`{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"a"}}}`,
		`{"_meta":{"io.modelcontextprotocol/serverInfo":{"version":"1"}}}`,
		`{"_meta":{"io.modelcontextprotocol/logLevel":3}}`,
		`{"_meta":{"traceparent":null}}`,
		`[]`,
	} {
		if _, err := DecodeRequestMeta([]byte(bad)); !errors.Is(err, jsonrpc.ErrInvalidParams) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

// TestMetaTokens checks the type of progressToken and subscriptionId: a
// string or an integer, by the same rules as a message ID.
func TestMetaTokens(t *testing.T) {
	for _, key := range []string{MetaProgressToken, MetaSubscriptionID} {
		get := func(m Meta) ([]byte, bool) {
			if key == MetaProgressToken {
				return m.ProgressToken()
			}
			return m.SubscriptionID()
		}
		for _, v := range []string{`"s"`, `""`, `"\u0031"`, `0`, `7`, `-7`, `9007199254740993`} {
			m, err := DecodeRequestMeta([]byte(`{"_meta":{"` + key + `": ` + v + ` }}`))
			if got, ok := get(m); err != nil || !ok || string(got) != v {
				t.Fatalf("%s %s = %s, %v", key, v, got, err)
			}
		}
		for _, v := range []string{`null`, `true`, `{"a":1}`, `[1]`, `1.5`, `1e3`, `1.0`, `-0`, strings.Repeat("9", 21)} {
			m, err := DecodeRequestMeta([]byte(`{"_meta":{"` + key + `":` + v + `}}`))
			if _, ok := get(m); ok || !errors.Is(err, jsonrpc.ErrInvalidParams) {
				t.Fatalf("%s %s: %v", key, v, err)
			}
		}
		m, err := DecodeRequestMeta([]byte(`{"_meta":{}}`))
		if _, ok := get(m); ok || err != nil {
			t.Fatalf("absent %s: %v", key, err)
		}
	}
}

// TestUnsupportedVersionNeverOffersTheRefusedOne covers a supported version
// in a message of the other era: offering it again would make a client that
// picks a version from the list retry without end.
func TestUnsupportedVersionNeverOffersTheRefusedOne(t *testing.T) {
	const all = `["2026-07-28","2025-11-25","2025-06-18"]`
	const modern, legacy = `["2026-07-28"]`, `["2025-11-25","2025-06-18"]`
	for _, c := range []struct {
		refuse    func(string) *jsonrpc.Error
		requested string
		supported string
	}{
		{UnsupportedProtocolVersionError, "2025-06-18", modern},
		{UnsupportedProtocolVersionError, "2025-11-25", modern},
		{UnsupportedProtocolVersionError, "2025-03-26", all},
		{UnsupportedProtocolVersionError, "2099-01-01", all},
		{LegacyUnsupportedProtocolVersionError, "2026-07-28", legacy},
		{LegacyUnsupportedProtocolVersionError, "2024-11-05", all},
		{LegacyUnsupportedProtocolVersionError, "\n", all},
	} {
		requested := c.requested
		if requested == "\n" {
			requested = "invalid"
		}
		want := `{"supported":` + c.supported + `,"requested":"` + requested + `"}`
		if got := string(c.refuse(c.requested).Data); got != want {
			t.Errorf("refusing %q: data = %s\nwant %s", c.requested, got, want)
		}
	}
}

func TestClassifyAndResolve(t *testing.T) {
	cases := []struct {
		method, params, negotiated string
		era                        Era
		version                    string
	}{
		{MethodInitialize, legacyInitParams, "", EraLegacy, "2025-11-25"},
		{MethodInitialize, legacyInitParams, "2025-06-18", EraLegacy, "2025-11-25"},
		{MethodToolsCall, modernCallParams, "", EraModern, "2026-07-28"},
		{MethodToolsCall, modernCallParams, "2025-06-18", EraModern, "2026-07-28"},
		{MethodServerDiscover, modernDiscoverRP, "", EraModern, "2026-07-28"},
		{MethodToolsCall, legacyCallParams, "2025-06-18", EraLegacy, "2025-06-18"},
		{MethodToolsList, "", "", EraAmbiguous, ""},
		{MethodToolsList, `{"_meta":{"progressToken":1}}`, "", EraAmbiguous, ""},
	}
	for _, c := range cases {
		var params []byte
		if c.params != "" {
			params = []byte(c.params)
		}
		v, era, err := ResolveProtocolVersion(c.method, params, c.negotiated)
		if err != nil || v != c.version || era != c.era {
			t.Fatalf("Resolve(%s, %.40s, %q) = %q %v %v", c.method, c.params, c.negotiated, v, era, err)
		}
	}
	if Classify(MethodInitialize, nil) != EraLegacy || Classify(MethodToolsCall, []byte(modernCallParams)) != EraModern ||
		Classify(MethodToolsCall, []byte(legacyCallParams)) != EraAmbiguous || Classify(MethodToolsList, nil) != EraAmbiguous ||
		Classify(NotificationProgress, []byte(`{"_meta":{"io.modelcontextprotocol/protocolVersion":5}}`)) != EraAmbiguous ||
		Classify(MethodToolsList, []byte(`{"x":"io.modelcontextprotocol/protocolVersion"}`)) != EraAmbiguous {
		t.Fatal("Classify")
	}
	// An escaped key is the same key: both functions must see it.
	escaped := []byte(`{"_meta":{"io.modelcontextprotocol\/protocolVersion":"2026-07-28"}}`)
	if era := Classify(MethodToolsCall, escaped); era != EraModern {
		t.Fatalf("Classify(escaped key) = %v", era)
	}
	if v, era, err := ResolveProtocolVersion(MethodToolsCall, escaped, "2025-06-18"); err != nil || v != "2026-07-28" || era != EraModern {
		t.Fatalf("Resolve(escaped key) = %q %v %v", v, era, err)
	}
	if _, _, err := ResolveProtocolVersion(MethodToolsList, []byte(`{"_meta":1}`), ""); err == nil {
		t.Fatal("bad _meta resolved")
	}
	if _, _, err := ResolveProtocolVersion(MethodInitialize, []byte(`{}`), ""); err == nil {
		t.Fatal("bad initialize resolved")
	}
}

func TestCallToolResult(t *testing.T) {
	// C1: every content type plus structuredContent and isError.
	r, err := DecodeCallToolResult([]byte(allContentResult))
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsError() || string(r.StructuredContent()) != `{"ok":true}` || r.ResultType() != ResultComplete || r.Meta().Present() {
		t.Fatalf("result = %+v", r)
	}
	c := r.Content()
	if len(c) != 6 {
		t.Fatalf("content = %d", len(c))
	}
	if s, ok := c[0].Text(); c[0].Type() != ContentText || !ok || s != "hello" || string(c[0].Annotations()) != `{"audience":["user"],"priority":0.5}` {
		t.Fatalf("text = %+v", c[0])
	}
	if c[1].Type() != ContentImage || c[1].Data() != "aGk=" || c[1].MimeType() != "image/png" || c[1].Annotations() != nil {
		t.Fatalf("image = %+v", c[1])
	}
	if c[2].Type() != ContentAudio || c[2].MimeType() != "audio/wav" {
		t.Fatalf("audio = %+v", c[2])
	}
	if c[3].Type() != ContentResourceLink || c[3].URI() != "file:///w/x" || c[3].Name() != "x" || c[3].MimeType() != "text/plain" {
		t.Fatalf("resource_link = %+v", c[3])
	}
	if s, ok := c[3].Title(); !ok || s != "The X" {
		t.Fatalf("link title = %q", s)
	}
	if s, ok := c[3].Description(); !ok || s != "about x" {
		t.Fatalf("link description = %q", s)
	}
	if _, ok := c[0].Title(); ok {
		t.Fatal("title on a text block")
	}
	if s, ok := c[4].Text(); c[4].Type() != ContentResource || !ok || s != "inner" || c[4].URI() != "file:///w/y" || !c[4].Resource().Has("uri") {
		t.Fatalf("resource text = %+v", c[4])
	}
	if b, ok := c[5].Blob(); !ok || b != "AAE=" || c[5].TypeName() != "resource" {
		t.Fatalf("resource blob = %+v", c[5])
	}
	for _, b := range c {
		if _, err := ParseObject(b.Raw()); err != nil || b.Object().Len() == 0 {
			t.Fatalf("block raw = %s", b.Raw())
		}
	}
	assertByteExact(t, r.Object(), r.Raw(), allContentResult)

	// C2: an unknown type is kept, not an error.
	r, err = DecodeCallToolResult([]byte(`{"content":[{"type":"video","x":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if b := r.Content()[0]; b.Type() != ContentUnknown || b.TypeName() != "video" || string(b.Raw()) != `{"type":"video","x":1}` {
		t.Fatalf("unknown block = %+v", b)
	}
	if r.IsError() || r.StructuredContent() != nil {
		t.Fatal("defaults")
	}

	// structuredContent may be any JSON value (2026-07-28).
	for _, v := range []string{`[1]`, `"s"`, `3`, `null`, `true`} {
		r, err := DecodeCallToolResult([]byte(`{"content":[],"structuredContent":` + v + `,"resultType":"complete"}`))
		if err != nil || string(r.StructuredContent()) != v {
			t.Fatalf("structuredContent %s: %v", v, err)
		}
	}
	rt, err := PeekResultType([]byte(inputRequiredJSON))
	if err != nil || rt != ResultInputRequired {
		t.Fatalf("PeekResultType = %s %v", rt, err)
	}
	if rt, _ := PeekResultType([]byte(allContentResult)); rt != ResultComplete {
		t.Fatal("PeekResultType default")
	}
	// MCP: a value the receiver does not recognise is invalid.
	if rt, err := PeekResultType([]byte(`{"resultType":"future_kind"}`)); rt != "" || !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("PeekResultType unknown value = %q, %v", rt, err)
	}
	if _, err := PeekResultType([]byte(`{"resultType":1}`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatal("PeekResultType bad type")
	}
	if _, err := PeekResultType([]byte(`[]`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatal("PeekResultType array")
	}
}

func TestInputRequiredResult(t *testing.T) {
	r, err := DecodeInputRequiredResult([]byte(inputRequiredJSON))
	if err != nil {
		t.Fatal(err)
	}
	reqs, ok := r.InputRequests()
	if !ok || !reflect.DeepEqual(reqs.Keys(), []string{"github_login"}) {
		t.Fatalf("inputRequests = %+v", reqs)
	}
	if v, _ := reqs.Get("github_login"); !strings.Contains(string(v), "Please provide your GitHub username") {
		t.Fatalf("request = %s", v)
	}
	if s, ok := r.RequestState(); !ok || s != "abc" {
		t.Fatal("requestState")
	}
	assertByteExact(t, r.Object(), r.Raw(), inputRequiredJSON)
	if r.Meta().Present() {
		t.Fatal("meta")
	}
	r, err = DecodeInputRequiredResult([]byte(`{"resultType":"input_required","requestState":"only"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.InputRequests(); ok {
		t.Fatal("inputRequests present")
	}
}

// invalidCase is a decoder input that must fail with the given message.
type invalidCase struct {
	name   string
	decode func([]byte) error
	input  string
	msg    string
}

func decodeErr[T any](f func([]byte) (T, error)) func([]byte) error {
	return func(b []byte) error {
		_, err := f(b)
		return err
	}
}

func invalidCases() []invalidCase {
	call := decodeErr(DecodeCallToolParams)
	list := decodeErr(DecodeListToolsParams)
	initP := decodeErr(DecodeInitializeParams)
	initR := decodeErr(DecodeInitializeResult)
	listR := decodeErr(DecodeListToolsResult)
	callR := decodeErr(DecodeCallToolResult)
	discR := decodeErr(DecodeDiscoverResult)
	inR := decodeErr(DecodeInputRequiredResult)
	return []invalidCase{
		{"P1", call, `{}`, `invalid params: "name" must be a non-empty string`},
		{"P1/empty-name", call, `{"name":""}`, `invalid params: "name" must be a non-empty string`},
		{"P2", call, `{"name":7}`, `invalid params: "name" must be a non-empty string`},
		{"P3/array", call, `{"name":"x","arguments":[1]}`, `invalid params: "arguments" must be an object`},
		{"P3/null", call, `{"name":"x","arguments":null}`, `invalid params: "arguments" must be an object`},
		{"P4", call, `[]`, `invalid params: params must be an object`},
		{"call/requestState", call, `{"name":"x","requestState":1}`, `invalid params: "requestState" must be a string`},
		{"call/inputResponses", call, `{"name":"x","inputResponses":null}`, `invalid params: "inputResponses" must be an object`},
		{"call/meta", call, `{"name":"x","_meta":"m"}`, `invalid params: "_meta" must be an object`},
		{"P5", list, `{"cursor":5}`, `invalid params: "cursor" must be a string`},
		{"list/garbage", list, `{`, `invalid params: params must be an object`},
		{"P6", initP, `{"capabilities":{},"clientInfo":{"name":"a","version":"1"}}`, `invalid params: "protocolVersion" must be a non-empty string of at most 64 bytes`},
		{"P7", initP, `{"protocolVersion":"` + strings.Repeat("v", 65) + `","capabilities":{},"clientInfo":{"name":"a","version":"1"}}`, `invalid params: "protocolVersion" must be a non-empty string of at most 64 bytes`},
		{"init/capabilities", initP, `{"protocolVersion":"v","capabilities":[],"clientInfo":{"name":"a","version":"1"}}`, `invalid params: "capabilities" must be an object`},
		{"init/no-capabilities", initP, `{"protocolVersion":"v","clientInfo":{"name":"a","version":"1"}}`, `invalid params: "capabilities" must be an object`},
		{"init/clientInfo", initP, `{"protocolVersion":"v","capabilities":{}}`, `invalid params: "clientInfo" must be an object`},
		{"init/clientInfo.version", initP, `{"protocolVersion":"v","capabilities":{},"clientInfo":{"name":"a"}}`, `invalid params: "clientInfo.version" must be a string`},
		{"init/clientInfo.title", initP, `{"protocolVersion":"v","capabilities":{},"clientInfo":{"name":"a","version":"1","title":2}}`, `invalid params: "clientInfo.title" must be a string`},
		{"discover/params", decodeErr(DecodeDiscoverParams), `{"_meta":{"io.modelcontextprotocol/clientInfo":[]}}`, `invalid params: "_meta.io.modelcontextprotocol/clientInfo" must be an object`},
		{"discover/not-object", decodeErr(DecodeDiscoverParams), `"x"`, `invalid params: params must be an object`},

		{"initR/serverInfo", initR, `{"protocolVersion":"v","capabilities":{}}`, `invalid result: "serverInfo" must be an object`},
		{"initR/tools", initR, `{"protocolVersion":"v","capabilities":{"tools":true},"serverInfo":{"name":"s","version":"1"}}`, `invalid result: "capabilities.tools" must be an object`},
		{"initR/listChanged", initR, `{"protocolVersion":"v","capabilities":{"tools":{"listChanged":"yes"}},"serverInfo":{"name":"s","version":"1"}}`, `invalid result: "capabilities.tools.listChanged" must be a boolean`},
		{"initR/instructions", initR, `{"protocolVersion":"v","capabilities":{},"serverInfo":{"name":"s","version":"1"},"instructions":{}}`, `invalid result: "instructions" must be a string`},
		{"initR/resultType", initR, `{"resultType":"input_required","protocolVersion":"v","capabilities":{},"serverInfo":{"name":"s","version":"1"}}`, `invalid result: "resultType" must be "complete"`},
		{"initR/absent", initR, ``, `invalid result: result must be an object`},
		{"P8", listR, `{"tools":[{"name":"x"}]}`, `invalid result: "tools[0].inputSchema" must be an object`},
		{"list/tools-missing", listR, `{}`, `invalid result: "tools" must be an array`},
		{"list/tools-object", listR, `{"tools":{}}`, `invalid result: "tools" must be an array`},
		{"list/tool-not-object", listR, `{"tools":[{"name":"a","inputSchema":{}},3]}`, `invalid result: "tools[1]" must be an object`},
		{"list/tool-name", listR, `{"tools":[{"name":"","inputSchema":{}}]}`, `invalid result: "tools[0].name" must be a non-empty string`},
		{"list/outputSchema", listR, `{"tools":[{"name":"a","inputSchema":{},"outputSchema":true}]}`, `invalid result: "tools[0].outputSchema" must be an object`},
		{"list/annotations", listR, `{"tools":[{"name":"a","inputSchema":{},"annotations":[]}]}`, `invalid result: "tools[0].annotations" must be an object`},
		{"list/hint", listR, `{"tools":[{"name":"a","inputSchema":{},"annotations":{"readOnlyHint":1}}]}`, `invalid result: "tools[0].annotations.readOnlyHint" must be a boolean`},
		{"list/nextCursor", listR, `{"tools":[],"nextCursor":1}`, `invalid result: "nextCursor" must be a string`},
		{"list/ttl-negative", listR, `{"tools":[],"ttlMs":-1}`, `invalid result: "ttlMs" must be a non-negative number`},
		{"list/ttl-string", listR, `{"tools":[],"ttlMs":"1"}`, `invalid result: "ttlMs" must be a non-negative number`},
		{"list/cacheScope", listR, `{"tools":[],"cacheScope":"shared"}`, `invalid result: "cacheScope" must be "public" or "private"`},
		{"list/cacheScope-type", listR, `{"tools":[],"cacheScope":1}`, `invalid result: "cacheScope" must be "public" or "private"`},
		{"P9/content-string", callR, `{"content":"x"}`, `invalid result: "content" must be an array`},
		{"P9/isError", callR, `{"content":[],"isError":"yes"}`, `invalid result: "isError" must be a boolean`},
		{"call/no-content", callR, `{"task":{"taskId":"t"}}`, `invalid result: "content" must be an array`},
		{"call/input-required", callR, inputRequiredJSON, `invalid result: "resultType" must be "complete"`},
		{"call/block-not-object", callR, `{"content":[1]}`, `invalid result: "content[0]" must be an object`},
		{"call/block-type", callR, `{"content":[{"text":"x"}]}`, `invalid result: "content[0].type" must be a string`},
		{"call/text", callR, `{"content":[{"type":"text"}]}`, `invalid result: "content[0].text" must be a string`},
		{"call/image", callR, `{"content":[{"type":"text","text":"a"},{"type":"image","data":"x"}]}`, `invalid result: "content[1].mimeType" must be a string`},
		{"call/audio", callR, `{"content":[{"type":"audio","mimeType":"audio/wav"}]}`, `invalid result: "content[0].data" must be a string`},
		{"call/link", callR, `{"content":[{"type":"resource_link","uri":"u"}]}`, `invalid result: "content[0].name" must be a string`},
		{"call/resource", callR, `{"content":[{"type":"resource"}]}`, `invalid result: "content[0].resource" must be an object`},
		{"call/resource-uri", callR, `{"content":[{"type":"resource","resource":{"text":"t"}}]}`, `invalid result: "content[0].resource.uri" must be a string`},
		{"call/resource-both", callR, `{"content":[{"type":"resource","resource":{"uri":"u","text":"t","blob":"b"}}]}`, `invalid result: "content[0].resource.text" must be exactly one of "text" or "blob"`},
		{"call/resource-neither", callR, `{"content":[{"type":"resource","resource":{"uri":"u"}}]}`, `invalid result: "content[0].resource.text" must be exactly one of "text" or "blob"`},
		{"call/annotations", callR, `{"content":[{"type":"video","annotations":1}]}`, `invalid result: "content[0].annotations" must be an object`},
		{"call/meta-serverInfo", callR, `{"content":[],"_meta":{"io.modelcontextprotocol/serverInfo":{"name":"s"}}}`, `invalid result: "_meta.io.modelcontextprotocol/serverInfo.version" must be a string`},
		{"discover/versions", discR, `{"supportedVersions":["a",1],"capabilities":{},"ttlMs":0,"cacheScope":"public"}`, `invalid result: "supportedVersions" must be an array of strings`},
		{"discover/no-versions", discR, `{"capabilities":{},"ttlMs":0,"cacheScope":"public"}`, `invalid result: "supportedVersions" must be an array`},
		{"discover/no-ttl", discR, `{"supportedVersions":[],"capabilities":{},"cacheScope":"public"}`, `invalid result: "ttlMs" must be a non-negative number`},
		{"discover/no-scope", discR, `{"supportedVersions":[],"capabilities":{},"ttlMs":5}`, `invalid result: "cacheScope" must be "public" or "private"`},
		{"discover/no-capabilities", discR, `{"supportedVersions":[],"ttlMs":5,"cacheScope":"public"}`, `invalid result: "capabilities" must be an object`},
		{"discover/instructions", discR, `{"supportedVersions":[],"capabilities":{},"ttlMs":5,"cacheScope":"public","instructions":false}`, `invalid result: "instructions" must be a string`},
		{"discover/resultType", discR, `{"resultType":"","supportedVersions":[],"capabilities":{},"ttlMs":5,"cacheScope":"public"}`, `invalid result: "resultType" must be a non-empty string`},
		{"input/complete", inR, `{"requestState":"x"}`, `invalid result: "resultType" must be "input_required"`},
		{"call/unknown-type", callR, `{"resultType":"future","content":[]}`, `invalid result: "resultType" must be "complete" or "input_required"`},
		{"call/foreign", callR, `{"content":[],"inputRequests":{}}`, `invalid result: "inputRequests" must be absent from this type of result`},
		{"call/foreign-task", callR, `{"content":[],"task":{"taskId":"t"}}`, `invalid result: "task" must be absent from this type of result`},
		{"list/foreign", listR, `{"tools":[],"content":[]}`, `invalid result: "content" must be absent from this type of result`},
		{"initR/foreign", initR, `{"protocolVersion":"v","capabilities":{},"serverInfo":{"name":"s","version":"1"},"supportedVersions":[]}`, `invalid result: "supportedVersions" must be absent from this type of result`},
		{"discover/foreign", discR, `{"supportedVersions":[],"capabilities":{},"ttlMs":0,"cacheScope":"public","serverInfo":{}}`, `invalid result: "serverInfo" must be absent from this type of result`},
		{"input/foreign", inR, `{"resultType":"input_required","inputRequests":{},"content":[{"type":"text","text":"x"}]}`, `invalid result: "content" must be absent from this type of result`},
		{"input/foreign-variant", inR, `{"resultType":"input_required","inputRequests":{},"Content":[]}`, `invalid result: "content" must be spelled exactly, without case variants`},
		{"call/audience-variant", callR, `{"content":[{"type":"text","text":"x","annotations":{"audience":["user"],"Audience":["assistant"]}}]}`, `invalid result: "content[0].annotations.audience" must be spelled exactly, without case variants`},
		{"call/task-variant", call, `{"name":"x","Task":{}}`, `invalid params: "task" must be spelled exactly, without case variants`},
		{"call/link-title", callR, `{"content":[{"type":"resource_link","uri":"u","name":"n","title":1}]}`, `invalid result: "content[0].title" must be a string`},
		{"call/link-description", callR, `{"content":[{"type":"resource_link","uri":"u","name":"n","description":[]}]}`, `invalid result: "content[0].description" must be a string`},
		{"meta/progressToken", call, `{"name":"x","_meta":{"progressToken":{"a":1}}}`, `invalid params: "_meta.progressToken" must be a string or an integer`},
		{"meta/subscriptionId", callR, `{"content":[],"_meta":{"io.modelcontextprotocol/subscriptionId":[1]}}`, `invalid result: "_meta.io.modelcontextprotocol/subscriptionId" must be a string or an integer`},
		{"input/empty", inR, `{"resultType":"input_required"}`, `invalid result: "inputRequests" must be present`},
		{"input/requests", inR, `{"resultType":"input_required","inputRequests":[]}`, `invalid result: "inputRequests" must be an object`},
		{"input/state", inR, `{"resultType":"input_required","requestState":1}`, `invalid result: "requestState" must be a string`},
		{"input/meta", inR, `{"resultType":"input_required","requestState":"s","_meta":5}`, `invalid result: "_meta" must be an object`},
		{"input/garbage", inR, "\xff", `invalid result: result must be an object`},
	}
}

func TestInvalidViews(t *testing.T) {
	for _, c := range invalidCases() {
		t.Run(c.name, func(t *testing.T) {
			var in []byte
			if c.input != "" {
				in = []byte(c.input)
			}
			err := c.decode(in)
			if err == nil {
				t.Fatal("decoded, want an error")
			}
			if err.Error() != c.msg {
				t.Fatalf("message = %s\nwant      %s", err.Error(), c.msg)
			}
			checkViewError(t, err)
		})
	}
}

// viewMessage is the allowlist of view error messages: fixed member
// paths built from spec names and decimal indexes, and fixed descriptions.
var viewMessage = regexp.MustCompile(`^(invalid params: params must be an object|invalid result: result must be an object|invalid (params|result): "[A-Za-z_./\[\]0-9]+" must be (` + strings.Join([]string{
	wantString, wantNonEmpty, wantVersion, wantObject, wantArray, wantObjectArray, wantStringArray, wantBool,
	wantNonNegative, regexp.QuoteMeta(wantCacheScope), regexp.QuoteMeta(wantComplete), regexp.QuoteMeta(wantInputRequired),
	wantPresent, wantAbsent, regexp.QuoteMeta(wantResultType), wantStringOrInt, wantExactName, regexp.QuoteMeta(wantTextOrBlob),
}, "|") + `))$`)

// fieldNames are the only member names a view error may mention.
var fieldNames = map[string]bool{}

func init() {
	for _, n := range []string{
		"name", "arguments", "inputResponses", "requestState", "_meta", "cursor", "protocolVersion", "capabilities", "clientInfo",
		"version", "title", "description", "websiteUrl", "serverInfo", "tools", "listChanged", "instructions",
		"resultType", "inputSchema", "outputSchema", "annotations", "readOnlyHint", "destructiveHint",
		"idempotentHint", "openWorldHint", "nextCursor", "ttlMs", "cacheScope", "content", "isError", "type",
		"text", "data", "mimeType", "uri", "resource", "blob", "supportedVersions", "inputRequests",
		"reservedMetaKey", MetaTraceparent, MetaTracestate, MetaBaggage, MetaProgressToken, "structuredContent",
		"audience", "priority", "lastModified", "task", "icons", "execution", "size",
		"completions", "experimental", "extensions", "logging", "prompts", "resources", "tasks",
	} {
		fieldNames[n] = true
	}
	for _, n := range allResultNames() {
		fieldNames[n] = true
	}
}

var pathSegment = regexp.MustCompile(`^[A-Za-z_]+(\[[0-9]+\])?$`)

func checkViewError(t testing.TB, err error) {
	t.Helper()
	var je *jsonrpc.Error
	switch {
	case errors.As(err, &je):
		if je.Code != jsonrpc.CodeInvalidParams || je.Data != nil {
			t.Fatalf("params error = %+v", je)
		}
	case errors.Is(err, ErrInvalidResult):
	default:
		t.Fatalf("error %T is neither -32602 nor *ResultError", err)
	}
	msg := err.Error()
	if !viewMessage.MatchString(msg) {
		t.Fatalf("message %q matches no template", msg)
	}
	if i := strings.Index(msg, `"`); i >= 0 {
		path := msg[i+1 : strings.Index(msg[i+1:], `"`)+i+1]
		for _, seg := range splitPath(path) {
			name := seg
			if k := strings.Index(seg, "["); k >= 0 {
				name = seg[:k]
			}
			if !pathSegment.MatchString(seg) || !fieldNames[name] {
				t.Fatalf("message %q names a member %q that is not a spec name", msg, seg)
			}
		}
	}
}

// splitPath splits a member path on dots. Reserved _meta keys contain
// dots, so they are replaced by a placeholder first.
func splitPath(p string) []string {
	for _, k := range []string{MetaProtocolVersion, MetaClientCapabilities, MetaClientInfo, MetaServerInfo, MetaLogLevel, MetaSubscriptionID} {
		p = strings.ReplaceAll(p, k, "reservedMetaKey")
	}
	return strings.Split(p, ".")
}

func TestResultErrorIs(t *testing.T) {
	err := error(&ResultError{msg: "invalid result: x"})
	if !errors.Is(err, ErrInvalidResult) || errors.Is(err, jsonrpc.ErrInvalidParams) {
		t.Fatal("ResultError.Is")
	}
}

func TestViewMutationSafety(t *testing.T) {
	in := []byte(legacyCallParams)
	p, err := DecodeCallToolParams(in)
	if err != nil {
		t.Fatal(err)
	}
	for i := range in {
		in[i] = 'Z'
	}
	if string(p.Arguments()) != `{ "path" : "/w/x" }` || p.Name() != "read_file" {
		t.Fatal("view aliases the caller's buffer")
	}
}

// TestEndToEnd decodes views from messages parsed by the jsonrpc package,
// the way the transport will.
func TestEndToEnd(t *testing.T) {
	msg := `{"jsonrpc":"2.0","id":"a-1","method":"tools/call","params":` + modernCallParams + `}`
	parsed, err := jsonrpc.Parse([]byte(msg), jsonrpc.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	req := parsed.Message.(*jsonrpc.Request)
	if Classify(req.Method, req.Params) != EraModern {
		t.Fatal("era")
	}
	p, err := DecodeCallToolParams(req.Params)
	if err != nil || p.Name() != "read_file" {
		t.Fatalf("view: %v", err)
	}
	out, err := jsonrpc.Encode(req)
	if err != nil || !bytes.Contains(out, []byte(modernCallParams)) {
		t.Fatalf("encode = %s, %v", out, err)
	}
	// A params error becomes a -32602 response with the request's id.
	bad, _ := jsonrpc.Parse([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":5}}`), jsonrpc.Limits{})
	breq := bad.Message.(*jsonrpc.Request)
	_, err = DecodeCallToolParams(breq.Params)
	var verr *jsonrpc.Error
	if !errors.As(err, &verr) {
		t.Fatalf("error = %T", err)
	}
	resp, _ := jsonrpc.NewErrorResponse(breq.ID, verr)
	enc, _ := jsonrpc.Encode(resp)
	if string(enc) != `{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"invalid params: \"name\" must be a non-empty string"}}` {
		t.Fatalf("response = %s", enc)
	}
	var v map[string]any
	if err := json.Unmarshal(enc, &v); err != nil {
		t.Fatal(err)
	}
}
