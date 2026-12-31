// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// The tests in this file check that a peer that matches member names
// case-insensitively, as encoding/json does, reads the same members from the
// forwarded bytes as the gateway inspected.

// level is one object inside a view and the member names recognised in it.
type level struct {
	name    string
	obj     Object
	members []string
}

var (
	implementationNames = []string{"name", "version", "title", "description", "websiteUrl", "icons"}
	metaNames           = []string{
		MetaProtocolVersion, MetaClientCapabilities, MetaClientInfo, MetaServerInfo, MetaLogLevel,
		MetaSubscriptionID, MetaProgressToken, MetaTraceparent, MetaTracestate, MetaBaggage,
	}
	toolNames       = []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons", "execution", "_meta"}
	annotationNames = []string{"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
	contentNames    = []string{"type", "text", "data", "mimeType", "uri", "name", "title", "description", "resource", "annotations", "icons", "size", "_meta"}
	audienceNames   = []string{"audience", "priority", "lastModified"}
	capabilityNames = []string{"tools", "completions", "experimental", "extensions", "logging", "prompts", "resources", "tasks"}
	resourceNames   = []string{"uri", "mimeType", "text", "blob", "_meta"}
)

func metaLevels(prefix string, m Meta) []level {
	if !m.Present() {
		return nil
	}
	out := []level{{prefix + "_meta", m.Object(), metaNames}}
	if ci, ok := m.ClientInfo(); ok {
		out = append(out, level{prefix + "_meta.clientInfo", ci.Object(), implementationNames})
	}
	if si, ok := m.ServerInfo(); ok {
		out = append(out, level{prefix + "_meta.serverInfo", si.Object(), implementationNames})
	}
	return out
}

func capabilityLevels(t testing.TB, c capabilities) []level {
	out := []level{{"capabilities", c.Capabilities(), capabilityNames}}
	if raw, ok := c.Capabilities().Get("tools"); ok {
		tools, err := ParseObject(raw)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, level{"capabilities.tools", tools, []string{"listChanged"}})
	}
	return out
}

// viewLevels lists every object of v that is read by member name.
func viewLevels(t testing.TB, v rawView) []level {
	t.Helper()
	root := func(names ...string) []level { return []level{{"root", v.Object(), names}} }
	// Every result view knows the members of every result type: its own, and
	// those it must reject.
	result := func() []level {
		names := append(allResultNames(), "resultType", "_meta")
		if _, complete := v.(*InputRequiredResult); !complete {
			names = slices.DeleteFunc(names, func(n string) bool { return slices.Contains(commonNames, n) })
		}
		return root(names...)
	}
	switch v := v.(type) {
	case *InitializeParams:
		out := append(root("protocolVersion", "capabilities", "clientInfo", "_meta"),
			level{"clientInfo", v.ClientInfo().Object(), implementationNames})
		return append(out, metaLevels("", v.Meta())...)
	case *InitializeResult:
		out := append(result(),
			level{"serverInfo", v.ServerInfo().Object(), implementationNames})
		return append(append(out, capabilityLevels(t, v.capabilities)...), metaLevels("", v.Meta())...)
	case *DiscoverParams:
		return append(root("_meta"), metaLevels("", v.Meta())...)
	case *DiscoverResult:
		out := result()
		return append(append(out, capabilityLevels(t, v.capabilities)...), metaLevels("", v.Meta())...)
	case *ListToolsParams:
		return append(root("cursor", "_meta"), metaLevels("", v.Meta())...)
	case *ListToolsResult:
		out := append(result(), metaLevels("", v.Meta())...)
		for i, tl := range v.Tools() {
			prefix := "tools[" + strconv.Itoa(i) + "]"
			out = append(out, level{prefix, tl.Object(), toolNames})
			if a := tl.Annotations(); a != nil {
				out = append(out, level{prefix + ".annotations", a.Object(), annotationNames})
			}
			out = append(out, metaLevels(prefix+".", tl.Meta())...)
		}
		return out
	case *CallToolParams:
		return append(root("name", "arguments", "inputResponses", "requestState", "task", "_meta"), metaLevels("", v.Meta())...)
	case *CallToolResult:
		out := append(result(), metaLevels("", v.Meta())...)
		for i, b := range v.Content() {
			prefix := "content[" + strconv.Itoa(i) + "]"
			out = append(out, level{prefix, b.Object(), contentNames})
			if raw := b.Annotations(); raw != nil {
				a, err := ParseObject(raw)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, level{prefix + ".annotations", a, audienceNames})
			}
			if b.Type() == ContentResource {
				out = append(out, level{prefix + ".resource", b.Resource(), resourceNames})
			}
		}
		return out
	case *InputRequiredResult:
		return append(result(), metaLevels("", v.Meta())...)
	default:
		t.Fatalf("no levels for %T", v)
		return nil
	}
}

// assertPeerAgrees decodes every level of an accepted view with encoding/json
// struct fields, which match case-insensitively with the last match winning,
// and compares each recognised member with what the view holds.
func assertPeerAgrees(t testing.TB, v rawView) {
	t.Helper()
	for _, l := range viewLevels(t, v) {
		fields := make([]reflect.StructField, len(l.members))
		for i, name := range l.members {
			fields[i] = reflect.StructField{
				Name: "F" + strconv.Itoa(i),
				Type: reflect.TypeFor[json.RawMessage](),
				Tag:  reflect.StructTag(`json:"` + name + `"`),
			}
		}
		peer := reflect.New(reflect.StructOf(fields))
		if err := json.Unmarshal(l.obj.Raw(), peer.Interface()); err != nil {
			t.Fatalf("%T %s: encoding/json: %v", v, l.name, err)
		}
		for i, name := range l.members {
			got, ok := l.obj.Get(name)
			seen := peer.Elem().Field(i).Interface().(json.RawMessage)
			if ok != (seen != nil) || string(got) != string(seen) {
				t.Fatalf("%T %s: the gateway reads %q as %s, the peer reads %s", v, l.name, name, got, seen)
			}
		}
	}
	assertPeerValues(t, v)
}

// assertPeerValues compares the decoded values that policy and detectors use
// with those of a case-insensitive peer.
func assertPeerValues(t testing.TB, v rawView) {
	t.Helper()
	unmarshal := func(peer any) {
		if err := json.Unmarshal(v.Raw(), peer); err != nil {
			t.Fatalf("%T: encoding/json: %v", v, err)
		}
	}
	same := func(what, gateway, peer string) {
		if gateway != peer {
			t.Fatalf("%T: the gateway inspects %s %q, the peer uses %q", v, what, gateway, peer)
		}
	}
	switch v := v.(type) {
	case *CallToolParams:
		var peer struct {
			Name      string                     `json:"name"`
			Arguments json.RawMessage            `json:"arguments"`
			Meta      map[string]json.RawMessage `json:"_meta"`
		}
		unmarshal(&peer)
		same("name", v.Name(), peer.Name)
		same("arguments", string(v.Arguments()), string(peer.Arguments))
		var version string
		if raw, ok := peer.Meta[MetaProtocolVersion]; ok {
			if err := json.Unmarshal(raw, &version); err != nil {
				t.Fatal(err)
			}
		}
		got, _ := v.Meta().ProtocolVersion()
		same("protocol version", got, version)
	case *CallToolResult:
		var peer struct {
			Content []struct {
				Type     string          `json:"type"`
				Text     json.RawMessage `json:"text"`
				Resource json.RawMessage `json:"resource"`
			} `json:"content"`
		}
		unmarshal(&peer)
		if len(peer.Content) != len(v.Content()) {
			t.Fatalf("the peer reads %d blocks, the gateway %d", len(peer.Content), len(v.Content()))
		}
		for i, b := range v.Content() {
			same("type", b.TypeName(), peer.Content[i].Type)
			raw := peer.Content[i].Text
			if b.Type() == ContentResource {
				var res struct {
					Text json.RawMessage `json:"text"`
				}
				if err := json.Unmarshal(peer.Content[i].Resource, &res); err != nil {
					t.Fatal(err)
				}
				raw = res.Text
			}
			if got, ok := b.Text(); ok {
				var text string
				if err := json.Unmarshal(raw, &text); err != nil {
					t.Fatal(err)
				}
				same("text", got, text)
			}
		}
	case *ListToolsResult:
		var peer struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
		}
		unmarshal(&peer)
		if len(peer.Tools) != len(v.Tools()) {
			t.Fatalf("the peer reads %d tools, the gateway %d", len(peer.Tools), len(v.Tools()))
		}
		for i, tl := range v.Tools() {
			same("tool name", tl.Name(), peer.Tools[i].Name)
			d, _ := tl.Description()
			same("description", d, peer.Tools[i].Description)
		}
	}
}

// validInputs pairs each decoder with inputs that together contain every
// level a view reads.
func validInputs() []struct {
	decoder string
	input   string
} {
	const impl = `{"name":"i","version":"1"}`
	return []struct {
		decoder string
		input   string
	}{
		{"InitializeParams", legacyInitParams},
		{"InitializeResult", legacyInitResult},
		{"DiscoverParams", modernDiscoverRP},
		{"DiscoverResult", discoverResult},
		{"ListToolsParams", legacyListParams},
		{"ListToolsResult", legacyListResult},
		{"ListToolsResult", modernListResult},
		{"CallToolParams", legacyCallParams},
		{"CallToolParams", modernCallParams},
		{"CallToolResult", allContentResult},
		{"CallToolResult", `{"content":[{"type":"video","x":1}],"_meta":{"` + MetaServerInfo + `":` + impl + `}}`},
		{"InputRequiredResult", inputRequiredJSON},
	}
}

func decoderNamed(t *testing.T, name string) viewDecoder {
	t.Helper()
	for _, d := range viewDecoders() {
		if d.name == name {
			return d
		}
	}
	t.Fatalf("no decoder %s", name)
	return viewDecoder{}
}

// caseVariants returns names that differ from name but are equal to it under
// Unicode simple case folding.
func caseVariants(name string) []string {
	first := strings.IndexFunc(name, func(r rune) bool { return r >= 'a' && r <= 'z' })
	out := []string{
		strings.ToUpper(name),
		name[:first] + strings.ToUpper(name[first:first+1]) + name[first+1:],
	}
	for ascii, folded := range map[string]string{"s": "\u017f", "k": "\u212a"} { // long s, Kelvin sign
		if strings.Contains(name, ascii) {
			out = append(out, strings.Replace(name, ascii, folded, 1))
		}
	}
	return out
}

// TestSecurityCaseVariantAtEveryLevel puts a case variant of every recognised
// member beside or instead of it, at every level of every view.
func TestSecurityCaseVariantAtEveryLevel(t *testing.T) {
	for _, in := range validInputs() {
		d := decoderNamed(t, in.decoder)
		view, err := d.decode([]byte(in.input))
		if err != nil {
			t.Fatalf("%s: %v", in.decoder, err)
		}
		assertPeerAgrees(t, view)
		for _, l := range viewLevels(t, view) {
			if strings.Count(in.input, string(l.obj.Raw())) != 1 {
				t.Fatalf("%s: level %s is not unique in the input", in.decoder, l.name)
			}
			decode := func(obj string) error {
				t.Helper()
				msg := strings.Replace(in.input, string(l.obj.Raw()), obj, 1)
				if jsonrpc.Valid([]byte(msg), 0) != nil {
					t.Fatalf("test input is not JSON: %s", msg)
				}
				_, err := d.decode([]byte(msg))
				return err
			}
			body := strings.TrimSuffix(strings.TrimPrefix(string(l.obj.Raw()), "{"), "}")
			for _, name := range l.members {
				for _, variant := range caseVariants(name) {
					want := name + `" must be ` + wantExactName
					member := `"` + variant + `":"` + fakeSecret + `"`
					inputs := []string{
						`{` + member + `,` + body + `}`,
						`{` + body + `,` + member + `}`,
						// The variant with its first byte escaped.
						`{` + body + `,"` + `\u00` + strconv.FormatInt(int64(variant[0]), 16) + member[2:] + `}`,
					}
					if variant[0] >= 0x80 {
						inputs = inputs[:2]
					}
					if l.obj.Has(name) { // the variant instead of the member
						inputs = append(inputs, strings.Replace(string(l.obj.Raw()), `"`+name+`":`, `"`+variant+`":`, 1))
					}
					for _, obj := range inputs {
						err := decode(obj)
						if err == nil {
							t.Fatalf("%s %s: %q was accepted", in.decoder, l.name, variant)
						}
						checkViewError(t, err)
						if !strings.Contains(err.Error(), want) {
							t.Fatalf("%s %s, %q: error %q does not name %q", in.decoder, l.name, variant, err, name)
						}
						if strings.Contains(err.Error(), variant) || strings.Contains(err.Error(), fakeSecret) {
							t.Fatalf("error echoes the input: %v", err)
						}
					}
				}
			}
			// Extension members stay legal, also in several spellings.
			for _, ext := range []string{`"x-future":1,"X-Future":2`, `"names":1`, `"nam":1`, `"com.example/Name":{"Name":1,"name":2}`} {
				if err := decode(`{` + body + `,` + ext + `}`); err != nil {
					t.Fatalf("%s %s: extension %s rejected: %v", in.decoder, l.name, ext, err)
				}
			}
		}
	}
}

// TestSecurityFreeFormObjectsKeepCaseVariants checks that names in free-form
// values are not restricted.
func TestSecurityFreeFormObjectsKeepCaseVariants(t *testing.T) {
	const free = `{"a":1,"A":2,"name":"x","Name":"y","_META":{},"properties":{"Type":1,"type":2}}`
	for decoder, inputs := range map[string][]string{
		"CallToolParams":      {`{"name":"t","arguments":` + free + `,"inputResponses":` + free + `,"task":` + free + `}`},
		"CallToolResult":      {`{"content":[],"structuredContent":` + free + `}`},
		"ListToolsResult":     {`{"tools":[{"name":"t","inputSchema":` + free + `,"outputSchema":` + free + `}]}`},
		"InputRequiredResult": {`{"resultType":"input_required","inputRequests":` + free + `}`},
		"InitializeParams":    {`{"protocolVersion":"v","capabilities":` + free + `,"clientInfo":{"name":"c","version":"1"}}`},
	} {
		for _, in := range inputs {
			v, err := decoderNamed(t, decoder).decode([]byte(in))
			if err != nil {
				t.Fatalf("%s: %v", decoder, err)
			}
			if string(v.Raw()) != in {
				t.Fatalf("%s: raw = %s", decoder, v.Raw())
			}
		}
	}
	p, err := DecodeCallToolParams([]byte(`{"name":"t","arguments":` + free + `}`))
	if err != nil || string(p.Arguments()) != free {
		t.Fatalf("arguments = %s, %v", p.Arguments(), err)
	}
}

// TestSecurityCaseVariantInEveryHelper covers the functions that read a
// member without decoding a whole view.
func TestSecurityCaseVariantInEveryHelper(t *testing.T) {
	const upperMeta = `{"_META":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
	if _, err := DecodeRequestMeta([]byte(upperMeta)); !errors.Is(err, jsonrpc.ErrInvalidParams) {
		t.Fatalf("DecodeRequestMeta = %v", err)
	}
	if v, _, err := ResolveProtocolVersion(MethodToolsCall, []byte(upperMeta), "2025-11-25"); v != "" || !errors.Is(err, jsonrpc.ErrInvalidParams) {
		t.Fatalf("ResolveProtocolVersion = %q, %v", v, err)
	}
	if era := Classify(MethodToolsCall, []byte(upperMeta)); era != EraAmbiguous {
		t.Fatalf("Classify = %v", era)
	}
	if _, err := PeekResultType([]byte(`{"ResultType":"input_required"}`)); !errors.Is(err, ErrInvalidResult) {
		t.Fatalf("PeekResultType = %v", err)
	}
}
