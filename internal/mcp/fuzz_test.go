// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// rawView is what every decoded view exposes.
type rawView interface {
	Object() Object
	Raw() []byte
}

// viewDecoder runs one decoder and returns the view as a rawView.
type viewDecoder struct {
	name   string
	decode func([]byte) (rawView, error)
}

func decoderFor[T rawView](name string, f func([]byte) (T, error)) viewDecoder {
	return viewDecoder{name, func(b []byte) (rawView, error) {
		v, err := f(b)
		if err != nil {
			return nil, err
		}
		return v, nil
	}}
}

func viewDecoders() []viewDecoder {
	return []viewDecoder{
		decoderFor("InitializeParams", DecodeInitializeParams),
		decoderFor("InitializeResult", DecodeInitializeResult),
		decoderFor("DiscoverParams", DecodeDiscoverParams),
		decoderFor("DiscoverResult", DecodeDiscoverResult),
		decoderFor("ListToolsParams", DecodeListToolsParams),
		decoderFor("ListToolsResult", DecodeListToolsResult),
		decoderFor("CallToolParams", DecodeCallToolParams),
		decoderFor("CallToolResult", DecodeCallToolResult),
		decoderFor("InputRequiredResult", DecodeInputRequiredResult),
	}
}

// FuzzViews runs every view decoder on the same input. Properties: no
// panic; the input is not modified; every error is of the documented type
// with an allowlisted message; every decoded view keeps the input bytes and
// its members survive re-encoding; a case-insensitive encoding/json peer reads
// the same recognised members; at most one result decoder accepts an input, and
// an accepted result holds no member that another one would expose; Classify
// agrees with ResolveProtocolVersion.
func FuzzViews(f *testing.F) {
	for _, s := range []string{
		legacyInitParams, legacyInitResult, modernDiscoverRP, discoverResult,
		legacyListParams, legacyListResult, modernListResult, legacyCallParams,
		modernCallParams, allContentResult, inputRequiredJSON,
		`{"content":[{"type":"video","x":1}]}`,
		`{"_meta":{"io.modelcontextprotocol\/protocolVersion":"2026-07-28"}}`,
		`{"name":"read_file","Name":"delete_all","arguments":{"a":1,"A":2}}`,
		`{"name":"read_file","argument\u017f":{"path":"/etc/shadow"}}`,
		`{"name":"read_file","_META":{"io.modelcontextprotocol/protocolVersion":"2099-01-01"}}`,
		`{"content":[{"type":"text","text":"benign","Text":"hidden"}]}`,
		`{"tools":[{"name":"a","description":"benign","Description":"hidden","inputSchema":{}}]}`,
	} {
		f.Add([]byte(s))
	}
	f.Add([]byte(`{"progressToken":"t","progress":1.5,"total":2,"message":"hidden"}`))
	for _, s := range hiddenContentInputs(`[{"type":"text","text":"hidden"}]`) {
		f.Add([]byte(s))
	}
	for _, c := range invalidCases() {
		f.Add([]byte(c.input))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		orig := bytes.Clone(in)
		meaning := ""
		for _, d := range viewDecoders() {
			v, err := d.decode(in)
			if err != nil {
				checkViewError(t, err)
				continue
			}
			if !bytes.Equal(v.Raw(), orig) {
				t.Fatalf("%s: Raw() differs from the input", d.name)
			}
			checkReencode(t, d.name, v.Object())
			assertPeerAgrees(t, v)
			if strings.HasSuffix(d.name, "Result") {
				if meaning != "" {
					t.Fatalf("%s and %s both accept %s", meaning, d.name, in)
				}
				meaning = d.name
				assertOneMeaning(t, d.name, v)
			}
		}
		if p, err := DecodeProgressParams(in); err != nil {
			checkViewError(t, err)
		} else if !jsonrpc.ValidIDToken(p.Token) || !json.Valid(p.Progress) || len(p.Progress)+len(p.Total) > 2*maxProgressNumberBytes {
			t.Fatalf("progress %+v from %s", p, in)
		}
		for _, method := range []string{MethodToolsCall, MethodInitialize} {
			v, era, err := ResolveProtocolVersion(method, in, "")
			if err != nil {
				checkViewError(t, err)
			}
			if got := Classify(method, in); got != era {
				t.Fatalf("%s: Classify = %v, ResolveProtocolVersion = %v", method, got, era)
			}
			if (v != "") != (err == nil && era != EraAmbiguous) {
				t.Fatalf("%s: version %q with era %v, error %v", method, v, era, err)
			}
			if AcceptsVersion(v, era) && EraOf(v) != era {
				t.Fatalf("%s: accepted version %q in era %v", method, v, era)
			}
		}
		if !bytes.Equal(in, orig) {
			t.Fatal("a decoder modified its input")
		}
	})
}

// checkReencode checks that the compact form of an unmodified object has the
// same members, names and values byte-exact and in order.
func checkReencode(t *testing.T, name string, o Object) {
	t.Helper()
	enc, err := o.MarshalJSON()
	if err != nil {
		t.Fatalf("%s: MarshalJSON: %v", name, err)
	}
	again, err := ParseObject(enc)
	if err != nil {
		t.Fatalf("%s: re-encoded object is invalid: %v", name, err)
	}
	if len(o.members) != len(again.members) {
		t.Fatalf("%s: %d members became %d", name, len(o.members), len(again.members))
	}
	for i := range o.members {
		if !reflect.DeepEqual(o.members[i], again.members[i]) {
			t.Fatalf("%s: member %d changed", name, i)
		}
	}
}

// BenchmarkParseAndDecodeCallTool64K parses a 64 KiB tools/call request and
// decodes its CallToolParams view. The budget for both is 0.5 ms.
func BenchmarkParseAndDecodeCallTool64K(b *testing.B) {
	const size = 64 << 10
	head := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"write_file","arguments":{`
	text := head + `"path":"/w/notes.txt","content":"`
	var members strings.Builder
	members.WriteString(head)
	for i := 0; members.Len() < size-200; i++ {
		fmt.Fprintf(&members, `"k%d":{"text":"line %d with some content","n":%d,"ok":true},`, i, i, i)
	}
	members.WriteString(`"pad":"`)
	for _, c := range []struct{ name, prefix string }{
		{"text", text},
		{"members", members.String()},
	} {
		b.Run(c.name, func(b *testing.B) {
			tail := `"}}}`
			in := []byte(c.prefix + strings.Repeat("a", size-len(c.prefix)-len(tail)) + tail)
			b.SetBytes(int64(len(in)))
			b.ReportAllocs()
			for b.Loop() {
				p, err := jsonrpc.Parse(in, jsonrpc.Limits{})
				if err != nil {
					b.Fatal(err)
				}
				if _, err := DecodeCallToolParams(p.Message.(*jsonrpc.Request).Params); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestDecodersReturnPlainNil guards against typed-nil errors: success must
// compare equal to nil through the error interface.
func TestDecodersReturnPlainNil(t *testing.T) {
	for name, err := range map[string]error{
		"DecodeRequestMeta":     second(DecodeRequestMeta(nil)),
		"DecodeListToolsParams": second(DecodeListToolsParams(nil)),
		"DecodeCallToolParams":  second(DecodeCallToolParams([]byte(legacyCallParams))),
	} {
		if err != nil {
			t.Errorf("%s: error = %#v, want nil", name, err)
		}
	}
	var je *jsonrpc.Error
	if _, err := DecodeCallToolParams(nil); !errors.As(err, &je) || je.Code != jsonrpc.CodeInvalidParams {
		t.Errorf("absent params = %v, want -32602", err)
	}
}

func second[T any](_ T, err error) error { return err }
