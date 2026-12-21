// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// seedInputs returns every test vector as fuzz seed input.
func seedInputs() [][]byte {
	var out [][]byte
	for _, v := range append(specVectors(), extraVectors()...) {
		out = append(out, []byte(v.input))
	}
	out = append(out,
		[]byte(nested(64)),
		[]byte(nested(65)),
		[]byte(smuggled("\n")),
		[]byte("{\r\n"+j+",\"id\":\r7\n,\"error\":{\"code\":1,\"message\":\"a\\nb\",\"data\":[\r1,\n\"\\r\\n\"]}}\r\n"),
		[]byte(`[`+strings.TrimSuffix(strings.Repeat(`{`+j+`,"method":"n"},`, 101), ",")+`]`), // B4
	)
	return out
}

// FuzzParse checks the parser's properties: no panic; every failure
// is a *Rejection with one of the five codes and a safe message; every
// success encodes to one line without a raw CR or LF, parses back to an equal
// value and encodes idempotently.
func FuzzParse(f *testing.F) {
	for _, in := range seedInputs() {
		f.Add(in)
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		orig := bytes.Clone(in)
		p, err := Parse(in, Limits{})
		if !bytes.Equal(in, orig) {
			t.Fatal("Parse modified its input")
		}
		if err != nil {
			checkRejection(t, err, in)
			return
		}
		if p.IsBatch() {
			for _, e := range p.Batch.Elements {
				if e.Rejection != nil {
					checkRejection(t, e.Rejection, in)
				}
			}
			if !batchHasRejection(p.Batch) {
				assertRoundTrip(t, in)
			}
			return
		}
		assertRoundTrip(t, in)
	})
}

func batchHasRejection(b *Batch) bool {
	for _, e := range b.Elements {
		if e.Rejection != nil {
			return true
		}
	}
	return false
}

func checkRejection(t *testing.T, err error, in []byte) {
	t.Helper()
	var rej *Rejection
	if !errors.As(err, &rej) {
		t.Fatalf("error %T is not a *Rejection", err)
	}
	switch rej.Err.Code {
	case CodeParseError, CodeInvalidRequest, CodeMethodNotFound, CodeInvalidParams, CodeInternalError:
	default:
		t.Fatalf("unexpected code %d", rej.Err.Code)
	}
	if rej.Err.Data != nil {
		t.Fatalf("rejection has data")
	}
	assertSafeMessage(t, rej.Err.Message, string(in))
	if _, err := Encode(rej.Response()); err != nil {
		t.Fatalf("rejection response does not encode: %v", err)
	}
}

// BenchmarkParseToolsCall64K parses a 64 KiB tools/call request (with MCP
// view decoding it is measured in internal/mcp).
func BenchmarkParseToolsCall64K(b *testing.B) {
	in := toolsCall(64 << 10)
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(in, Limits{}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkParseToolsCallText64K parses a 64 KiB tools/call whose
// arguments are one long string, the shape of a typical write_file call.
func BenchmarkParseToolsCallText64K(b *testing.B) {
	head := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/w/notes.txt","content":"`
	tail := `"}}}`
	in := []byte(head + strings.Repeat("All work and no play. ", (64<<10)/22)[:64<<10-len(head)-len(tail)] + tail)
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(in, Limits{}); err != nil {
			b.Fatal(err)
		}
	}
}

// toolsCall builds a tools/call request of exactly n bytes with many small
// argument members, a realistic shape for the validator.
func toolsCall(n int) []byte {
	head := `{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"write_file","arguments":{`
	var body strings.Builder
	for i := 0; body.Len() < n-len(head)-200; i++ {
		if i > 0 {
			body.WriteByte(',')
		}
		fmt.Fprintf(&body, `"k%d":{"text":"line %d with some content","n":%d,"ok":true}`, i, i, i)
	}
	tail := `,"pad":"`
	msg := head + body.String() + tail
	msg += strings.Repeat("p", n-len(msg)-4) + `"}}}`
	return []byte(msg)
}

func TestToolsCallSize(t *testing.T) {
	in := toolsCall(64 << 10)
	if len(in) != 64<<10 {
		t.Fatalf("len = %d", len(in))
	}
	if _, err := Parse(in, Limits{}); err != nil {
		t.Fatal(err)
	}
}
