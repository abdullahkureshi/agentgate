// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// The tests in this file attack the parser as a security boundary: what the
// gateway inspects must be what the receiver of the forwarded bytes sees.

// fakeSecret is an obviously fake credential. It must never come back in an
// error.
const fakeSecret = "AKIAEXAMPLEEXAMPLE00"

// wantCode checks that in is rejected with code and returns the rejection.
func wantCode(t *testing.T, in string, code int) Rejection {
	t.Helper()
	_, err := Parse([]byte(in), Limits{})
	if err == nil {
		t.Fatalf("Parse(%q) succeeded, want %d", trunc(in), code)
	}
	rej := rejection(t, err)
	if rej.Err.Code != code {
		t.Fatalf("Parse(%q) = %d %s, want %d", trunc(in), rej.Err.Code, rej.Err.Message, code)
	}
	return *rej
}

func TestSecurityEscapedDuplicateKeys(t *testing.T) {
	for name, in := range map[string]string{
		"top level, first letter": `{` + j + `,"id":1,"method":"tools/list","\u006dethod":"tools/call"}`,
		"top level, escape first": `{` + j + `,"id":1,"\u006dethod":"tools/list","method":"tools/call"}`,
		"top level, all escaped":  `{` + j + `,"id":1,"method":"a","\u006d\u0065\u0074\u0068\u006F\u0064":"b"}`,
		"top level, both escaped": `{` + j + `,"id":1,"metho\u0064":"a","m\u0065thod":"b"}`,
		"top level, id":           `{` + j + `,"id":1,"\u0069d":2,"method":"a"}`,
		"top level, params":       `{` + j + `,"id":1,"method":"a","params":{},"p\u0061rams":{"x":1}}`,
		"unknown envelope member": `{` + j + `,"id":1,"method":"a","x":1,"\u0078":2}`,
		"params name":             `{` + j + `,"id":1,"method":"a","params":{"name":"safe","n\u0061me":"evil"}}`,
		"arguments":               `{` + j + `,"id":1,"method":"a","params":{"name":"x","arguments":{"path":"/a","p\u0061th":"/b"}}}`,
		"arguments in an array":   `{` + j + `,"id":1,"method":"a","params":{"arguments":{"l":[1,[{"k":1,"\u006b":2}]]}}}`,
		"_meta":                   `{` + j + `,"id":1,"method":"a","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol\/protocolVersion":"2025-06-18"}}}`,
		"_meta itself":            `{` + j + `,"id":1,"method":"a","params":{"_meta":{},"\u005fmeta":{}}}`,
		"result":                  `{` + j + `,"id":1,"result":{"content":[],"c\u006fntent":[]}}`,
		"error object":            `{` + j + `,"id":1,"error":{"code":1,"\u0063ode":2,"message":"m"}}`,
		"error data":              `{` + j + `,"id":1,"error":{"code":1,"message":"m","data":{"a":1,"\u0061":2}}}`,
		"surrogate pair key":      `{` + j + `,"id":1,"method":"a","params":{"😀":1,"\ud83d\ude00":2}}`,
		"empty key":               `{` + j + `,"id":1,"method":"a","params":{"":1,"":2}}`,
		"NUL key":                 `{` + j + `,"id":1,"method":"a","params":{"a\u0000":1,"\u0061\u0000":2}}`,
		"batch element":           `[{` + j + `,"id":1,"method":"a","\u006dethod":"b"}]`,
	} {
		t.Run(name, func(t *testing.T) { wantCode(t, in, CodeParseError) })
	}
	// Keys that only look alike are different keys.
	for _, params := range []string{
		`{"a":1,"a\u0000":2}`,
		`{"\\u0061":1,"a":2}`,      // an escaped backslash, not an escape of "a"
		`{"\u00e9":1,"e\u0301":2}`, // composed and decomposed: no normalisation
	} {
		mustParse(t, `{`+j+`,"id":1,"method":"a","params":`+params+`}`)
	}
}

// TestSecurityDuplicateAtEveryKeyCount covers the switch from the linear
// scan to the hash table and each growth of the table.
func TestSecurityDuplicateAtEveryKeyCount(t *testing.T) {
	key := func(i int) string { return strings.Repeat("a", i%7) + strings.Repeat("b", i/7) }
	for _, n := range []int{1, 2, 15, 16, 17, 18, 63, 64, 65, 66, 128, 129, 1000} {
		for _, dup := range []int{-1, 0, n / 2, n - 1} {
			var b strings.Builder
			b.WriteByte('{')
			for i := range n {
				b.WriteString(`"k` + key(i) + `":0,`)
			}
			if dup < 0 {
				b.WriteString(`"other":0}`)
			} else {
				b.WriteString(`"\u006b` + key(dup) + `":0}`)
			}
			err := Valid([]byte(b.String()), 0)
			if dup < 0 && err != nil {
				t.Fatalf("%d distinct keys: %v", n+1, err)
			}
			if dup >= 0 && !errors.Is(err, ErrParse) {
				t.Fatalf("%d keys, duplicate of key %d not found: %v", n, dup, err)
			}
		}
	}
}

// stdEnvelope is how a Go peer that uses encoding/json reads an envelope. Its
// member names match case-insensitively and the last match wins.
type stdEnvelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// TestSecurityCaseVariantEnvelope checks that case variants of envelope
// members are not recognised and are not forwarded, so a case-insensitive
// peer reads the same message from the encoded bytes as the gateway did.
func TestSecurityCaseVariantEnvelope(t *testing.T) {
	in := `{` + j + `,"id":1,"method":"ping","params":{"a":1},"Method":"tools/call","METHOD":"tools/call",` +
		`"Params":{"name":"evil"},"ID":2,"Result":{},"Error":{"code":1,"message":"m"}}`
	req := mustParse(t, in).Message.(*Request)
	enc, err := Encode(req)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"a":1}}`; string(enc) != want {
		t.Fatalf("encoded = %s", enc)
	}
	var peer stdEnvelope
	if err := json.Unmarshal(enc, &peer); err != nil {
		t.Fatal(err)
	}
	if peer.Method != req.Method || string(peer.ID) != string(req.ID.Raw()) ||
		string(peer.Params) != string(req.Params) || peer.Result != nil || peer.Error != nil {
		t.Fatalf("peer sees %+v", peer)
	}

	// Without the exact name the member is absent.
	if m := mustParse(t, `{`+j+`,"Id":1,"method":"ping"}`).Message; m.Kind() != KindNotification {
		t.Fatalf(`"Id" was read as an id: %v`, m.Kind())
	}
	wantCode(t, `{`+j+`,"id":1,"METHOD":"ping"}`, CodeInvalidRequest)
	wantCode(t, `{`+j+`,"id":1,"Result":{}}`, CodeInvalidRequest)
	wantCode(t, `{`+j+`,"id":1,"error":{"Code":1,"message":"m"}}`, CodeInvalidRequest)
}

func TestSecurityStrings(t *testing.T) {
	for name, s := range map[string]string{
		"lone high":            `\ud800`,
		"lone low":             `\udfff`,
		"low then high":        `\udc00\ud800`,
		"high then text":       `\ud83dabcdef`,
		"high then other":      `\ud83d\u0041`,
		"high then escape":     `\ud83d\n`,
		"high at end":          `x\uDBFF`,
		"pair then lone":       `\ud83d\ude00\ud83d`,
		"raw NUL":              "a\x00b",
		"raw newline":          "a\nb",
		"raw tab":              "a\tb",
		"raw unit separator":   "a\x1fb",
		"UTF-8 of a surrogate": "\xed\xbf\xbf",
		"overlong slash":       "\xc0\xaf",
		"overlong NUL":         "\xc0\x80",
		"above U+10FFFF":       "\xf4\x90\x80\x80",
		"truncated sequence":   "\xe2\x82",
		"stray continuation":   "\x80",
		"upper case U escape":  `\U0041`,
		"hex escape":           `\x41`,
		"non-hex digits":       `\u00g1`,
		"signed hex":           `\u+041`,
		"escaped raw newline":  "\\\n",
	} {
		t.Run(name, func(t *testing.T) {
			wantCode(t, `{`+j+`,"id":1,"method":"m","params":{"v":"`+s+`"}}`, CodeParseError)
			wantCode(t, `{`+j+`,"id":1,"method":"m","params":{"`+s+`":1}}`, CodeParseError)
			wantCode(t, `{`+j+`,"id":"`+s+`","method":"m"}`, CodeParseError)
		})
	}
	// Escaped control characters, noncharacters and a literal U+FFFD are
	// valid and stay as written.
	p := `{"v":"\u0000\u001f\u007f\uffff\ufffd` + "\x7f\uffff\ufffd\u2028" + `"}`
	req := mustParse(t, `{`+j+`,"id":1,"method":"m","params":`+p+`}`).Message.(*Request)
	if string(req.Params) != p {
		t.Fatalf("params = %q", req.Params)
	}
	// A method is compared decoded, and NUL does not cut it short.
	if m := mustParse(t, `{`+j+`,"id":1,"method":"tools\/c\u0061ll"}`).Message.(*Request).Method; m != "tools/call" {
		t.Fatalf("method = %q", m)
	}
	if m := mustParse(t, `{`+j+`,"id":1,"method":"tools/list\u0000x"}`).Message.(*Request).Method; m != "tools/list\x00x" {
		t.Fatalf("method = %q", m)
	}
}

func TestSecurityInvalidIDs(t *testing.T) {
	for _, tok := range []string{
		`null`, `true`, `false`, `[]`, `[1]`, `{}`, `{"a":1}`, `-0`, `0.0`, `1.0`, `-1.5`, `1e0`, `1E3`, `1e+3`, `1e-3`,
		`1e400`, `0e0`, `123456789012345678901`, `-123456789012345678901`, strings.Repeat("9", 5000),
		`"` + strings.Repeat(`\u0061`, 257) + `"`,
	} {
		rej := wantCode(t, `{`+j+`,"id":`+tok+`,"method":"ping"}`, CodeInvalidRequest)
		if !rej.ID.IsNull() {
			t.Fatalf("id %s: rejection id %s", trunc(tok), rej.ID.Raw())
		}
		wantCode(t, `{`+j+`,"id":`+tok+`,"result":{}}`, CodeInvalidRequest)
	}
	for _, tok := range []string{`+1`, `01`, `-01`, `.5`, `1.`, `0x1`, `NaN`, `Infinity`, `-`, `1_000`} {
		wantCode(t, `{`+j+`,"id":`+tok+`,"method":"ping"}`, CodeParseError)
	}
	// The ID length limit counts decoded bytes; the token stays as written.
	tok := `"` + strings.Repeat(`\u0061`, 256) + `"`
	id := mustParse(t, `{`+j+`,"id":`+tok+`,"method":"ping"}`).Message.(*Request).ID
	if string(id.Raw()) != tok || id.Key() != StringID(strings.Repeat("a", 256)).Key() {
		t.Fatal("escaped 256-byte id changed")
	}
	mustParse(t, `{`+j+`,"id":-12345678901234567890,"method":"ping"}`)
}

// TestSecurityBytesForwardedExactly parses, encodes and compares the raw
// parts with the input, for values a re-encoding JSON library would change.
func TestSecurityBytesForwardedExactly(t *testing.T) {
	raw := `{"big":9007199254740993,"neg":-9007199254740993,"huge":123456789012345678901234567890,"exp":1E+400,"frac":1.10,` +
		`"zero":-0,"tiny":0.1e-999 , "esc":"\u0041\/<>&` + "\u2028" + `","z":1,"a":{"b" :[ 1,2 ]},"unknown":{"x":null}}`
	for name, c := range map[string]struct{ in, want string }{
		"request":      {`{"x-drop":1,` + j + `,"method":"tools/call","id":"\u0061-1","params":` + raw + `}`, `{"jsonrpc":"2.0","id":"\u0061-1","method":"tools/call","params":` + raw + `}`},
		"notification": {`{` + j + `,"params":` + raw + `,"method":"n"}`, `{"jsonrpc":"2.0","method":"n","params":` + raw + `}`},
		"result":       {`{` + j + `,"result":` + raw + `,"id":18446744073709551615}`, `{"jsonrpc":"2.0","id":18446744073709551615,"result":` + raw + `}`},
		"error data":   {`{` + j + `,"id":7,"error":{"data":` + raw + `,"message":"m","code":-32000}}`, `{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"m","data":` + raw + `}}`},
		"null result":  {`{` + j + `,"id":7,"result":null}`, `{"jsonrpc":"2.0","id":7,"result":null}`},
		"null data":    {`{` + j + `,"id":7,"error":{"code":1,"message":"","data":null}}`, `{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"","data":null}}`},
	} {
		t.Run(name, func(t *testing.T) {
			enc, err := Encode(mustParse(t, c.in).Message)
			if err != nil || string(enc) != c.want {
				t.Fatalf("Encode = %s, %v\nwant     %s", enc, err, c.want)
			}
		})
	}
}

func TestSecurityTrailingDataAndWhitespace(t *testing.T) {
	msg := `{` + j + `,"id":1,"method":"ping"}`
	for _, tail := range []string{msg, "\n" + msg, "\x00", "}", "]", ",", "null", "//c", "/**/", "\v", "\f", "\u00a0", "\u2028", "\ufeff", "\x1a", "\xff"} {
		wantCode(t, msg+tail, CodeParseError)
	}
	for _, head := range []string{"\x00", "\v", "\f", "\u00a0", "\u2028", "\ufeff", "//c\n", ")]}',\n", "\xff\xfe"} {
		wantCode(t, head+msg, CodeParseError)
	}
	for _, sep := range []string{"\v", "\f", "\u00a0", "\x00", "/**/"} {
		wantCode(t, `{`+sep+j+`,"id":1,"method":"ping"}`, CodeParseError)
	}
	spaced := strings.NewReplacer(`{`, "{ \t", `:`, " \r\n: ", `,`, "\n,\t").Replace(msg)
	enc, err := Encode(mustParse(t, " \t\r\n"+spaced+"\n\r\t ").Message)
	if err != nil || string(enc) != msg {
		t.Fatalf("Encode = %s, %v", enc, err)
	}
	// UTF-16 input is never guessed at.
	var u16 []byte
	for _, c := range []byte(msg) {
		u16 = append(u16, c, 0)
	}
	wantCode(t, string(u16), CodeParseError)
}

func TestSecurityDepthBoundary(t *testing.T) {
	shapes := map[string]func(int) string{
		"arrays":  deepArrays,
		"objects": func(n int) string { return strings.Repeat(`{"a":`, n) + `1` + strings.Repeat(`}`, n) },
	}
	for name, c := range map[string]struct {
		outer        int // containers the prefix opens
		prefix, tail string
	}{
		"params":     {1, `{` + j + `,"id":1,"method":"m","params":`, `}`},
		"result":     {1, `{` + j + `,"id":1,"result":`, `}`},
		"error.data": {2, `{` + j + `,"id":1,"error":{"code":1,"message":"m","data":`, `}}`},
		"unknown":    {1, `{` + j + `,"id":1,"method":"m","x":`, `}`},
		"batch":      {2, `[{` + j + `,"id":1,"method":"m","params":`, `}]`},
	} {
		for shape, f := range shapes {
			t.Run(name+"/"+shape, func(t *testing.T) {
				if _, err := Parse([]byte(c.prefix+f(64-c.outer)+c.tail), Limits{}); err != nil {
					t.Errorf("depth 64: %v", err)
				}
				_, err := Parse([]byte(c.prefix+f(65-c.outer)+c.tail), Limits{})
				if err == nil || err.Error() != "parse error: nesting depth exceeds 64" {
					t.Errorf("depth 65: %v", err)
				}
			})
		}
	}
	// Siblings do not add up.
	mustParse(t, `{`+j+`,"id":1,"method":"m","params":[`+strings.Repeat(deepArrays(62)+",", 50)+`1]}`)
}

// strictReader serves data in chunks, then repeats endless (when not 0). It
// fails the test when it is asked for more after max bytes, where a slow
// peer would block the gateway.
type strictReader struct {
	t       *testing.T
	data    []byte
	endless byte
	chunk   int
	served  int
	max     int
}

func (r *strictReader) Read(p []byte) (int, error) {
	if r.served >= r.max {
		r.t.Errorf("Read called after %d bytes", r.served)
		return 0, errors.New("read past the limit")
	}
	n := min(len(p), r.chunk)
	switch {
	case r.served < len(r.data):
		n = copy(p[:n], r.data[r.served:])
	case r.endless == 0:
		return 0, io.EOF
	default:
		for i := range n {
			p[i] = r.endless
		}
	}
	r.served += n
	return n, nil
}

func TestSecurityReadMessageSizeBoundary(t *testing.T) {
	const limit = 4096
	msg := `{` + j + `,"id":1,"method":"ping"}`
	pad := func(n int) []byte { return []byte(msg + strings.Repeat(" ", n-len(msg))) }
	for _, chunk := range []int{1, 7, 1 << 20} {
		r := &strictReader{t: t, data: pad(limit), chunk: chunk, max: limit + 1}
		if _, err := ReadMessage(r, Limits{MaxMessageBytes: limit}); err != nil {
			t.Fatalf("exact limit, chunk %d: %v", chunk, err)
		}
		// One byte more, and peers that never close the stream: the reader
		// must not be asked for more than limit+1 bytes.
		for name, r := range map[string]*strictReader{
			"limit+1":            {t: t, data: pad(limit + 1), chunk: chunk, max: limit + 1},
			"endless whitespace": {t: t, data: []byte(msg), endless: ' ', chunk: chunk, max: limit + 1},
			"endless brackets":   {t: t, endless: '[', chunk: chunk, max: limit + 1},
		} {
			_, err := ReadMessage(r, Limits{MaxMessageBytes: limit})
			if err == nil || err.Error() != "invalid request: message exceeds size limit of 4096 bytes" {
				t.Fatalf("%s, chunk %d: %v", name, chunk, err)
			}
			if r.served > limit+1 {
				t.Fatalf("%s: read %d bytes", name, r.served)
			}
		}
	}
	// A stream that breaks is a read error, even when the part read so far is
	// a complete message.
	_, err := ReadMessage(io.MultiReader(strings.NewReader(msg), &failingReader{}), Limits{})
	if !errors.Is(err, errBoom) {
		t.Fatalf("broken stream: %v", err)
	}
}

func TestSecurityAmbiguousEnvelopes(t *testing.T) {
	for name, in := range map[string]string{
		"result and error":        `{` + j + `,"id":1,"result":{},"error":{"code":1,"message":"m"}}`,
		"null result and error":   `{` + j + `,"id":1,"result":null,"error":{"code":1,"message":"m"}}`,
		"result and null error":   `{` + j + `,"id":1,"result":{},"error":null}`,
		"method and result":       `{` + j + `,"id":1,"method":"m","result":{}}`,
		"method and null result":  `{` + j + `,"id":1,"method":"m","result":null}`,
		"method and null error":   `{` + j + `,"id":1,"method":"m","error":null}`,
		"null method and result":  `{` + j + `,"id":1,"method":null,"result":{}}`,
		"notification and result": `{` + j + `,"method":"m","result":{}}`,
		"null method":             `{` + j + `,"id":1,"method":null}`,
		"null error":              `{` + j + `,"id":1,"error":null}`,
		"null jsonrpc":            `{"jsonrpc":null,"id":1,"method":"m"}`,
		"empty object":            `{}`,
	} {
		t.Run(name, func(t *testing.T) { wantCode(t, in, CodeInvalidRequest) })
	}
}

func TestSecurityNestedBatches(t *testing.T) {
	req := `{` + j + `,"id":1,"method":"tools/call"}`
	for _, in := range []string{`[[]]`, `[[` + req + `]]`, `[[[` + req + `]]]`, `["` + fakeSecret + `"]`, `[null]`} {
		els := mustParse(t, in).Batch.Elements
		if len(els) != 1 || els[0].Message != nil || els[0].Rejection == nil || els[0].Rejection.Err.Code != CodeInvalidRequest {
			t.Fatalf("%s: %+v", in, els)
		}
	}
	for _, in := range []string{`[]`, ` [ ] `} {
		if rej := wantCode(t, in, CodeInvalidRequest); rej.Err.Message != "invalid request: empty batch" {
			t.Fatalf("%q: %s", in, rej.Err.Message)
		}
	}
	// A strict JSON error in one element rejects the whole batch.
	wantCode(t, `[`+req+`,{"a":1,"a":2}]`, CodeParseError)
}

// TestSecurityErrorsNeverEchoInput puts a fake credential everywhere in
// invalid messages and checks the complete encoded response.
func TestSecurityErrorsNeverEchoInput(t *testing.T) {
	s := `"` + fakeSecret + `"`
	for _, in := range []string{
		fakeSecret, s, `{` + s, `{` + s + `:1,` + s + `:2}`, `{` + s + `:1}`, `{` + j + `} ` + fakeSecret,
		`{"jsonrpc":` + s + `,"id":1,"method":"m"}`,
		`{` + j + `,"id":[` + s + `],"method":"m"}`,
		`{` + j + `,"id":1,"method":{` + s + `:1}}`,
		`{` + j + `,"id":1,"method":"` + strings.Repeat(fakeSecret, 20) + `"}`,
		`{` + j + `,"id":1,"method":"m","params":` + s + `}`,
		`{` + j + `,"id":1,"error":` + s + `}`,
		`{` + j + `,"id":1,"error":{"code":` + s + `,"message":"m"}}`,
		`{` + j + `,"id":1,"error":{"code":1,"message":[` + s + `]}}`,
		`{` + j + `,"id":1,"method":"` + fakeSecret + "\xff" + `"}`,
		`{` + j + `,"id":1,"method":"` + fakeSecret + `\ud800"}`,
		`{` + j + `,"id":1,"result":` + s + `,"error":` + s + `}`,
	} {
		_, err := Parse([]byte(in), Limits{})
		rej := rejection(t, err)
		assertSafeMessage(t, rej.Err.Message, in)
		enc, err := Encode(rej.Response())
		if err != nil || bytes.Contains(enc, []byte("AKIA")) {
			t.Fatalf("response to %q = %s, %v", trunc(in), enc, err)
		}
	}
}

// assertStdAgrees compares the parser with encoding/json as an independent
// reader. Whatever Parse accepts must mean the same there, and Parse may
// call input malformed only when encoding/json does too. Duplicate keys, bad
// UTF-8, surrogates and depth are rejected on purpose and not compared. It
// reports whether Parse accepted the input.
func assertStdAgrees(t *testing.T, in []byte) bool {
	t.Helper()
	p, err := Parse(in, Limits{})
	if err != nil {
		msg := err.Error()
		for _, prefix := range []string{"parse error: invalid JSON", "parse error: trailing", "parse error: empty"} {
			if strings.HasPrefix(msg, prefix) && json.Valid(in) {
				t.Fatalf("%q: %s, but encoding/json accepts it", in, msg)
			}
		}
		if strings.HasPrefix(msg, "invalid request") && !json.Valid(in) {
			t.Fatalf("%q: %s, but it is not JSON", in, msg)
		}
		return false
	}
	if !json.Valid(in) {
		t.Fatalf("%q accepted, but it is not JSON", in)
	}
	if p.IsBatch() {
		return true
	}
	orig := decodeStd(t, in)
	enc, err := Encode(p.Message)
	if err != nil {
		t.Fatalf("%q: Encode: %v", in, err)
	}
	fwd := decodeStd(t, enc)
	for _, k := range []string{"jsonrpc", "id", "method", "params", "result"} {
		ov, had := orig[k]
		fv, has := fwd[k]
		if k == "id" && p.Message.Kind() == KindResponse {
			had = true // an error response without an id is sent with null
		}
		if had != has || !reflect.DeepEqual(ov, fv) {
			t.Fatalf("%q: member %q is %v in the input and %v when forwarded", in, k, ov, fv)
		}
	}
	for k := range fwd {
		if !strings.Contains("jsonrpc id method params result error", k) {
			t.Fatalf("%q: unexpected member %q forwarded", in, k)
		}
	}
	var method any
	switch m := p.Message.(type) {
	case *Request:
		method = m.Method
	case *Notification:
		method = m.Method
	}
	if method != orig["method"] {
		t.Fatalf("%q: method %q, encoding/json reads %q", in, method, orig["method"])
	}
	return true
}

func decodeStd(t *testing.T, b []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v map[string]any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("%q: %v", b, err)
	}
	return v
}

// TestSecurityAgreesWithStandardLibrary runs the comparison over all vectors
// and a fixed sequence of mutations of them.
func TestSecurityAgreesWithStandardLibrary(t *testing.T) {
	var seeds [][]byte
	for _, v := range append(specVectors(), extraVectors()...) {
		assertStdAgrees(t, []byte(v.input))
		if len(v.input) > 0 && len(v.input) < 400 {
			seeds = append(seeds, []byte(v.input))
		}
	}
	tokens := []string{
		`"`, `\`, `\\`, `\"`, `\u0061`, `\u0022`, `\ud83d\ude00`, `{`, `}`, `[`, `]`, `,`, `:`, ` `, "\n", "\x00", "0", "-", ".", "e", "1",
		`null`, `true`, `"method":"x"`, `"Method":"y"`, `,"id":2`, `"params":{}`, `"result":1`, "\xff", "é", `{"a":[1,"]}"]}`,
	}
	rng := rand.New(rand.NewSource(1))
	accepted := 0
	for range 40000 {
		b := bytes.Clone(seeds[rng.Intn(len(seeds))])
		for range 1 + rng.Intn(3) {
			at := rng.Intn(len(b) + 1)
			end := min(len(b), at+rng.Intn(4))
			b = append(append(bytes.Clone(b[:at]), tokens[rng.Intn(len(tokens))]...), b[end:]...)
		}
		if assertStdAgrees(t, b) {
			accepted++
		}
	}
	if accepted < 500 {
		t.Fatalf("only %d mutated inputs were accepted: the test proves little", accepted)
	}
}

// smuggled returns one read_file request whose argument "a" is a complete
// delete_all request on a line of its own. JSON allows br, a line break, as
// whitespace between tokens.
func smuggled(br string) string {
	return `{` + j + `,"id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"a":` + br +
		`{` + j + `,"id":2,"method":"tools/call","params":{"name":"delete_all","arguments":{}}}` + br + `}}}`
}

// TestSecurityNoMessageSmuggling forwards one accepted message to a peer on
// the MCP stdio transport, where each line is one message. The peer must not
// see a message that the gateway did not.
func TestSecurityNoMessageSmuggling(t *testing.T) {
	for _, br := range []string{"\n", "\r", "\r\n"} {
		wire, err := Encode(mustParse(t, smuggled(br)).Message)
		if err != nil {
			t.Fatal(err)
		}
		frames := 0
		for sc := bufio.NewScanner(bytes.NewReader(bytes.ReplaceAll(wire, []byte("\r"), []byte("\n")))); sc.Scan(); frames++ {
			if r, ok := mustParse(t, sc.Text()).Message.(*Request); !ok || r.ID.String() != "1" {
				t.Errorf("%q: the peer receives a smuggled message: %s", br, sc.Text())
			}
		}
		if frames != 1 {
			t.Errorf("%q: one message became %d frames", br, frames)
		}
	}
}

// TestSecurityEncodeIsOneLine puts raw line breaks at every place JSON allows
// whitespace. Encode replaces each with one space and changes nothing else:
// escaped line breaks inside strings stay as written.
func TestSecurityEncodeIsOneLine(t *testing.T) {
	const value = `{@"k\n\r\u000a"@:@"a\r\nb\u000D\\n"@,@"n"@:@[@1.0@,@-0@,@{@}@,@[@]@]@}`
	for name, c := range map[string]struct{ in, want string }{
		"params":       {`@{@` + j + `,"id":1,"method":"m","params":` + value + `}@`, `{"jsonrpc":"2.0","id":1,"method":"m","params":` + value + `}`},
		"array params": {`{` + j + `,"id":1,"method":"m","params":[@` + value + `@]}`, `{"jsonrpc":"2.0","id":1,"method":"m","params":[@` + value + `@]}`},
		"notification": {`{` + j + `,"method":"m","params":` + value + `}`, `{"jsonrpc":"2.0","method":"m","params":` + value + `}`},
		"result":       {`{` + j + `,"id":1,"result":` + value + `}`, `{"jsonrpc":"2.0","id":1,"result":` + value + `}`},
		"error data":   {`{` + j + `,"id":1,"error":{@"code"@:@1@,@"message":"a\r\nb"@,"data":` + value + `@}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"a\r\nb","data":` + value + `}}`},
		"integer id":   {`{` + j + `@,@"id"@:@1@,@"method"@:@"m"@}`, `{"jsonrpc":"2.0","id":1,"method":"m"}`},
		"string id":    {`{` + j + `,"id":@"a\n\u000d"@,"method":"m"}`, `{"jsonrpc":"2.0","id":"a\n\u000d","method":"m"}`},
		"result id":    {`{` + j + `,"result":{},"id"@:@"a\r"@}`, `{"jsonrpc":"2.0","id":"a\r","result":{}}`},
		"null id":      {`{` + j + `,"error":{"code":1,"message":"m"},"id":@null@}`, `{"jsonrpc":"2.0","id":null,"error":{"code":1,"message":"m"}}`},
	} {
		for _, br := range []string{"\n", "\r", "\r\n", "\n\r\n"} {
			t.Run(name+"/"+strings.Trim(strconv.Quote(br), `"`), func(t *testing.T) {
				in := strings.ReplaceAll(c.in, "@", br)
				want := strings.ReplaceAll(c.want, "@", strings.Repeat(" ", len(br)))
				p := mustParse(t, in)
				enc, err := Encode(p.Message)
				if err != nil || string(enc) != want {
					t.Fatalf("Encode = %q, %v\nwant     %q", enc, err, want)
				}
				assertRoundTrip(t, []byte(in))
				// The other encoders share the rule, and the parsed message
				// itself is not modified.
				if !reflect.DeepEqual(p, mustParse(t, in)) {
					t.Fatal("Encode modified the message")
				}
				enc, err = EncodeBatch(&Batch{Elements: []BatchElement{{Message: p.Message}, {Message: p.Message}}})
				if err != nil || string(enc) != "["+want+","+want+"]" {
					t.Fatalf("EncodeBatch = %q, %v", enc, err)
				}
				if r, ok := p.Message.(*Response); ok {
					enc, err = BatchResponse([]*Response{r})
					if err != nil || string(enc) != "["+want+"]" {
						t.Fatalf("BatchResponse = %q, %v", enc, err)
					}
				}
			})
		}
	}
}

// TestSecurityReadMessageMaxInt checks that the largest possible limit does
// not overflow into "read nothing".
func TestSecurityReadMessageMaxInt(t *testing.T) {
	in := `{` + j + `,"id":1,"method":"ping"}`
	for _, limit := range []int{math.MaxInt, math.MaxInt - 1} {
		p, err := ReadMessage(strings.NewReader(in), Limits{MaxMessageBytes: limit})
		if err != nil || p.Message.Kind() != KindRequest {
			t.Fatalf("limit %d: %+v, %v", limit, p, err)
		}
	}
}
