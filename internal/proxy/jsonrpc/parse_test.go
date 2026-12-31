// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// mustParse parses b with the default limits and fails the test on error.
func mustParse(t *testing.T, b string) Parsed {
	t.Helper()
	p, err := Parse([]byte(b), Limits{})
	if err != nil {
		t.Fatalf("Parse(%q) error = %v", trunc(b), err)
	}
	return p
}

func trunc(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

// rejection asserts that err is a *Rejection and returns it.
func rejection(t *testing.T, err error) *Rejection {
	t.Helper()
	var rej *Rejection
	if !errors.As(err, &rej) {
		t.Fatalf("error %v (%T) is not a *Rejection", err, err)
	}
	return rej
}

func TestVectors(t *testing.T) {
	for _, v := range append(specVectors(), extraVectors()...) {
		t.Run(v.name, func(t *testing.T) {
			p, err := Parse([]byte(v.input), Limits{})
			if v.code != 0 {
				if err == nil {
					t.Fatalf("Parse succeeded, want code %d", v.code)
				}
				rej := rejection(t, err)
				if rej.Err.Code != v.code {
					t.Fatalf("code = %d (%s), want %d", rej.Err.Code, rej.Err.Message, v.code)
				}
				if got := string(rej.Response().ID.Raw()); got != v.id {
					t.Fatalf("id = %s, want %s", got, v.id)
				}
				assertSafeMessage(t, rej.Err.Message, v.input)
				return
			}
			if err != nil {
				t.Fatalf("Parse error = %v", err)
			}
			if v.kind == 0 {
				if !p.IsBatch() {
					t.Fatalf("not a batch")
				}
				return
			}
			if p.IsBatch() || p.Message.Kind() != v.kind {
				t.Fatalf("kind = %v, want %v", p.Message, v.kind)
			}
			assertRoundTrip(t, []byte(v.input))
		})
	}
}

// oneLine returns p with every raw CR and LF in its raw values replaced by a
// space: what Parse must return for the encoded form of p.
func oneLine(p Parsed) Parsed {
	raw := func(v json.RawMessage) json.RawMessage {
		if v == nil {
			return nil
		}
		return bytes.ReplaceAll(bytes.ReplaceAll(v, []byte("\n"), []byte(" ")), []byte("\r"), []byte(" "))
	}
	msg := func(m Message) Message {
		switch m := m.(type) {
		case *Request:
			return &Request{ID: m.ID, Method: m.Method, Params: raw(m.Params)}
		case *Notification:
			return &Notification{Method: m.Method, Params: raw(m.Params)}
		case *Response:
			r := &Response{ID: m.ID, Result: raw(m.Result)}
			if m.Error != nil {
				r.Error = &Error{Code: m.Error.Code, Message: m.Error.Message, Data: raw(m.Error.Data)}
			}
			return r
		default:
			return nil
		}
	}
	if !p.IsBatch() {
		return Parsed{Message: msg(p.Message)}
	}
	b := &Batch{Elements: make([]BatchElement, len(p.Batch.Elements))}
	for i, e := range p.Batch.Elements {
		b.Elements[i] = BatchElement{Message: msg(e.Message), Rejection: e.Rejection}
	}
	return Parsed{Batch: b}
}

// assertSameValues checks with encoding/json that the raw values of a and b
// decode to the same JSON values, numbers compared as written.
func assertSameValues(t testing.TB, a, b Message) {
	t.Helper()
	raws := func(m Message) []json.RawMessage {
		switch m := m.(type) {
		case *Request:
			return []json.RawMessage{m.Params}
		case *Notification:
			return []json.RawMessage{m.Params}
		case *Response:
			if m.Error != nil {
				return []json.RawMessage{m.Error.Data}
			}
			return []json.RawMessage{m.Result}
		default:
			return nil
		}
	}
	decode := func(v json.RawMessage) (out any) {
		if v == nil {
			return nil
		}
		d := json.NewDecoder(bytes.NewReader(v))
		d.UseNumber()
		if err := d.Decode(&out); err != nil {
			t.Fatalf("encoding/json: %v (%q)", err, trunc(string(v)))
		}
		return out
	}
	ra, rb := raws(a), raws(b)
	if len(ra) != len(rb) {
		t.Fatalf("kinds differ: %T and %T", a, b)
	}
	for i := range ra {
		if (ra[i] == nil) != (rb[i] == nil) || !reflect.DeepEqual(decode(ra[i]), decode(rb[i])) {
			t.Fatalf("value changed:\n%s\n%s", ra[i], rb[i])
		}
	}
}

// assertRoundTrip checks that Encode(Parse(b)) is one line, that it parses
// back to the same message and the same JSON values, with only raw CR and LF
// replaced by spaces, and that Encode is idempotent.
func assertRoundTrip(t testing.TB, b []byte) {
	t.Helper()
	p1, err := Parse(b, Limits{})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	var enc1 []byte
	if p1.IsBatch() {
		enc1, err = EncodeBatch(p1.Batch)
	} else {
		enc1, err = Encode(p1.Message)
	}
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if bytes.ContainsAny(enc1, "\r\n") {
		t.Fatalf("Encode wrote a raw line break: %q", trunc(string(enc1)))
	}
	p2, err := Parse(enc1, Limits{})
	if err != nil {
		t.Fatalf("Parse(Encode): %v (%q)", err, trunc(string(enc1)))
	}
	if !reflect.DeepEqual(oneLine(p1), p2) {
		t.Fatalf("round trip differs:\n%#v\n%#v", p1, p2)
	}
	if p1.IsBatch() {
		for i := range p1.Batch.Elements {
			assertSameValues(t, p1.Batch.Elements[i].Message, p2.Batch.Elements[i].Message)
		}
	} else {
		assertSameValues(t, p1.Message, p2.Message)
	}
	var enc2 []byte
	if p2.IsBatch() {
		enc2, err = EncodeBatch(p2.Batch)
	} else {
		enc2, err = Encode(p2.Message)
	}
	if err != nil || !bytes.Equal(enc1, enc2) {
		t.Fatalf("Encode not idempotent: %v\n%s\n%s", err, enc1, enc2)
	}
}

// messageTemplates is the allowlist of every message this package produces
// Variables are decimal numbers only.
var messageTemplates = regexp.MustCompile(`^(` + strings.Join([]string{
	`parse error: invalid JSON at byte offset [0-9]+`,
	`parse error: empty input`,
	`parse error: byte order mark is not allowed`,
	`parse error: trailing data at byte offset [0-9]+`,
	`parse error: invalid UTF-8 at byte offset [0-9]+`,
	`parse error: unpaired UTF-16 surrogate at byte offset [0-9]+`,
	`parse error: duplicate object key at byte offset [0-9]+`,
	`parse error: nesting depth exceeds [0-9]+`,
	`invalid request: message exceeds size limit of [0-9]+ bytes`,
	`invalid request: message must be a JSON object`,
	`invalid request: message must be a JSON object or array`,
	`invalid request: empty batch`,
	`invalid request: batch exceeds [0-9]+ elements`,
	`invalid request: batch requests are not supported`,
	`invalid request: "jsonrpc" must be "2\.0"`,
	`invalid request: "method" must not appear with "result" or "error"`,
	`invalid request: "method" must be a non-empty string of at most [0-9]+ bytes`,
	`invalid request: "params" must be an object or an array`,
	`invalid request: "id" must be a string or an integer`,
	`invalid request: response must not have both "result" and "error"`,
	`invalid request: response must have "result" or "error"`,
	`invalid request: "error" must be an object`,
	`invalid request: "error\.code" must be an integer`,
	`invalid request: "error\.message" must be a string`,
	`internal error`,
}, "|") + `)$`)

var digitRun = regexp.MustCompile(`[0-9]{8,}`)

// assertSafeMessage checks that msg matches a template, and it contains no
// input substring of 8 bytes or more outside the template text.
func assertSafeMessage(t testing.TB, msg, input string) {
	t.Helper()
	if !messageTemplates.MatchString(msg) {
		t.Fatalf("message %q matches no template", msg)
	}
	// The template match leaves digits as the only variable text. A run of
	// 8 or more digits that also occurs in the input could be an echo.
	for _, run := range digitRun.FindAllString(msg, -1) {
		if strings.Contains(input, run) {
			t.Fatalf("message %q echoes input digits %q", msg, run)
		}
	}
}

func TestV2ArgumentsAndParamsByteExact(t *testing.T) {
	in := `{` + j + `,"id":"a-1","method":"tools/call","params":{"name":"read_file","arguments":{ "path" : "/w/x" }}}`
	p := mustParse(t, in)
	req := p.Message.(*Request)
	want := `{"name":"read_file","arguments":{ "path" : "/w/x" }}`
	if string(req.Params) != want {
		t.Fatalf("params = %s", req.Params)
	}
	if req.ID.String() != "a-1" || string(req.ID.Raw()) != `"a-1"` {
		t.Fatalf("id = %v", req.ID)
	}
	enc, _ := Encode(req)
	if !bytes.Contains(enc, []byte(want)) {
		t.Fatalf("encoded params not byte-exact: %s", enc)
	}
}

func TestV1Fields(t *testing.T) {
	req := mustParse(t, `{`+j+`,"id":1,"method":"tools/list"}`).Message.(*Request)
	if req.Params != nil || req.Method != "tools/list" || req.ID.String() != "1" {
		t.Fatalf("got %+v", req)
	}
}

func TestV5V6ErrorResponses(t *testing.T) {
	r := mustParse(t, `{`+j+`,"id":null,"error":{"code":-32700,"message":"Parse error"}}`).Message.(*Response)
	if !r.ID.IsNull() || r.Error.Code != -32700 || r.Error.Message != "Parse error" || r.Result != nil {
		t.Fatalf("V5 = %+v", r)
	}
	r = mustParse(t, `{`+j+`,"id":2,"error":{"code":-32602,"message":"m","data":{"x":[1]}}}`).Message.(*Response)
	if string(r.Error.Data) != `{"x":[1]}` {
		t.Fatalf("V6 data = %s", r.Error.Data)
	}
	enc, err := Encode(r)
	if err != nil || string(enc) != `{"jsonrpc":"2.0","id":2,"error":{"code":-32602,"message":"m","data":{"x":[1]}}}` {
		t.Fatalf("Encode = %s, %v", enc, err)
	}
}

func TestErrorResponseWithoutIDIsNull(t *testing.T) {
	r := mustParse(t, `{`+j+`,"error":{"code":-32600,"message":"m"}}`).Message.(*Response)
	if !r.ID.IsNull() {
		t.Fatalf("id = %#v, want null", r.ID)
	}
	enc, _ := Encode(r)
	if string(enc) != `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"m"}}` {
		t.Fatalf("Encode = %s", enc)
	}
}

func TestV8UnknownEnvelopeMemberDropped(t *testing.T) {
	p := mustParse(t, `{`+j+`,"id":1,"method":"ping","extra":true}`)
	enc, err := Encode(p.Message)
	if err != nil || string(enc) != `{"jsonrpc":"2.0","id":1,"method":"ping"}` {
		t.Fatalf("Encode = %s, %v", enc, err)
	}
}

func TestEncodeFixedOrder(t *testing.T) {
	p := mustParse(t, `{"params":[1],"method":"m","id":"x",`+j+`}`)
	enc, _ := Encode(p.Message)
	if string(enc) != `{"jsonrpc":"2.0","id":"x","method":"m","params":[1]}` {
		t.Fatalf("Encode = %s", enc)
	}
	p = mustParse(t, `{"result":{"a" : 1},"id":3,`+j+`}`)
	enc, _ = Encode(p.Message)
	if string(enc) != `{"jsonrpc":"2.0","id":3,"result":{"a" : 1}}` {
		t.Fatalf("Encode = %s", enc)
	}
	p = mustParse(t, `{"params":{},"method":"n/x",`+j+`}`)
	enc, _ = Encode(p.Message)
	if string(enc) != `{"jsonrpc":"2.0","method":"n/x","params":{}}` {
		t.Fatalf("Encode = %s", enc)
	}
}

func TestSizeLimit(t *testing.T) {
	// Exactly 1 MiB parses; 1 MiB + 1 is rejected without decoding.
	build := func(n int) []byte {
		head := `{` + j + `,"id":1,"method":"m","params":{"p":"`
		tail := `"}}`
		return []byte(head + strings.Repeat("a", n-len(head)-len(tail)) + tail)
	}
	at := build(DefaultMaxMessageBytes)
	if len(at) != 1048576 {
		t.Fatalf("len = %d", len(at))
	}
	if _, err := Parse(at, Limits{}); err != nil {
		t.Fatalf("1 MiB message: %v", err)
	}
	over := build(DefaultMaxMessageBytes + 1) // R14
	_, err := Parse(over, Limits{})
	rej := rejection(t, err)
	if rej.Err.Code != CodeInvalidRequest || !rej.ID.IsNull() ||
		!strings.Contains(rej.Err.Message, "exceeds size limit of 1048576 bytes") {
		t.Fatalf("rejection = %+v %v", rej.ID, rej.Err)
	}
	// Over the limit, even invalid JSON gets the size error: nothing is decoded.
	_, err = Parse(bytes.Repeat([]byte("{"), DefaultMaxMessageBytes+1), Limits{})
	if rejection(t, err).Err.Code != CodeInvalidRequest {
		t.Fatalf("oversize garbage: %v", err)
	}

	// A custom limit of 1024 is honoured.
	lim := Limits{MaxMessageBytes: 1024}
	if _, err := Parse(build(1024), lim); err != nil {
		t.Fatalf("1024 bytes: %v", err)
	}
	_, err = Parse(build(1025), lim)
	if rej := rejection(t, err); rej.Err.Message != "invalid request: message exceeds size limit of 1024 bytes" {
		t.Fatalf("1025 bytes: %v", err)
	}
}

// countingReader serves n bytes of 'x' and counts what was read.
type countingReader struct {
	remaining int64
	read      int64
}

func (r *countingReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}
	for i := range p {
		p[i] = 'x'
	}
	r.remaining -= int64(len(p))
	r.read += int64(len(p))
	return len(p), nil
}

func TestReadMessageStopsAtLimit(t *testing.T) {
	r := &countingReader{remaining: 100 << 20}
	_, err := ReadMessage(r, Limits{})
	if rejection(t, err).Err.Code != CodeInvalidRequest {
		t.Fatalf("err = %v", err)
	}
	if r.read > DefaultMaxMessageBytes+1 {
		t.Fatalf("read %d bytes, want at most %d", r.read, DefaultMaxMessageBytes+1)
	}
}

// oneByteReader returns one byte per Read call.
type oneByteReader struct{ b []byte }

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.b[0]
	r.b = r.b[1:]
	return 1, nil
}

type failingReader struct{ n int }

var errBoom = errors.New("boom")

func (r *failingReader) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, errBoom
	}
	r.n--
	p[0] = '{'
	return 1, nil
}

func TestReadMessage(t *testing.T) {
	in := `{` + j + `,"id":1,"method":"ping"}`
	p, err := ReadMessage(&oneByteReader{b: []byte(in)}, Limits{})
	if err != nil || p.Message.Kind() != KindRequest {
		t.Fatalf("ReadMessage = %+v, %v", p, err)
	}
	_, err = ReadMessage(&failingReader{n: 3}, Limits{})
	if !errors.Is(err, errBoom) {
		t.Fatalf("read error = %v, want wrapped errBoom", err)
	}
	var rej *Rejection
	if errors.As(err, &rej) {
		t.Fatalf("read error must not be a Rejection")
	}
	_, err = ReadMessage(strings.NewReader("{"), Limits{})
	if !errors.Is(err, ErrParse) {
		t.Fatalf("truncated input = %v", err)
	}
	_, err = ReadMessage(strings.NewReader(in), Limits{MaxDepth: -1})
	if !errors.Is(err, ErrInternal) {
		t.Fatalf("bad limits = %v", err)
	}
}

func nested(depth int) string {
	// The top-level object is depth 1; params adds arrays.
	return `{` + j + `,"id":1,"method":"m","params":` + deepArrays(depth-1) + `}`
}

func TestDepthLimit(t *testing.T) {
	if _, err := Parse([]byte(nested(64)), Limits{}); err != nil {
		t.Fatalf("depth 64: %v", err)
	}
	_, err := Parse([]byte(nested(65)), Limits{})
	rej := rejection(t, err)
	if rej.Err.Code != CodeParseError || rej.Err.Message != "parse error: nesting depth exceeds 64" {
		t.Fatalf("depth 65: %v", err)
	}
	obj := `{"a":` + strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 65)
	if _, err := Parse([]byte(obj), Limits{}); !errors.Is(err, ErrParse) {
		t.Fatalf("object depth 65: %v", err)
	}
	if _, err := Parse([]byte(nested(10)), Limits{MaxDepth: 9}); !errors.Is(err, ErrParse) {
		t.Fatalf("custom depth: %v", err)
	}
}

func TestDeepInputSmallStack(t *testing.T) {
	// 1 MiB of '[' is rejected without stack growth. The goroutine
	// starts with a small stack; a validator that recursed per byte would
	// need gigabytes and crash.
	in := bytes.Repeat([]byte("["), DefaultMaxMessageBytes)
	done := make(chan error, 1)
	go func() {
		_, err := Parse(in, Limits{})
		done <- err
	}()
	if err := <-done; !errors.Is(err, ErrParse) {
		t.Fatalf("err = %v", err)
	}
}

func TestIDs(t *testing.T) {
	for _, tok := range []string{`"abc"`, `0`, `-7`, `9007199254740993`, `18446744073709551616`, `"01"`, `"\u0041"`} {
		in := `{` + j + `,"id":` + tok + `,"method":"ping"}`
		req := mustParse(t, in).Message.(*Request)
		if string(req.ID.Raw()) != tok {
			t.Fatalf("id %s became %s", tok, req.ID.Raw())
		}
		enc, _ := Encode(req)
		if !bytes.Contains(enc, []byte(`"id":`+tok+`,`)) {
			t.Fatalf("encoded id not exact: %s", enc)
		}
		assertRoundTrip(t, []byte(in))
	}
	long := `"` + strings.Repeat("a", 257) + `"`
	for _, tok := range []string{`null`, `1.5`, `1e3`, `true`, long} {
		_, err := Parse([]byte(`{`+j+`,"id":`+tok+`,"method":"ping"}`), Limits{})
		if rej := rejection(t, err); rej.Err.Code != CodeInvalidRequest || !rej.ID.IsNull() {
			t.Fatalf("id %s: %v", trunc(tok), err)
		}
	}
	ok := `"` + strings.Repeat("a", 256) + `"`
	mustParse(t, `{`+j+`,"id":`+ok+`,"method":"ping"}`)

	if StringID("1").Key() == IntID(1).Key() {
		t.Fatal(`Key("1") == Key(1)`)
	}
	s := mustParse(t, `{`+j+`,"id":"1","method":"p"}`).Message.(*Request).ID
	n := mustParse(t, `{`+j+`,"id":1,"method":"p"}`).Message.(*Request).ID
	if s.Key() == n.Key() || s.Key() != StringID("1").Key() || n.Key() != IntID(1).Key() {
		t.Fatalf("keys %q %q", s.Key(), n.Key())
	}
	if got := (mustParse(t, `{`+j+`,"id":"\u0041b","method":"p"}`).Message.(*Request).ID.String()); got != "Ab" {
		t.Fatalf("String() = %q", got)
	}
}

func TestIDAccessors(t *testing.T) {
	var absent ID
	if !absent.IsAbsent() || absent.Raw() != nil || absent.String() != "" || absent.Key() != "" {
		t.Fatal("absent ID accessors")
	}
	if b, _ := absent.MarshalJSON(); string(b) != "null" {
		t.Fatal("absent MarshalJSON")
	}
	null := NullID()
	if !null.IsNull() || null.IsString() || null.IsNumber() || null.Key() != "null" || null.String() != "null" {
		t.Fatal("null ID accessors")
	}
	if b, _ := IntID(-3).MarshalJSON(); string(b) != "-3" {
		t.Fatal("int MarshalJSON")
	}
	if id := StringID("a\"b"); string(id.Raw()) != `"a\"b"` || id.String() != `a"b` {
		t.Fatalf("StringID = %s", id.Raw())
	}
}

func TestDuplicateAndCase(t *testing.T) {
	for _, in := range []string{
		`{` + j + `,"id":1,"method":"p","method":"q"}`,
		`{` + j + `,"id":1,"method":"m","params":{"x":1,"x":1}}`,
		`{` + j + `,"id":1,"method":"m","params":{"arguments":{"a":{"b":[{"c":1,"\u0063":2}]}}}}`,
		`{` + j + `,"id":1,"method":"m","params":{"\/":1,"/":2}}`,
	} {
		if _, err := Parse([]byte(in), Limits{}); !errors.Is(err, ErrParse) {
			t.Fatalf("%s: %v", in, err)
		}
	}
	_, err := Parse([]byte(`{`+j+`,"id":1,"Method":"x"}`), Limits{})
	if !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("Method: %v", err)
	}
}

func TestUTF8(t *testing.T) {
	in := `{` + j + `,"id":1,"method":"m","params":{"t":"😀 émoji ✓ \ud83d\ude00"}}`
	req := mustParse(t, in).Message.(*Request)
	if !bytes.Contains(req.Params, []byte("😀 émoji ✓ \\ud83d\\ude00")) {
		t.Fatalf("params = %s", req.Params)
	}
	assertRoundTrip(t, []byte(in))
}

// TestOversizedBatchIsCheap checks that a batch over the element limit is
// rejected without first building every element.
func TestOversizedBatchIsCheap(t *testing.T) {
	in := []byte("[" + strings.Repeat("1,", DefaultMaxMessageBytes/2-2) + "1]")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := Parse(in, Limits{})
	runtime.ReadMemStats(&after)
	if rej := rejection(t, err); rej.Err.Message != "invalid request: batch exceeds 100 elements" {
		t.Fatalf("rejection = %v", err)
	}
	if got, limit := after.TotalAlloc-before.TotalAlloc, uint64(4*len(in)); got > limit {
		t.Fatalf("rejecting a %d byte batch allocated %d bytes, want at most %d", len(in), got, limit)
	}
}

func TestValidIDToken(t *testing.T) {
	for _, v := range []string{`"a"`, `""`, `0`, `-1`, `9007199254740993`, "\"\\u0041\""} {
		if !ValidIDToken([]byte(v)) {
			t.Errorf("%s rejected", v)
		}
	}
	for _, v := range []string{``, `null`, `true`, `{}`, `[1]`, `1.0`, `1e2`, `-0`, `01`, `1 2`, `"a`, strings.Repeat("1", 21)} {
		if ValidIDToken([]byte(v)) {
			t.Errorf("%s accepted", v)
		}
	}
}

func TestBatches(t *testing.T) {
	p := mustParse(t, `[{`+j+`,"id":1,"method":"tools/list"},{`+j+`,"method":"notifications/initialized"}]`)
	if len(p.Batch.Elements) != 2 || p.Batch.Elements[0].Message.Kind() != KindRequest ||
		p.Batch.Elements[1].Message.Kind() != KindNotification {
		t.Fatalf("B2 = %+v", p.Batch)
	}
	assertRoundTrip(t, []byte(`[{`+j+`,"id":1,"method":"tools/list"},{`+j+`,"method":"notifications/initialized"}]`))
	rb := RejectBatch()
	enc, _ := Encode(rb)
	if string(enc) != `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"invalid request: batch requests are not supported"}}` {
		t.Fatalf("RejectBatch = %s", enc)
	}

	p = mustParse(t, `[1,{`+j+`,"id":1,"method":"tools/list"}]`)
	e0, e1 := p.Batch.Elements[0], p.Batch.Elements[1]
	if e0.Rejection == nil || e0.Rejection.Err.Code != CodeInvalidRequest || !e0.Rejection.ID.IsNull() ||
		e1.Message == nil || e1.Message.Kind() != KindRequest {
		t.Fatalf("B3 = %+v", p.Batch)
	}
	if _, err := EncodeBatch(p.Batch); !errors.Is(err, ErrEncode) {
		t.Fatalf("EncodeBatch with rejection: %v", err)
	}

	p = mustParse(t, `[{"id":7,"method":"x"}]`)
	if rej := p.Batch.Elements[0].Rejection; rej == nil || rej.ID.String() != "7" {
		t.Fatalf("element rejection id = %+v", p.Batch.Elements[0])
	}

	elem := `{` + j + `,"method":"n"}`
	hundred := "[" + strings.TrimSuffix(strings.Repeat(elem+",", 100), ",") + "]"
	if p := mustParse(t, hundred); len(p.Batch.Elements) != 100 {
		t.Fatalf("100 elements")
	}
	_, err := Parse([]byte("["+strings.TrimSuffix(strings.Repeat(elem+",", 101), ",")+"]"), Limits{}) // B4
	if rej := rejection(t, err); rej.Err.Message != "invalid request: batch exceeds 100 elements" || !rej.ID.IsNull() {
		t.Fatalf("B4: %v", err)
	}

	// B5: only notifications, so no response at all.
	p = mustParse(t, `[`+elem+`,`+elem+`]`)
	rs := make([]*Response, len(p.Batch.Elements))
	out, err := BatchResponse(rs)
	if out != nil || err != nil {
		t.Fatalf("B5 BatchResponse = %s, %v", out, err)
	}
	r1, _ := NewResult(IntID(1), []byte(`{}`))
	out, err = BatchResponse([]*Response{nil, r1, p.Batch.Elements[0].Message.(*Notification).respond()})
	if err != nil || string(out) != `[{"jsonrpc":"2.0","id":1,"result":{}}]` {
		t.Fatalf("BatchResponse = %s, %v", out, err)
	}
	r2, _ := NewErrorResponse(ID{}, InternalError())
	out, _ = BatchResponse([]*Response{r1, r2})
	if string(out) != `[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}]` {
		t.Fatalf("BatchResponse = %s", out)
	}
	if _, err := BatchResponse([]*Response{{ID: IntID(1)}}); !errors.Is(err, ErrEncode) {
		t.Fatalf("invalid element: %v", err)
	}
	if _, err := EncodeBatch(nil); !errors.Is(err, ErrEncode) {
		t.Fatal("EncodeBatch(nil)")
	}
	if _, err := EncodeBatch(&Batch{Elements: []BatchElement{{Message: &Request{}}}}); !errors.Is(err, ErrEncode) {
		t.Fatal("EncodeBatch invalid element")
	}
}

// respond returns nil: notifications get no response.
func (*Notification) respond() *Response { return nil }

func TestLimits(t *testing.T) {
	if err := DefaultLimits().Validate(); err != nil {
		t.Fatal(err)
	}
	for _, l := range []Limits{
		{MaxMessageBytes: -1}, {MaxDepth: -1}, {MaxBatchElements: -1}, {MaxIDBytes: -1},
		{MaxMethodBytes: -1}, {MaxDepth: MaxDepthCeiling + 1},
	} {
		if !errors.Is(l.Validate(), ErrInvalidLimits) {
			t.Fatalf("%+v valid", l)
		}
		_, err := Parse([]byte(`{}`), l)
		if rej := rejection(t, err); rej.Err.Code != CodeInternalError || rej.Err.Message != "internal error" {
			t.Fatalf("%+v: %v", l, err)
		}
	}
	got, _ := Limits{}.withDefaults()
	if got != DefaultLimits() {
		t.Fatalf("defaults = %+v", got)
	}
	// Small custom limits on IDs and methods.
	lim := Limits{MaxIDBytes: 2, MaxMethodBytes: 3}
	if _, err := Parse([]byte(`{`+j+`,"id":"abc","method":"m"}`), lim); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("id limit: %v", err)
	}
	_, err := Parse([]byte(`{`+j+`,"id":1,"method":"abcd"}`), lim)
	if rej := rejection(t, err); rej.Err.Message != `invalid request: "method" must be a non-empty string of at most 3 bytes` {
		t.Fatalf("method limit: %v", err)
	}
	if _, err := Parse([]byte(`[{`+j+`,"method":"n"},{`+j+`,"method":"n"}]`), Limits{MaxBatchElements: 1}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("batch limit: %v", err)
	}
}

func TestErrorsIs(t *testing.T) {
	_, err := Parse([]byte(`{`), Limits{})
	if !errors.Is(err, ErrParse) || errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("errors.Is: %v", err)
	}
	if !errors.Is(MethodNotFound(), ErrMethodNotFound) || !errors.Is(InvalidParams("x"), ErrInvalidParams) ||
		!errors.Is(InternalError(), ErrInternal) || errors.Is(InternalError(), errBoom) {
		t.Fatal("sentinels")
	}
	e := NewError(-32001, "custom", []byte(`[1]`))
	if e.Code != -32001 || e.Error() != "custom" || string(e.Data) != "[1]" {
		t.Fatalf("NewError = %+v", e)
	}
	var nilErr *Error
	if nilErr.Is(ErrParse) {
		t.Fatal("nil Is")
	}
	rej := &Rejection{Err: ErrInternal}
	if !rej.Response().ID.IsNull() || rej.Error() != "internal error" {
		t.Fatal("Rejection.Response with absent id")
	}
}

func TestKindString(t *testing.T) {
	for k, want := range map[Kind]string{KindRequest: "request", KindNotification: "notification", KindResponse: "response", 0: "unknown"} {
		if k.String() != want {
			t.Fatalf("%d.String() = %s", k, k.String())
		}
	}
}

func TestConstructors(t *testing.T) {
	r, err := NewRequest(StringID("x"), "tools/call", []byte(`{"name":"a"}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.MarshalJSON()
	if err != nil || string(b) != `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"a"}}` {
		t.Fatalf("Marshal = %s, %v", b, err)
	}
	n, err := NewNotification("notifications/initialized", nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := n.MarshalJSON(); string(b) != `{"jsonrpc":"2.0","method":"notifications/initialized"}` {
		t.Fatalf("notification = %s", b)
	}
	res, err := NewResult(IntID(4), []byte(`{"ok":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := res.MarshalJSON(); string(b) != `{"jsonrpc":"2.0","id":4,"result":{"ok":true}}` {
		t.Fatalf("result = %s", b)
	}
	er, err := NewErrorResponse(StringID("q"), InvalidParams(`invalid params: "name" must be a string`))
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := er.MarshalJSON(); string(b) != `{"jsonrpc":"2.0","id":"q","error":{"code":-32602,"message":"invalid params: \"name\" must be a string"}}` {
		t.Fatalf("error = %s", b)
	}

	bad := []func() error{
		func() error { _, err := NewRequest(ID{}, "m", nil); return err },
		func() error { _, err := NewRequest(NullID(), "m", nil); return err },
		func() error { _, err := NewRequest(IntID(1), "", nil); return err },
		func() error { _, err := NewRequest(IntID(1), "m\xff", nil); return err },
		func() error { _, err := NewRequest(IntID(1), "m", []byte(`"s"`)); return err },
		func() error { _, err := NewRequest(IntID(1), "m", []byte(`{"a":1,"a":2}`)); return err },
		func() error { _, err := NewRequest(ID{raw: "1.5"}, "m", nil); return err },
		func() error { _, err := NewNotification("", nil); return err },
		func() error { _, err := NewResult(NullID(), []byte(`{}`)); return err },
		func() error { _, err := NewResult(IntID(1), nil); return err },
		func() error { _, err := NewResult(IntID(1), []byte(`{`)); return err },
		func() error { _, err := NewErrorResponse(IntID(1), nil); return err },
		func() error { _, err := NewErrorResponse(ID{raw: "true"}, InternalError()); return err },
		func() error { _, err := NewErrorResponse(IntID(1), NewError(1, "m", []byte(`{`))); return err },
		func() error { _, err := Encode(nil); return err },
		func() error { _, err := Encode((*Request)(nil)); return err },
		func() error { _, err := Encode((*Notification)(nil)); return err },
		func() error { _, err := Encode((*Response)(nil)); return err },
	}
	for i, f := range bad {
		if err := f(); !errors.Is(err, ErrEncode) {
			t.Fatalf("case %d: err = %v", i, err)
		}
	}
	// Control characters and quotes in a message are escaped, never raw.
	er, _ = NewErrorResponse(IntID(1), NewError(1, "a\"\\\n\r\t\x01\xff", nil))
	b, _ = Encode(er)
	if err := Valid(b, 0); err != nil {
		t.Fatalf("escaped message invalid: %s %v", b, err)
	}
	p, err := Parse(b, Limits{})
	if err != nil || p.Message.(*Response).Error.Message != "a\"\\\n\r\t\x01\ufffd" {
		t.Fatalf("escaped message = %s", b)
	}
}

func TestJSONHelpers(t *testing.T) {
	ms, err := SplitObject([]byte(` { "a" : 1 , "\u0062":[2, {"c":3}] ,"d":"x\"}"} `))
	if err != nil || len(ms) != 3 {
		t.Fatalf("SplitObject = %+v, %v", ms, err)
	}
	if ms[1].Key != "b" || string(ms[1].RawKey) != `"\u0062"` || string(ms[1].Value) != `[2, {"c":3}]` || string(ms[2].Value) != `"x\"}"` {
		t.Fatalf("members = %+v", ms)
	}
	if ms, err := SplitObject([]byte(`{}`)); err != nil || len(ms) != 0 {
		t.Fatalf("empty object: %v %v", ms, err)
	}
	if _, err := SplitObject([]byte(`[]`)); !errors.Is(err, ErrNotObject) {
		t.Fatalf("array: %v", err)
	}
	if _, err := SplitObject([]byte(`{"a":1,"a":2}`)); !errors.Is(err, ErrParse) {
		t.Fatalf("dup: %v", err)
	}
	es, err := SplitArray([]byte(`[1, "a" ,{"b":[true]},null,-2.5e3]`))
	if err != nil || len(es) != 5 || string(es[2]) != `{"b":[true]}` || string(es[4]) != `-2.5e3` {
		t.Fatalf("SplitArray = %q, %v", es, err)
	}
	if es, err := SplitArray([]byte(`[ ]`)); err != nil || es == nil || len(es) != 0 {
		t.Fatalf("empty array: %v %v", es, err)
	}
	if _, err := SplitArray([]byte(`{}`)); !errors.Is(err, ErrNotArray) {
		t.Fatalf("object: %v", err)
	}
	if _, err := SplitArray([]byte(`[`)); !errors.Is(err, ErrParse) {
		t.Fatalf("bad: %v", err)
	}
	if s, ok := UnquoteString([]byte(`"a\u00e9\n\b\f\r\t\/\\\"\ud83d\ude00"`)); !ok || s != "aé\n\b\f\r\t/\\\"😀" {
		t.Fatalf("UnquoteString = %q %v", s, ok)
	}
	for _, bad := range []string{`1`, `"a`, `"\ud800"`, ``} {
		if _, ok := UnquoteString([]byte(bad)); ok {
			t.Fatalf("UnquoteString(%q) ok", bad)
		}
	}
	if string(AppendQuoted([]byte("x"), "a\x7f ")) != "x\"a\x7f \"" {
		t.Fatal("AppendQuoted")
	}
	if err := Valid([]byte(`[[1]]`), 1); !errors.Is(err, ErrParse) {
		t.Fatalf("Valid depth: %v", err)
	}
	if err := Valid([]byte(`[[1]]`), -1); !errors.Is(err, ErrInvalidLimits) {
		t.Fatalf("Valid bad limit: %v", err)
	}
	if err := Valid([]byte(`[[1]]`), 0); err != nil {
		t.Fatalf("Valid: %v", err)
	}
}

func TestUnquoteInvalidTokens(t *testing.T) {
	// unquote is only called on validated tokens; these cover its guards.
	for _, tok := range []string{`x`, `"\`, `"\u12"`, `"\ud800x"`, `"\q"`} {
		if _, ok := unquote([]byte(tok)); ok {
			t.Fatalf("unquote(%q) ok", tok)
		}
	}
	if _, ok := parseID(nil, 10); ok {
		t.Fatal("parseID(nil)")
	}
	if isIntegerToken(nil) || isIntegerToken([]byte("-")) {
		t.Fatal("isIntegerToken")
	}
}

func TestInputMutationAfterParse(t *testing.T) {
	in := []byte(`{` + j + `,"id":"abc","method":"tools/call","params":{"name":"x"}}`)
	req := mustParseBytes(t, in).Message.(*Request)
	for i := range in {
		in[i] = 'Z'
	}
	if string(req.Params) != `{"name":"x"}` || req.ID.String() != "abc" {
		t.Fatalf("parsed message aliases the input: %s", req.Params)
	}
}

func mustParseBytes(t *testing.T, b []byte) Parsed {
	t.Helper()
	p, err := Parse(b, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConcurrentParse(t *testing.T) {
	inputs := specVectors()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, v := range inputs {
				p, err := Parse([]byte(v.input), Limits{})
				if err == nil && !p.IsBatch() {
					_, _ = Encode(p.Message)
				}
			}
		}()
	}
	wg.Wait()
}

func TestIDFromToken(t *testing.T) {
	for tok, key := range map[string]string{`"a\/1"`: "s:a/1", `"1"`: "s:1", `1`: "n:1", `-7`: "n:-7", `18446744073709551615`: "n:18446744073709551615"} {
		id, ok := IDFromToken([]byte(tok))
		if !ok || id.Key() != key || string(id.Raw()) != tok {
			t.Errorf("IDFromToken(%s) = %s, %t; want key %s", tok, id.Key(), ok, key)
		}
	}
	for _, tok := range []string{"", "null", "1.0", "1e2", "-0", "{}", "[1]", "true", `"a`, "123456789012345678901", " 1"} {
		if id, ok := IDFromToken([]byte(tok)); ok || !id.IsAbsent() {
			t.Errorf("IDFromToken(%q) = %v, %t", tok, id, ok)
		}
	}
}

// TestRejectSize: a transport that stops reading gives the answer of Parse.
func TestRejectSize(t *testing.T) {
	_, err := Parse([]byte("{         }"), Limits{MaxMessageBytes: 10})
	var rej *Rejection
	if !errors.As(err, &rej) {
		t.Fatalf("Parse = %v", err)
	}
	want, err := Encode(rej.Response())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Encode(RejectSize(10)); err != nil || string(got) != string(want) {
		t.Errorf("RejectSize = %s, %v, want %s", got, err, want)
	}
}
