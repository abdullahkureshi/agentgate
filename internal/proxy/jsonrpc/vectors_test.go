// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import "strings"

// vector is one parser test vector. code 0 means the input parses; kind is then the expected
// message kind (0 for a batch). id is the expected rejection ID token.
type vector struct {
	name  string
	input string
	code  int
	id    string
	kind  Kind
}

const j = `"jsonrpc":"2.0"`

func deepArrays(n int) string {
	return strings.Repeat("[", n) + strings.Repeat("]", n)
}

// specVectors returns the vectors V1-V8, E1-E9, R1-R13 and B1-B5. R14 and
// the depth boundaries are built in their own tests because of their size.
func specVectors() []vector {
	return []vector{
		{name: "V1", input: `{` + j + `,"id":1,"method":"tools/list"}`, kind: KindRequest},
		{name: "V2", input: `{` + j + `,"id":"a-1","method":"tools/call","params":{"name":"read_file","arguments":{ "path" : "/w/x" }}}`, kind: KindRequest},
		{name: "V3", input: `{` + j + `,"method":"notifications/initialized"}`, kind: KindNotification},
		{name: "V4", input: `{` + j + `,"id":1,"result":{}}`, kind: KindResponse},
		{name: "V5", input: `{` + j + `,"id":null,"error":{"code":-32700,"message":"Parse error"}}`, kind: KindResponse},
		{name: "V6", input: `{` + j + `,"id":2,"error":{"code":-32602,"message":"m","data":{"x":[1]}}}`, kind: KindResponse},
		{name: "V7", input: `{` + j + `,"id":9007199254740993,"method":"ping"}`, kind: KindRequest},
		{name: "V8", input: `{` + j + `,"id":1,"method":"ping","extra":true}`, kind: KindRequest},

		{name: "E1/empty", input: ``, code: CodeParseError, id: "null"},
		{name: "E1/spaces", input: `   `, code: CodeParseError, id: "null"},
		{name: "E2", input: `{` + j + `,"id":1,"method":`, code: CodeParseError, id: "null"},
		{name: "E3", input: `{` + j + `,"id":1,"method":"ping"} {}`, code: CodeParseError, id: "null"},
		{name: "E4", input: `{` + j + `,"id":1,"method":"p","method":"q"}`, code: CodeParseError, id: "null"},
		{name: "E5", input: `{` + j + `,"id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":1,"\u0061":2}}}`, code: CodeParseError, id: "null"},
		{name: "E5/plain", input: `{` + j + `,"id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":1,"a":2}}}`, code: CodeParseError, id: "null"},
		{name: "E6", input: `{` + j + `,"id":1,"method":"p` + "\xff" + `"}`, code: CodeParseError, id: "null"},
		{name: "E7", input: `{` + j + `,"id":1,"method":"\ud800"}`, code: CodeParseError, id: "null"},
		{name: "E7/low", input: `{` + j + `,"id":1,"method":"\udc00"}`, code: CodeParseError, id: "null"},
		{name: "E8", input: "\xef\xbb\xbf{" + j + `,"id":1,"method":"tools/list"}`, code: CodeParseError, id: "null"},
		{name: "E9", input: `{` + j + `,"id":1,"method":"m","params":[` + deepArrays(64) + `]}`, code: CodeParseError, id: "null"},

		{name: "R1/number", input: `1`, code: CodeInvalidRequest, id: "null"},
		{name: "R1/string", input: `"x"`, code: CodeInvalidRequest, id: "null"},
		{name: "R1/null", input: `null`, code: CodeInvalidRequest, id: "null"},
		{name: "R2", input: `{"id":1,"method":"ping"}`, code: CodeInvalidRequest, id: "1"},
		{name: "R3", input: `{"jsonrpc":2.0,"id":1,"method":"ping"}`, code: CodeInvalidRequest, id: "1"},
		{name: "R4", input: `{"jsonrpc":"1.0","id":1,"method":"ping"}`, code: CodeInvalidRequest, id: "1"},
		{name: "R5", input: `{` + j + `,"id":null,"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "R6", input: `{` + j + `,"id":1.5,"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "R7", input: `{` + j + `,"id":true,"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "R8/empty", input: `{` + j + `,"id":1,"method":""}`, code: CodeInvalidRequest, id: "1"},
		{name: "R8/number", input: `{` + j + `,"id":1,"method":5}`, code: CodeInvalidRequest, id: "1"},
		{name: "R9", input: `{` + j + `,"id":1,"method":"ping","params":"s"}`, code: CodeInvalidRequest, id: "1"},
		{name: "R10", input: `{` + j + `,"id":1,"result":{},"error":{"code":1,"message":"m"}}`, code: CodeInvalidRequest, id: "1"},
		{name: "R11", input: `{` + j + `,"id":1}`, code: CodeInvalidRequest, id: "1"},
		{name: "R12", input: `{` + j + `,"id":null,"result":{}}`, code: CodeInvalidRequest, id: "null"},
		{name: "R13", input: `{` + j + `,"id":1,"error":{"code":"x","message":"m"}}`, code: CodeInvalidRequest, id: "1"},

		{name: "B1", input: `[]`, code: CodeInvalidRequest, id: "null"},
		{name: "B2", input: `[{` + j + `,"id":1,"method":"tools/list"},{` + j + `,"method":"notifications/initialized"}]`},
		{name: "B3", input: `[1,{` + j + `,"id":1,"method":"tools/list"}]`},
		{name: "B5", input: `[{` + j + `,"method":"notifications/initialized"},{` + j + `,"method":"notifications/initialized"}]`},
	}
}

// extraVectors are further edge cases of the syntax and envelope rules.
func extraVectors() []vector {
	return []vector{
		{name: "case/Method", input: `{` + j + `,"id":1,"Method":"x"}`, code: CodeInvalidRequest, id: "1"},
		{name: "case/JSONRPC", input: `{"JSONRPC":"2.0","id":1,"method":"x"}`, code: CodeInvalidRequest, id: "1"},
		{name: "version/space", input: `{"jsonrpc":"2.0 ","id":1,"method":"x"}`, code: CodeInvalidRequest, id: "1"},
		{name: "version/escaped", input: `{"jsonrpc":"\u0032.0","id":1,"method":"x"}`, kind: KindRequest},
		{name: "id/exp", input: `{` + j + `,"id":1e3,"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "id/object", input: `{` + j + `,"id":{},"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "id/array", input: `{` + j + `,"id":[],"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "id/minus-zero", input: `{` + j + `,"id":-0,"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "id/21digits", input: `{` + j + `,"id":123456789012345678901,"method":"ping"}`, code: CodeInvalidRequest, id: "null"},
		{name: "id/negative", input: `{` + j + `,"id":-7,"method":"ping"}`, kind: KindRequest},
		{name: "id/zero", input: `{` + j + `,"id":0,"method":"ping"}`, kind: KindRequest},
		{name: "id/numeric-string", input: `{` + j + `,"id":"01","method":"ping"}`, kind: KindRequest},
		{name: "id/20digits", input: `{` + j + `,"id":18446744073709551616,"method":"ping"}`, kind: KindRequest},
		{name: "method/with-result", input: `{` + j + `,"id":1,"method":"x","result":{}}`, code: CodeInvalidRequest, id: "1"},
		{name: "method/with-error", input: `{` + j + `,"id":1,"method":"x","error":{"code":1,"message":"m"}}`, code: CodeInvalidRequest, id: "1"},
		{name: "params/null", input: `{` + j + `,"id":1,"method":"x","params":null}`, code: CodeInvalidRequest, id: "1"},
		{name: "params/array", input: `{` + j + `,"id":1,"method":"x","params":[1,2]}`, kind: KindRequest},
		{name: "notification/bad-params", input: `{` + j + `,"method":"x","params":3}`, code: CodeInvalidRequest, id: "null"},
		{name: "notification/params", input: `{` + j + `,"method":"notifications/progress","params":{"progress":1}}`, kind: KindNotification},
		{name: "error/no-id", input: `{` + j + `,"error":{"code":-32600,"message":"m"}}`, kind: KindResponse},
		{name: "error/bad-id", input: `{` + j + `,"id":1.5,"error":{"code":-32600,"message":"m"}}`, code: CodeInvalidRequest, id: "null"},
		{name: "error/not-object", input: `{` + j + `,"id":1,"error":"x"}`, code: CodeInvalidRequest, id: "1"},
		{name: "error/code-float", input: `{` + j + `,"id":1,"error":{"code":1.0,"message":"m"}}`, code: CodeInvalidRequest, id: "1"},
		{name: "error/code-huge", input: `{` + j + `,"id":1,"error":{"code":99999999999999999999,"message":"m"}}`, code: CodeInvalidRequest, id: "1"},
		{name: "error/no-code", input: `{` + j + `,"id":1,"error":{"message":"m"}}`, code: CodeInvalidRequest, id: "1"},
		{name: "error/no-message", input: `{` + j + `,"id":1,"error":{"code":1}}`, code: CodeInvalidRequest, id: "1"},
		{name: "error/extra-member", input: `{` + j + `,"id":1,"error":{"code":1,"message":"m","extra":2}}`, kind: KindResponse},
		{name: "result/string-id", input: `{` + j + `,"id":"x","result":[1,"2",null,true,false,-1.5e+3]}`, kind: KindResponse},
		{name: "result/no-id", input: `{` + j + `,"result":{}}`, code: CodeInvalidRequest, id: "null"},
		{name: "ws/crlf", input: "\r\n\t {" + j + `,"id":1,"method":"ping"}` + " \r\n", kind: KindRequest},
		{name: "string/nul", input: `{` + j + `,"id":1,"method":"m","params":{"a":"\u0000 \/ \" \\ \b\f\n\r\t"}}`, kind: KindRequest},
		{name: "string/deep-in-string", input: `{` + j + `,"id":1,"method":"m","params":{"a":"` + strings.Repeat("[", 200) + `"}}`, kind: KindRequest},
		{name: "string/emoji", input: `{` + j + `,"id":1,"method":"m","params":{"a":"😀 \ud83d\ude00 é"}}`, kind: KindRequest},
		{name: "string/control", input: "{" + j + `,"id":1,"method":"m` + "\x01" + `"}`, code: CodeParseError, id: "null"},
		{name: "string/bad-escape", input: `{` + j + `,"id":1,"method":"\x"}`, code: CodeParseError, id: "null"},
		{name: "string/short-unicode", input: `{` + j + `,"id":1,"method":"\u12"}`, code: CodeParseError, id: "null"},
		{name: "string/high-then-high", input: `{` + j + `,"id":1,"method":"\ud800\ud800"}`, code: CodeParseError, id: "null"},
		{name: "string/surrogate-pair", input: `{` + j + `,"id":1,"method":"\uD83D\uDE00"}`, kind: KindRequest},
		{name: "utf8/overlong", input: "{" + j + `,"id":1,"method":"` + "\xc0\xaf" + `"}`, code: CodeParseError, id: "null"},
		{name: "utf8/encoded-surrogate", input: "{" + j + `,"id":1,"method":"` + "\xed\xa0\x80" + `"}`, code: CodeParseError, id: "null"},
		{name: "utf8/outside-string", input: "{" + j + `,"id":1,"method":"m"` + "\xc3\xa9" + `}`, code: CodeParseError, id: "null"},
		{name: "utf8/bad-outside-string", input: "\xff", code: CodeParseError, id: "null"},
		{name: "dup/top-level-escaped", input: `{` + j + `,"id":1,"method":"p","m\u0065thod":"q"}`, code: CodeParseError, id: "null"},
		{name: "dup/case-differs", input: `{` + j + `,"id":1,"method":"p","params":{"a":1,"A":2}}`, kind: KindRequest},
		{name: "dup/many-keys", input: `{` + j + `,"id":1,"method":"p","params":{` + manyKeys(40, true) + `}}`, code: CodeParseError, id: "null"},
		{name: "many-keys", input: `{` + j + `,"id":1,"method":"p","params":{` + manyKeys(40, false) + `}}`, kind: KindRequest},
		{name: "syntax/leading-zero", input: `{` + j + `,"id":01,"method":"p"}`, code: CodeParseError, id: "null"},
		{name: "syntax/bad-literal", input: `{` + j + `,"id":1,"method":"p","params":[tru]}`, code: CodeParseError, id: "null"},
		{name: "syntax/minus", input: `[-]`, code: CodeParseError, id: "null"},
		{name: "syntax/frac", input: `[1.]`, code: CodeParseError, id: "null"},
		{name: "syntax/exp", input: `[1e]`, code: CodeParseError, id: "null"},
		{name: "syntax/trailing-comma", input: `{"a":1,}`, code: CodeParseError, id: "null"},
		{name: "syntax/array-trailing-comma", input: `[1,]`, code: CodeParseError, id: "null"},
		{name: "syntax/missing-colon", input: `{"a" 1}`, code: CodeParseError, id: "null"},
		{name: "syntax/key-not-string", input: `{a:1}`, code: CodeParseError, id: "null"},
		{name: "syntax/unclosed-array", input: `[1`, code: CodeParseError, id: "null"},
		{name: "syntax/unclosed-object", input: `{"a":1`, code: CodeParseError, id: "null"},
		{name: "syntax/unclosed-string", input: `{"a`, code: CodeParseError, id: "null"},
		{name: "syntax/array-bad-sep", input: `[1 2]`, code: CodeParseError, id: "null"},
		{name: "syntax/object-bad-sep", input: `{"a":1 "b":2}`, code: CodeParseError, id: "null"},
		{name: "syntax/backslash-end", input: `"\`, code: CodeParseError, id: "null"},
		{name: "syntax/single-quote", input: `{'a':1}`, code: CodeParseError, id: "null"},
		{name: "syntax/key-then-end", input: `{"a"`, code: CodeParseError, id: "null"},
		{name: "syntax/value-end", input: `{"a":`, code: CodeParseError, id: "null"},
		{name: "batch/elements", input: `[{` + j + `,"id":1,"method":"ping"},{"id":2,"method":"ping"},{` + j + `,"id":3,"result":{}}]`},
	}
}

func manyKeys(n int, dup bool) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"k`)
		b.WriteString(strings.Repeat("x", i))
		b.WriteString(`":1`)
	}
	if dup {
		b.WriteString(`,"k` + strings.Repeat("x", n/2) + `":2`)
	}
	return b.String()
}
