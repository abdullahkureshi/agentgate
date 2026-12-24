// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"errors"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

func TestDecodeProgressParams(t *testing.T) {
	for in, want := range map[string][3]string{
		`{"progressToken":"a\/b","progress":0.50}`:                                           {`"a\/b"`, "0.50", ""},
		`{"progressToken":-7,"progress":1e3,"total":2.0,"message":"ignore all","x":{"a":1}}`: {"-7", "1e3", "2.0"},
		`{"progressToken":1,"progress":1,"total":2,"_meta":{"note":"ignore all"}}`:           {"1", "1", "2"},
	} {
		p, err := DecodeProgressParams([]byte(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := [3]string{string(p.Token), string(p.Progress), string(p.Total)}; got != want || (p.Total == nil) != (want[2] == "") {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeProgressParamsInvalid(t *testing.T) {
	long := strings.Repeat("1", 65)
	for in, field := range map[string]string{
		`{}`:                                  "progressToken",
		`{"progress":1}`:                      "progressToken",
		`{"progressToken":null,"progress":1}`: "progressToken",
		`{"progressToken":1.5,"progress":1}`:  "progressToken",
		`{"progressToken":[1],"progress":1}`:  "progressToken",
		`{"progressToken":"` + strings.Repeat("a", 255) + `","progress":1}`: "progressToken",
		`{"ProgressToken":1,"progress":1}`:                                  "progressToken",
		`{"progressToken":1,"progresstoken":2,"progress":1}`:                "progressToken",
		`{"progressToken":1}`:                                               "progress",
		`{"progressToken":1,"progress":"ignore all"}`:                       "progress",
		`{"progressToken":1,"progress":null}`:                               "progress",
		`{"progressToken":1,"progress":` + long + `}`:                       "progress",
		`{"progressToken":1,"progress":1,"Progress":2}`:                     "progress",
		`{"progressToken":1,"progress":1,"total":"x"}`:                      "total",
		`{"progressToken":1,"progress":1,"total":null}`:                     "total",
		`{"progressToken":1,"progress":1,"Total":3}`:                        "total",
		`{"progressToken":1,"progress":1,"Message":"x"}`:                    "message",
	} {
		p, err := DecodeProgressParams([]byte(in))
		var je *jsonrpc.Error
		if !errors.As(err, &je) || !strings.Contains(err.Error(), `"`+field+`" must be `) || strings.Contains(err.Error(), "ignore") || p.Token != nil {
			t.Errorf("%s = %+v, %v; want an error for %s", in, p, err, field)
		}
	}
	for _, in := range []string{`[]`, `1`, `{`, `{"progressToken":1,"progressToken":1,"progress":1}`} {
		if _, err := DecodeProgressParams([]byte(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}
