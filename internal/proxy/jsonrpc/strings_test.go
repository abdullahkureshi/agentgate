// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"
)

// TestStringsLikeEncodingJSON puts strings together from good and bad escapes.
// Valid accepts nothing that encoding/json refuses, refuses only what this
// package is stricter about, and both read the same text.
func TestStringsLikeEncodingJSON(t *testing.T) {
	good := []string{`\n`, `\"`, `\\`, `\/`, `\b`, `\f`, `\r`, `\t`, `\u0041`, `\ud83d\ude00`, "a", "\u00e9", " ", "{", "\x7f", "\u2028"}
	bad := []string{`\ud83d`, `\ude00`, `\u00g0`, `\x`, `\`, `\'`, `\0`, `\N`, `\u`, `\u12`, `\U0041`, "\xff", "\x01", "\n", `"`}
	rnd := rand.New(rand.NewPCG(9, 1))
	accepted := 0
	for i := range 15_000 {
		var b strings.Builder
		for range rnd.IntN(9) {
			b.WriteString(good[rnd.IntN(len(good))])
		}
		if i%2 == 0 {
			b.WriteString(bad[rnd.IntN(len(bad))])
			b.WriteString(good[rnd.IntN(len(good))])
		}
		s := `"` + b.String() + `"`
		for _, doc := range []string{s, `{` + s + `:[` + s + `]}`, s[:len(s)-1]} {
			err := Valid([]byte(doc), 0)
			var want any
			std := json.Unmarshal([]byte(doc), &want)
			if err == nil && std != nil {
				t.Fatalf("%q: accepted, but encoding/json says %v", doc, std)
			}
			// encoding/json replaces broken UTF-8 and surrogates without an error.
			if err != nil && std == nil && strings.IndexByte(doc, 0xff) < 0 && !strings.Contains(doc, `\ud83d`) && !strings.Contains(doc, `\ude00`) {
				t.Fatalf("%q: %v, but encoding/json accepts it", doc, err)
			}
			if err != nil || doc != s {
				continue
			}
			accepted++
			if got, ok := UnquoteString([]byte(s)); !ok || got != want {
				t.Fatalf("%q = %q, want %q", s, got, want)
			}
		}
	}
	if accepted < 5_000 {
		t.Errorf("only %d strings were valid", accepted)
	}
}
