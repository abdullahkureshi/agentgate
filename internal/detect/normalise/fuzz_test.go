// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"unicode"
	"unicode/utf8"
)

// checkView checks what the rules rely on.
func checkView(t *testing.T, text []byte) {
	t.Helper()
	if !utf8.Valid(text) {
		t.Fatalf("view is not valid UTF-8: %q", text)
	}
	var last rune
	for _, r := range string(text) {
		separator := r == ' ' || r == '\n'
		switch {
		case removed(r):
			t.Fatalf("view holds U+%04X", r)
		case separator && (last == ' ' || last == '\n'):
			t.Fatalf("view holds two separators: %q", text)
		case !separator && unicode.IsSpace(r), r != unicode.ToLower(r):
			t.Fatalf("view holds %q", r)
		}
		last = r
	}
}

func FuzzNormalise(f *testing.F) {
	for _, s := range []string{
		phrase, "Іgnоrе", std(phrase), nest(phrase, 4), percent(percent(phrase)), tagged(phrase), fullWidth(phrase),
		`{"a":"\u0049\ud83d\ude00\n"}`, "&#x49;&amp;amp;&eacute;", "\x1b[31mx", "\ufdfa\u0301\u1100\u1161", "%FF%41", "İẞⱯǅ",
		wrap(std(phrase+phrase), 70, "\r\n"),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, value []byte) {
		in := bytes.Clone(value)
		for _, member := range []bool{false, true} {
			n := &Normaliser{}
			n.Reset(context.Background())
			add := n.Append
			if member {
				add = n.AppendBase64
			}
			main, err := add(nil, value)
			if !bytes.Equal(in, value) {
				t.Fatal("the value was changed")
			}
			if err == nil {
				checkView(t, main)
				var hidden []View
				hidden, err = drain(n)
				total := len(main)
				for _, v := range hidden {
					checkView(t, v.Text)
					total += len(v.Text)
				}
				if total > MaxOutputBytes || n.candidates > MaxCandidates {
					t.Fatalf("over a limit: %d bytes, %d candidates", total, n.candidates)
				}
			}
			if err != nil && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrUnprocessable) {
				t.Fatal(err)
			}
			// Both paths through the last step agree.
			if !slices.ContainsFunc(value, func(c byte) bool { return c >= utf8.RuneSelf || classes[c]&classControl != 0 }) &&
				!bytes.Equal(appendFinal(nil, value), appendFinalASCII(nil, value)) {
				t.Fatal("the ASCII path differs")
			}
		}
	})
}
