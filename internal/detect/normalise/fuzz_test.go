// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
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

// checkClean compares clean and appendFinal with a simple form of the same steps.
func checkClean(t *testing.T, value []byte) {
	t.Helper()
	n := &Normaliser{}
	n.Reset(context.Background())
	got, f, err := n.clean(value, classify(value), false)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Map(func(r rune) rune {
		if removed(r) {
			return -1
		}
		return r
	}, norm.NFKC.String(string(value)))
	if string(got) != want || f != classify([]byte(want)) || n.wide != strings.ContainsFunc(want, mayLookLatin) {
		t.Fatalf("clean of %q = %q (wide %t), want %q", value, got, n.wide, want)
	}
	var final []rune
	for _, r := range want {
		if !unicode.IsSpace(r) {
			final = append(final, unicode.ToLower(plainQuote(r)))
			continue
		}
		if len(final) == 0 || (final[len(final)-1] != ' ' && final[len(final)-1] != '\n') {
			final = append(final, ' ')
		}
		if isLineBreak(r) {
			final[len(final)-1] = '\n'
		}
	}
	if text := appendFinal(nil, got); string(text) != string(final) {
		t.Fatalf("last step for %q = %q, want %q", got, text, string(final))
	}
}

// TestCleanCharacters: every character in the table of traits, and a part of the
// others, between characters that they can combine with.
func TestCleanCharacters(t *testing.T) {
	check := func(from, to, step rune) {
		for r := from; r < to; r += step {
			if c := string(r); utf8.ValidRune(r) {
				checkClean(t, []byte("e"+c+"\u0301a\u0323\u0302"+c+c+"\u1161 \u0627\u0653"+c))
			}
		}
	}
	check(1, rune(len(traits)), 1)
	check(rune(len(traits)), 0x20000, 11)
	check(0xE0000, 0xE1000, 7)
}

func hasCSI(b []byte) bool {
	return bytes.Contains(b, []byte("\x1b[")) || bytes.Contains(b, []byte(c1CSI))
}

func FuzzNormalise(f *testing.F) {
	for _, s := range []string{
		phrase, "Іgnоrе", std(phrase), nest(phrase, 4), percent(percent(phrase)), tagged(phrase), fullWidth(phrase),
		`{"a":"\u0049\ud83d\ude00\n"}`, "&#x49;&amp;amp;&eacute;", "\x1b[31mx", "\u009b1 \x1b[Ig", "\ufdfa\u0301\u1100\u1161", "%FF%41", "İẞⱯǅ",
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
			// The steps that skip plain characters agree with the plain way.
			if !member && err == nil && utf8.Valid(value) && !hasCSI(value) {
				checkClean(t, value)
			}
			// Both paths through the last step agree.
			if !slices.ContainsFunc(value, func(c byte) bool { return c >= utf8.RuneSelf || classes[c]&classControl != 0 }) &&
				!bytes.Equal(appendFinal(nil, value), appendFinalASCII(nil, value)) {
				t.Fatal("the ASCII path differs")
			}
		}
	})
}
