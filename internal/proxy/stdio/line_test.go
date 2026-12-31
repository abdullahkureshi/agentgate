// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// readLines returns every line, with "!" before one that is too long, and the text
// after the last line feed.
func readLines(t *testing.T, r io.Reader, most int) (lines []string, rest string) {
	t.Helper()
	l := newLineReader(r, most)
	for {
		b, tooLong, err := l.next()
		if len(b) > most {
			t.Fatalf("%d bytes returned, limit %d", len(b), most)
		}
		if cap(l.buf) > 2*(most+1)+keepBuffer {
			t.Fatalf("buffer of %d bytes for a limit of %d", cap(l.buf), most)
		}
		s := string(b)
		if tooLong {
			s = "!" + s
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
			return lines, s
		}
		lines = append(lines, s)
	}
}

func TestLineReader(t *testing.T) {
	for in, want := range map[string]struct {
		lines []string
		rest  string
	}{
		"":                   {nil, ""},
		"a\nbc\n":            {[]string{"a", "bc"}, ""},
		"a\r\n\r\n\nb":       {[]string{"a", "", ""}, "b"},
		"12345678\n":         {[]string{"12345678"}, ""},
		"12345678\r\nx\n":    {[]string{"12345678", "x"}, ""},
		"123456789\nx\n":     {[]string{"!12345678", "x"}, ""},
		"1234567\r\r\n":      {[]string{"1234567\r"}, ""},
		"123456789abcdef\n1": {[]string{"!12345678"}, "1"},
		"123456789abcdef":    {nil, "!12345678"},
		"12345678\r":         {nil, "!12345678"},
	} {
		for name, r := range map[string]io.Reader{"whole": strings.NewReader(in), "bytes": iotest.OneByteReader(strings.NewReader(in))} {
			if lines, rest := readLines(t, r, 8); !slices.Equal(lines, want.lines) || rest != want.rest {
				t.Errorf("%s, %q: %q and %q, want %q and %q", name, in, lines, rest, want.lines, want.rest)
			}
		}
	}
}

// TestLineReaderBounded: an endless line costs time and no memory.
func TestLineReaderBounded(t *testing.T) {
	long := io.LimitReader(endless('x'), 50<<20)
	lines, _ := readLines(t, io.MultiReader(long, strings.NewReader("\nnext\n")), 100_000)
	if len(lines) != 2 || lines[1] != "next" || len(lines[0]) != 100_001 {
		t.Errorf("%d lines", len(lines))
	}
}

type endless byte

func (e endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(e)
	}
	return len(p), nil
}

func TestBlank(t *testing.T) {
	for s, want := range map[string]bool{"": true, " \t\r": true, "x": false, " {}": false, "\x00": false} {
		if blank([]byte(s)) != want {
			t.Errorf("blank(%q) = %t", s, !want)
		}
	}
}

// FuzzLineReader: however the input is split into reads, the lines are the same as
// those of a simple split, and never longer than the limit.
func FuzzLineReader(f *testing.F) {
	for _, s := range []string{"", "a\nb", "a\r\n\r\nb\n", "\n\n", strings.Repeat("x", 40000) + "\r\ny\n"} {
		f.Add([]byte(s), uint16(8), uint8(1))
		f.Add([]byte(s), uint16(39999), uint8(200))
	}
	f.Fuzz(func(t *testing.T, in []byte, limit uint16, step uint8) {
		most := int(limit) + 1
		lines, rest := readLines(t, &stepReader{r: bytes.NewReader(in), n: int(step) + 1}, most)
		parts := strings.Split(string(in), "\n")
		for i, p := range parts {
			last := i == len(parts)-1
			if !last {
				p = strings.TrimSuffix(p, "\r")
			}
			if len(p) > most {
				p = "!" + p[:most]
			}
			if last && p != rest {
				t.Fatalf("rest = %.80q, want %.80q", rest, p)
			}
			if !last && (i >= len(lines) || lines[i] != p) {
				t.Fatalf("line %d is not %.80q", i, p)
			}
		}
		if len(lines) != len(parts)-1 {
			t.Fatalf("%d lines, want %d", len(lines), len(parts)-1)
		}
	})
}

// stepReader returns at most n bytes per read.
type stepReader struct {
	r io.Reader
	n int
}

func (s *stepReader) Read(p []byte) (int, error) { return s.r.Read(p[:min(len(p), s.n)]) }

func Example_printable() {
	fmt.Println(printable("ok\t\x1b[31mred\r\n\u202eC:\\x \"q\"", 100))
	fmt.Println(printable("123456789", 4))
	// Output:
	// ok \x1b[31mred\x0d\x0a\xe2\x80\xaeC:\x "q"
	// 1234...
}
