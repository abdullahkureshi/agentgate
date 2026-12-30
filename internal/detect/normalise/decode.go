// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"bytes"
	"encoding/json"
	"html"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// maxEntityName is longer than every name that package html knows.
const maxEntityName = 40

// isJSON reports whether the whole text is a JSON object or array.
func isJSON(b []byte) bool {
	t := bytes.Trim(b, " \t\r\n")
	return len(t) > 1 && (t[0] == '{' || t[0] == '[') && json.Valid(t)
}

// appendJSONUnescaped replaces the escapes in valid JSON. Line breaks stay line
// breaks, because some rules look at the start of a line.
func appendJSONUnescaped(dst, src []byte) []byte {
	for {
		i := bytes.IndexByte(src, '\\')
		if i < 0 {
			return append(dst, src...)
		}
		dst = append(dst, src[:i]...)
		c := src[i+1]
		src = src[i+2:]
		switch c {
		case 'n', 'r':
			dst = append(dst, '\n')
		case 't', 'b', 'f':
			dst = append(dst, ' ')
		case 'u':
			r := hex4(src)
			src = src[4:]
			if utf16.IsSurrogate(r) {
				var low rune
				if len(src) >= 6 && src[0] == '\\' && src[1] == 'u' {
					low = hex4(src[2:])
				}
				if r = utf16.DecodeRune(r, low); r != unicode.ReplacementChar {
					src = src[6:]
				}
			}
			dst = utf8.AppendRune(dst, r)
		default: // quote, backslash, slash
			dst = append(dst, c)
		}
	}
}

// textEscapes maps the letter of an escape to its character, for texts that are not
// JSON as a whole. \' is no JSON, but common in code.
var textEscapes = [256]byte{'"': '"', '\'': '\'', '\\': '\\', '/': '/', 'b': ' ', 'f': ' ', 'n': '\n', 'r': '\n', 't': ' '}

// escapeAt returns the character for the escape at the start of b, which starts
// with a backslash. size is 0 when there is none.
func escapeAt(b []byte) (r rune, size int) {
	if len(b) < 2 {
		return 0, 0
	}
	if c := textEscapes[b[1]]; c != 0 {
		return rune(c), 2
	}
	r, ok := unicodeEscape(b)
	if !ok {
		return 0, 0
	}
	if !utf16.IsSurrogate(r) {
		return r, 6
	}
	if low, ok := unicodeEscape(b[6:]); ok {
		if both := utf16.DecodeRune(r, low); both != unicode.ReplacementChar {
			return both, 12
		}
	}
	return unicode.ReplacementChar, 6
}

// unicodeEscape reads the \uXXXX at the start of b.
func unicodeEscape(b []byte) (r rune, ok bool) {
	if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
		return 0, false
	}
	for _, c := range b[2:6] {
		if _, ok := hexDigit(c); !ok {
			return 0, false
		}
	}
	return hex4(b[2:]), true
}

// appendUnescaped appends any text to dst with the escapes of JSON decoded once.
// Backslashes in front of anything else stay. found is false when there is no
// escape; dst is then as it was.
func appendUnescaped(dst, src []byte) (out []byte, found bool) {
	for from, i := 0, 0; ; {
		n := bytes.IndexByte(src[i:], '\\')
		if n < 0 {
			if !found {
				return dst, false
			}
			return append(dst, src[from:]...), true
		}
		i += n
		r, size := escapeAt(src[i:])
		if size == 0 {
			i++
			continue
		}
		found = true
		dst = utf8.AppendRune(append(dst, src[from:i]...), r)
		i += size
		from = i
	}
}

// hex4 reads four hex digits that a JSON check has seen.
func hex4(b []byte) (r rune) {
	for _, c := range b[:4] {
		d, _ := hexDigit(c)
		r = r<<4 | rune(d)
	}
	return r
}

func hexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case (c|0x20) >= 'a' && (c|0x20) <= 'f':
		return (c | 0x20) - 'a' + 10, true
	}
	return 0, false
}

// appendEntities decodes HTML entities that end with a semicolon.
func appendEntities(dst, src []byte) (out []byte, changed bool) {
	for {
		i := bytes.IndexByte(src, '&')
		if i < 0 {
			return append(dst, src...), changed
		}
		dst = append(dst, src[:i]...)
		src = src[i:]
		text, size := entity(src)
		if size == 0 {
			dst = append(dst, '&')
			src = src[1:]
			continue
		}
		dst = append(dst, text...)
		src = src[size:]
		changed = true
	}
}

// entity decodes the entity at the start of b. size is 0 when there is none.
func entity(b []byte) (text string, size int) {
	if len(b) > 2 && b[1] == '#' {
		return numericEntity(b)
	}
	n := 1
	for n < len(b) && n <= maxEntityName && (isASCIILetter(b[n]) || (b[n] >= '0' && b[n] <= '9')) {
		n++
	}
	if n == 1 || n >= len(b) || b[n] != ';' {
		return "", 0
	}
	switch string(b[:n+1]) { // the usual ones, without an allocation
	case "&amp;":
		return "&", n + 1
	case "&lt;":
		return "<", n + 1
	case "&gt;":
		return ">", n + 1
	case "&semi;":
		return ";", n + 1
	}
	name := string(b[:n+1])
	// UnescapeString also decodes a known name in front of other letters, as in
	// "&notit;". The semicolon is then left over.
	text = html.UnescapeString(name)
	if text[len(text)-1] == ';' {
		return "", 0
	}
	return text, len(name)
}

func numericEntity(b []byte) (text string, size int) {
	i, base := 2, 10
	if b[2]|0x20 == 'x' {
		i, base = 3, 16
	}
	start, value := i, 0
	for ; i < len(b); i++ {
		d, ok := hexDigit(b[i])
		if !ok || int(d) >= base {
			break
		}
		if value <= unicode.MaxRune { // more digits cannot make it valid again
			value = value*base + int(d)
		}
	}
	if i == start || i >= len(b) || b[i] != ';' {
		return "", 0
	}
	if value >= 0x80 && value <= 0x9F { // HTML reads these as Windows-1252
		const digits = "0123456789abcdef"
		return html.UnescapeString("&#x" + string([]byte{digits[value>>4], digits[value&15]}) + ";"), i + 1
	}
	if value == 0 || value > unicode.MaxRune {
		value = unicode.ReplacementChar
	}
	return string(rune(value)), i + 1
}

// appendPercent decodes percent escapes that give valid UTF-8 and keeps the
// others, so that one stray %FF does not protect the escapes next to it.
func appendPercent(dst, src []byte) (out []byte, changed bool) {
	for {
		i := bytes.IndexByte(src, '%')
		if i < 0 {
			return append(dst, src...), changed
		}
		dst = append(dst, src[:i]...)
		src = src[i:]
		var raw [utf8.UTFMax]byte
		n := 0
		for n < len(raw) {
			c, ok := percentByte(src[n*3:])
			if !ok {
				break
			}
			raw[n] = c
			n++
		}
		r, size := utf8.DecodeRune(raw[:n])
		if n == 0 || (r == utf8.RuneError && size == 1) {
			dst = append(dst, '%')
			src = src[1:]
			continue
		}
		dst = append(dst, raw[:size]...)
		src = src[size*3:]
		changed = true
	}
}

func percentByte(b []byte) (byte, bool) {
	if len(b) < 3 || b[0] != '%' {
		return 0, false
	}
	hi, ok1 := hexDigit(b[1])
	lo, ok2 := hexDigit(b[2])
	return hi<<4 | lo, ok1 && ok2
}

// c1CSI is the one character that means the same as ESC and [.
const c1CSI = "\u009b"

// appendWithoutCSI removes terminal control sequences: ESC [ or U+009B, up to 32
// parameter bytes and a final byte.
//
// The final byte can also be the first letter of a word, because a reader that is
// no terminal takes "ESC [Ignore" for "[Ignore". With keepFinal, only colours, as
// in "ESC [31m", are removed as a whole. Of any other sequence the start and the
// parameters go, and the rest stays. removed reports whether there was a sequence.
func appendWithoutCSI(dst, src []byte, keepFinal bool) (out []byte, removed bool) {
	const maxParams = 32
	esc, c1 := -1, -1 // the next start of each form, from pos on
	for pos := 0; ; {
		if esc < pos {
			esc = indexFrom(src, pos, "\x1b[")
		}
		if c1 < pos {
			c1 = indexFrom(src, pos, c1CSI)
		}
		i := min(esc, c1)
		dst = append(dst, src[pos:i]...)
		if i == len(src) {
			return dst, removed
		}
		start := i + 2 // both forms have two bytes
		params := start
		for params < len(src) && params < start+maxParams && src[params] >= 0x30 && src[params] <= 0x3F {
			params++
		}
		pos = params
		for pos < len(src) && pos < start+maxParams && src[pos] >= 0x20 && src[pos] <= 0x3F {
			pos++
		}
		switch {
		case pos == len(src) || src[pos] < 0x40 || src[pos] > 0x7E: // not a sequence; a later step drops the control
			dst = append(dst, src[i:start]...)
			pos = start
		case keepFinal && (params == start || src[params] != 'm'):
			pos = params
			removed = true
		default:
			pos++
			removed = true
		}
	}
}

// indexFrom returns the position of s in b from pos on, or the length of b.
func indexFrom(b []byte, pos int, s string) int {
	if i := bytes.Index(b[pos:], []byte(s)); i >= 0 {
		return pos + i
	}
	return len(b)
}
