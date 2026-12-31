// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import (
	"bytes"
	"hash/maphash"
	"unicode/utf16"
	"unicode/utf8"
)

// smallKeySet is the number of keys an object may have before duplicate
// detection switches from a linear scan to a map.
const smallKeySet = 16

// validate checks that b is exactly one strict JSON value (RFC 8259) with
// optional surrounding whitespace, and returns a -32700 error otherwise. On
// top of RFC 8259 it rejects a byte order mark, invalid UTF-8, unpaired
// UTF-16 surrogate escapes, duplicate object keys (compared after
// unescaping) and nesting deeper than maxDepth.
func validate(b []byte, maxDepth int) *Error {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return errBOM()
	}
	i := skipWS(b, 0)
	if i == len(b) {
		return errEmpty()
	}
	s := scanner{b: b, maxDepth: maxDepth}
	i = s.value(i, 0)
	if i < 0 {
		return s.err
	}
	if j := skipWS(b, i); j != len(b) {
		return errTrailing(j)
	}
	return nil
}

type scanner struct {
	b        []byte
	maxDepth int
	err      *Error
}

// fail records e and returns -1, the error position marker.
func (s *scanner) fail(e *Error) int {
	s.err = e
	return -1
}

// value validates the value that starts at b[i] and returns the index just
// after it, or -1. depth is the nesting depth of the enclosing container.
func (s *scanner) value(i, depth int) int {
	b := s.b
	if i >= len(b) {
		return s.fail(errSyntax(len(b)))
	}
	switch c := b[i]; {
	case c == '{':
		return s.object(i, depth+1)
	case c == '[':
		return s.array(i, depth+1)
	case c == '"':
		end, _ := s.str(i)
		return end
	case c == 't':
		return s.literal(i, "true")
	case c == 'f':
		return s.literal(i, "false")
	case c == 'n':
		return s.literal(i, "null")
	case c == '-' || (c >= '0' && c <= '9'):
		return s.number(i)
	case c >= utf8.RuneSelf && !validRuneAt(b, i):
		return s.fail(errUTF8(i))
	default:
		return s.fail(errSyntax(i))
	}
}

func validRuneAt(b []byte, i int) bool {
	r, size := utf8.DecodeRune(b[i:])
	return r != utf8.RuneError || size != 1
}

func (s *scanner) literal(i int, lit string) int {
	if len(s.b)-i < len(lit) || string(s.b[i:i+len(lit)]) != lit {
		return s.fail(errSyntax(i))
	}
	return i + len(lit)
}

func (s *scanner) number(i int) int {
	b := s.b
	start := i
	if b[i] == '-' {
		i++
	}
	switch {
	case i < len(b) && b[i] == '0':
		i++
	case i < len(b) && b[i] >= '1' && b[i] <= '9':
		i = digits(b, i)
	default:
		return s.fail(errSyntax(start))
	}
	if i < len(b) && b[i] == '.' {
		j := digits(b, i+1)
		if j == i+1 {
			return s.fail(errSyntax(i))
		}
		i = j
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		j := digits(b, i)
		if j == i {
			return s.fail(errSyntax(i))
		}
		i = j
	}
	return i
}

func digits(b []byte, i int) int {
	for i < len(b) && b[i] >= '0' && b[i] <= '9' {
		i++
	}
	return i
}

// str validates the string that starts at the quote b[i]. It returns the
// index after the closing quote (or -1) and whether the string has escapes.
func (s *scanner) str(i int) (int, bool) {
	b := s.b
	esc := false
	i++
	for {
		for i < len(b) && plainByte[b[i]] {
			i++
		}
		if i >= len(b) {
			return s.fail(errSyntax(len(b))), esc
		}
		c := b[i]
		switch {
		case c == '"':
			return i + 1, esc
		case c == '\\':
			esc = true
			if i+1 < len(b) && shortEscape[b[i+1]] { // JSON inside a string is full of them
				i += 2
				continue
			}
			n := s.escape(i)
			if n < 0 {
				return -1, esc
			}
			i = n
		case c < 0x20:
			return s.fail(errSyntax(i)), esc
		case c < utf8.RuneSelf:
			i++
		default:
			r, size := utf8.DecodeRune(b[i:])
			if r == utf8.RuneError && size == 1 {
				return s.fail(errUTF8(i)), esc
			}
			i += size
		}
	}
}

// plainByte marks the bytes a string may contain with no further check:
// printable ASCII other than the quote and the backslash.
var plainByte = func() (t [256]bool) {
	for c := 0x20; c < 0x80; c++ {
		t[c] = c != '"' && c != '\\'
	}
	return t
}()

// shortEscape marks the bytes that follow the backslash of a two-byte escape.
var shortEscape = [256]bool{'"': true, '\\': true, '/': true, 'b': true, 'f': true, 'n': true, 'r': true, 't': true}

// escape validates the escape sequence at the backslash b[i] and returns the
// index after it, or -1. A high surrogate must be followed directly by an
// escaped low surrogate; a low surrogate on its own is an error.
func (s *scanner) escape(i int) int {
	b := s.b
	if i+1 >= len(b) {
		return s.fail(errSyntax(len(b)))
	}
	switch b[i+1] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return i + 2
	case 'u':
		r, ok := hex4(b, i+2)
		if !ok {
			return s.fail(errSyntax(i))
		}
		switch {
		case r >= 0xD800 && r <= 0xDBFF:
			if i+7 < len(b) && b[i+6] == '\\' && b[i+7] == 'u' {
				if lo, ok := hex4(b, i+8); ok && lo >= 0xDC00 && lo <= 0xDFFF {
					return i + 12
				}
			}
			return s.fail(errSurrogate(i))
		case r >= 0xDC00 && r <= 0xDFFF:
			return s.fail(errSurrogate(i))
		}
		return i + 6
	default:
		return s.fail(errSyntax(i))
	}
}

func hex4(b []byte, i int) (rune, bool) {
	if i+4 > len(b) {
		return 0, false
	}
	var r rune
	for _, c := range b[i : i+4] {
		var v byte
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			return 0, false
		}
		r = r<<4 | rune(v)
	}
	return r, true
}

func (s *scanner) object(i, depth int) int {
	if depth > s.maxDepth {
		return s.fail(errDepth(s.maxDepth))
	}
	b := s.b
	i = skipWS(b, i+1)
	if i < len(b) && b[i] == '}' {
		return i + 1
	}
	var keys keySet
	for {
		if i >= len(b) || b[i] != '"' {
			return s.fail(errSyntaxAt(b, i))
		}
		start := i
		end, esc := s.str(i)
		if end < 0 {
			return -1
		}
		if keys.addIsDuplicate(b[start:end], esc) {
			return s.fail(errDuplicate(start))
		}
		i = skipWS(b, end)
		if i >= len(b) || b[i] != ':' {
			return s.fail(errSyntaxAt(b, i))
		}
		i = s.value(skipWS(b, i+1), depth)
		if i < 0 {
			return -1
		}
		i = skipWS(b, i)
		if i >= len(b) {
			return s.fail(errSyntax(len(b)))
		}
		switch b[i] {
		case ',':
			i = skipWS(b, i+1)
		case '}':
			return i + 1
		default:
			return s.fail(errSyntax(i))
		}
	}
}

func (s *scanner) array(i, depth int) int {
	if depth > s.maxDepth {
		return s.fail(errDepth(s.maxDepth))
	}
	b := s.b
	i = skipWS(b, i+1)
	if i < len(b) && b[i] == ']' {
		return i + 1
	}
	for {
		i = s.value(i, depth)
		if i < 0 {
			return -1
		}
		i = skipWS(b, i)
		if i >= len(b) {
			return s.fail(errSyntax(len(b)))
		}
		switch b[i] {
		case ',':
			i = skipWS(b, i+1)
		case ']':
			return i + 1
		default:
			return s.fail(errSyntax(i))
		}
	}
}

func errSyntaxAt(b []byte, i int) *Error {
	if i > len(b) {
		i = len(b)
	}
	return errSyntax(i)
}

// keySeed seeds the hash used for duplicate detection in large objects. It
// is set once at start-up and only read afterwards.
var keySeed = maphash.MakeSeed()

// keySet detects duplicate object keys, compared after unescaping. Small
// objects use a linear scan over an inline array, so they do not allocate.
// Large objects use an open-addressing hash table of indexes into keys; a
// probe compares the key bytes, so a hash collision can never hide a
// duplicate.
type keySet struct {
	small [smallKeySet][]byte
	n     int
	keys  [][]byte
	slots []int32 // 0 is empty, otherwise an index into keys plus 1
}

// addIsDuplicate adds the key whose quoted token is tok and reports whether
// it was already present.
func (k *keySet) addIsDuplicate(tok []byte, esc bool) bool {
	key := tok[1 : len(tok)-1]
	if esc {
		s, _ := unquote(tok)
		key = []byte(s)
	}
	if k.slots == nil {
		for _, x := range k.small[:k.n] {
			if bytes.Equal(x, key) {
				return true
			}
		}
		if k.n < smallKeySet {
			k.small[k.n] = key
			k.n++
			return false
		}
		k.keys = make([][]byte, 0, 4*smallKeySet)
		k.keys = append(k.keys, k.small[:k.n]...)
		k.rehash(8 * smallKeySet)
	}
	mask := uint64(len(k.slots) - 1)
	p := maphash.Bytes(keySeed, key) & mask
	for ; k.slots[p] != 0; p = (p + 1) & mask {
		if bytes.Equal(k.keys[k.slots[p]-1], key) {
			return true
		}
	}
	k.keys = append(k.keys, key)
	k.slots[p] = int32(len(k.keys))
	if 2*len(k.keys) > len(k.slots) {
		k.rehash(2 * len(k.slots))
	}
	return false
}

// rehash rebuilds the table with size slots (a power of two).
func (k *keySet) rehash(size int) {
	k.slots = make([]int32, size)
	mask := uint64(size - 1)
	for i, key := range k.keys {
		p := maphash.Bytes(keySeed, key) & mask
		for k.slots[p] != 0 {
			p = (p + 1) & mask
		}
		k.slots[p] = int32(i + 1)
	}
}

func skipWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			i++
		default:
			return i
		}
	}
	return i
}

// The helpers below walk input that validate has already accepted. They do
// not check syntax again and never recurse.

// skipString returns the index after the string that starts at b[i].
func skipString(b []byte, i int) int {
	i++
	for {
		k := bytes.IndexByte(b[i:], '"')
		if k < 0 {
			return len(b)
		}
		q := i + k
		// The quote ends the string unless an odd number of backslashes
		// precede it.
		n := 0
		for q-1-n >= i && b[q-1-n] == '\\' {
			n++
		}
		if n%2 == 0 {
			return q + 1
		}
		i = q + 1
	}
}

// skipValue returns the index after the value that starts at b[i].
func skipValue(b []byte, i int) int {
	depth := 0
	for i < len(b) {
		switch b[i] {
		case '"':
			i = skipString(b, i)
		case '{', '[':
			depth++
			i++
		case '}', ']':
			depth--
			i++
		default:
			if depth == 0 {
				for i < len(b) && !isDelim(b[i]) {
					i++
				}
				return i
			}
			i++
		}
		if depth == 0 {
			return i
		}
	}
	return i
}

func isDelim(c byte) bool {
	switch c {
	case ',', '}', ']', ':', ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

// Member is one member of a JSON object, in input order. Key is the
// unescaped name, RawKey the quoted name token as received and Value the
// value bytes as received. RawKey and Value alias the parsed buffer and must
// not be modified.
type Member struct {
	Key    string
	RawKey []byte
	Value  []byte
}

// splitObject returns the members of the validated object that starts at
// b[i] (after whitespace).
func splitObject(b []byte, i int) []Member {
	i = skipWS(b, i) + 1
	i = skipWS(b, i)
	if b[i] == '}' {
		return nil
	}
	var ms []Member
	for {
		ks := i
		ke := skipString(b, i)
		i = skipWS(b, ke) + 1 // ':'
		vs := skipWS(b, i)
		ve := skipValue(b, vs)
		key, _ := unquote(b[ks:ke])
		ms = append(ms, Member{Key: key, RawKey: b[ks:ke:ke], Value: b[vs:ve:ve]})
		i = skipWS(b, ve)
		if b[i] != ',' {
			return ms
		}
		i = skipWS(b, i+1)
	}
}

// splitArray returns the elements of the validated array that starts at
// b[i] (after whitespace). With a positive limit it stops after limit+1
// elements: enough to see that the array is too long, without building the rest.
func splitArray(b []byte, i, limit int) [][]byte {
	i = skipWS(b, i) + 1
	i = skipWS(b, i)
	if b[i] == ']' {
		return [][]byte{}
	}
	var es [][]byte
	for {
		ve := skipValue(b, i)
		es = append(es, b[i:ve:ve])
		i = skipWS(b, ve)
		if b[i] != ',' || (limit > 0 && len(es) > limit) {
			return es
		}
		i = skipWS(b, i+1)
	}
}

// unquote decodes a validated JSON string token, quotes included.
func unquote(tok []byte) (string, bool) {
	if len(tok) < 2 || tok[0] != '"' || tok[len(tok)-1] != '"' {
		return "", false
	}
	body := tok[1 : len(tok)-1]
	if bytes.IndexByte(body, '\\') < 0 {
		return string(body), true
	}
	out := make([]byte, 0, len(body))
	for i := 0; i < len(body); {
		c := body[i]
		if c != '\\' {
			out = append(out, c)
			i++
			continue
		}
		if i+1 >= len(body) {
			return "", false
		}
		switch body[i+1] {
		case '"', '\\', '/':
			out = append(out, body[i+1])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := hex4(body, i+2)
			if !ok {
				return "", false
			}
			if utf16.IsSurrogate(r) {
				lo, ok := rune(0), false
				if i+7 < len(body) && body[i+6] == '\\' && body[i+7] == 'u' {
					lo, ok = hex4(body, i+8)
				}
				dec := utf16.DecodeRune(r, lo)
				if !ok || dec == utf8.RuneError {
					return "", false
				}
				out = utf8.AppendRune(out, dec)
				i += 12
				continue
			}
			out = utf8.AppendRune(out, r)
			i += 6
			continue
		default:
			return "", false
		}
		i += 2
	}
	return string(out), true
}

// appendQuoted appends s as a JSON string. Valid UTF-8 is written as is;
// quotes, backslashes and control characters are escaped, and invalid UTF-8
// bytes are replaced by U+FFFD.
func appendQuoted(dst []byte, s string) []byte {
	const hex = "0123456789abcdef"
	dst = append(dst, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c < 0x20:
				dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xF])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			dst = append(dst, "\ufffd"...)
		} else {
			dst = append(dst, s[i:i+size]...)
		}
		i += size
	}
	return append(dst, '"')
}
