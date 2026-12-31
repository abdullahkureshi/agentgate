// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// class says which steps a text needs.
type class uint8

const (
	classWide      class = 1 << iota // a byte outside ASCII
	classControl                     // a control character that is not white space
	classEscape                      // ESC
	classAmp                         // &
	classPercent                     // %
	classBackslash                   // \
	classLess                        // <
)

var classes = func() (t [256]class) {
	for c := range t {
		switch {
		case c >= utf8.RuneSelf:
			t[c] = classWide
		case c < 0x20 && !isASCIISpace(byte(c)), c == 0x7F:
			t[c] = classControl
		}
	}
	t[0x1B] |= classEscape
	t['&'] = classAmp
	t['%'] = classPercent
	t['\\'] = classBackslash
	t['<'] = classLess
	return t
}()

func classify(b []byte) class {
	var f class
	for ; len(b) >= 8; b = b[8:] {
		f |= classes[b[0]] | classes[b[1]] | classes[b[2]] | classes[b[3]] |
			classes[b[4]] | classes[b[5]] | classes[b[6]] | classes[b[7]]
	}
	for _, c := range b {
		f |= classes[c]
	}
	return f
}

// isASCIISpace covers the ASCII characters that unicode.IsSpace covers.
func isASCIISpace(c byte) bool { return c == ' ' || (c >= '\t' && c <= '\r') }

// lower maps an ASCII byte to lower case. White space maps to 0.
var lower = func() (t [utf8.RuneSelf]byte) {
	for c := range t {
		switch {
		case isASCIISpace(byte(c)):
		case c >= 'A' && c <= 'Z':
			t[c] = byte(c) + 'a' - 'A'
		default:
			t[c] = byte(c)
		}
	}
	return t
}()

// isLineBreak reports whether white space ends a line.
func isLineBreak(r rune) bool {
	return (r >= '\n' && r <= '\r') || r == 0x85 || r == 0x2028 || r == 0x2029
}

// isControl reports whether r is a control character that is not white space.
func isControl(r rune) bool {
	return (r < 0x20 && !isASCIISpace(byte(r))) || (r >= 0x7F && r <= 0x9F && r != 0x85)
}

// removed reports whether r shows nothing, or only changes the character before
// it, and is dropped from a view: controls, format characters and the combining
// marks that NFKC could not compose. The caller has collected the tag characters.
// No rule has words in a script that needs its marks.
func removed(r rune) bool {
	switch {
	case r < 0xAD:
		return isControl(r)
	case (r >= 0x3400 && r < 0xA000) || (r >= 0xAC00 && r < 0xD7A4): // Han and Hangul, for speed
		return false
	case unicode.In(r, unicode.Cf, unicode.Mn, unicode.Me):
		return true
	}
	// Letters and a symbol without a shape, and what Unicode reserves for
	// invisible characters.
	return r == 0x115F || r == 0x1160 || r == 0x2065 || r == 0x2800 || r == 0x3164 || r == 0xFFA0 ||
		(r >= 0xFFF0 && r <= 0xFFF8) || (r >= 0xE0000 && r <= 0xE0FFF)
}

// trait says which steps leave a character alone.
type trait uint8

const (
	// traitPlain: NFKC and the removal keep the character as it is, and it does
	// not combine with what stands before it.
	traitPlain trait = 1 << iota
	// traitWide: it is in a block that holds lookalikes.
	traitWide
	// traitFinal: it is no white space, no quote and has no other lower case.
	traitFinal
)

// traits covers the scripts of two bytes and the common punctuation. Characters
// outside it take the general path.
var traits = func() (t [0x3000]trait) {
	for i := range t {
		r := rune(i)
		if r < utf8.RuneSelf {
			if classes[i]&classControl == 0 {
				t[i] = traitPlain
			}
			continue // the last step has a table of its own for ASCII
		}
		s := string(r)
		if !removed(r) && norm.NFKC.IsNormalString(s) && norm.NFKC.PropertiesString(s).BoundaryBefore() {
			t[i] = traitPlain
		}
		if mayLookLatin(r) {
			t[i] |= traitWide
		}
		if !unicode.IsSpace(r) && plainQuote(r) == r && unicode.ToLower(r) == r {
			t[i] |= traitFinal
		}
	}
	return t
}()

// traitsAt returns the traits of the character at b[i], which is valid UTF-8,
// and its size. It returns 0 for a character outside the table.
func traitsAt(b []byte, i int) (t trait, size int) {
	c := rune(b[i])
	switch {
	case c < utf8.RuneSelf:
		return traits[c], 1
	case c < 0xE0:
		return traits[c&0x1F<<6|rune(b[i+1])&0x3F], 2
	case c < 0xE3:
		return traits[c&0x0F<<12|rune(b[i+1])&0x3F<<6|rune(b[i+2])&0x3F], 3
	case c < 0xF0:
		return 0, 3
	}
	return 0, 4
}

// tagLetter returns the ASCII character that a Unicode tag character stands for.
func tagLetter(r rune) (byte, bool) {
	if r >= 0xE0020 && r <= 0xE007E {
		return byte(r - 0xE0000), true
	}
	return 0, false
}

// plainQuote returns ' or " for the typographic quotes, and r otherwise.
func plainQuote(r rune) rune {
	switch r {
	case 0x2018, 0x2019, 0x201A, 0x201B, 0x2039, 0x203A, 0x02BC:
		return '\''
	case 0x201C, 0x201D, 0x201E, 0x201F, 0xAB, 0xBB:
		return '"'
	}
	return r
}

// toLower is unicode.ToLower with a short cut for large scripts without case.
func toLower(r rune) rune {
	if (r >= 0x0590 && r < 0x10A0) || (r >= 0x2E80 && r < 0xA640) || (r >= 0xAC00 && r < 0xFB00) {
		return r
	}
	return unicode.ToLower(r)
}

// lookalikes maps Cyrillic and Greek letters to the Latin letters they look
// like. Capitals are listed too, because their lower case can look different.
var lookalikes = map[rune]byte{
	// Cyrillic
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'к': 'k',
	'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'ѵ': 'v', 'ӏ': 'l',
	'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c',
	'Т': 't', 'У': 'y', 'Х': 'x', 'І': 'i', 'Ј': 'j', 'Ѕ': 's', 'Һ': 'h', 'Ԛ': 'q', 'Ԝ': 'w', 'Ӏ': 'i',
	// Greek
	'ο': 'o', 'α': 'a', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'ρ': 'p', 'υ': 'u', 'χ': 'x', 'γ': 'y', 'ε': 'e', 'ϳ': 'j',
	'Α': 'a', 'Β': 'b', 'Ε': 'e', 'Ζ': 'z', 'Η': 'h', 'Ι': 'i', 'Κ': 'k', 'Μ': 'm', 'Ν': 'n',
	'Ο': 'o', 'Ρ': 'p', 'Τ': 't', 'Υ': 'y', 'Χ': 'x',
}

// mayLookLatin reports whether r is in a block that holds lookalikes.
func mayLookLatin(r rune) bool { return r >= 0x0370 && r < 0x0530 }

func isASCIILetter(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' }
