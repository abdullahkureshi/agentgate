// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"unicode"
	"unicode/utf8"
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
	return t
}()

func classify(b []byte) class {
	var f class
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

// removed reports whether r shows nothing and is dropped from a view. The
// caller has collected the tag characters.
func removed(r rune) bool {
	switch {
	case r < 0xAD:
		return isControl(r)
	case r == 0xAD:
		return true
	case r < 0x0300:
		return false
	case r <= 0x036F: // combining marks that NFKC could not compose
		return true
	case r < 0x061C:
		return false
	case r < 0x2000:
		return r == 0x061C || r == 0x115F || r == 0x1160 || r == 0x17B4 || r == 0x17B5 || (r >= 0x180B && r <= 0x180F)
	case r < 0x2070:
		return (r >= 0x200B && r <= 0x200F) || (r >= 0x202A && r <= 0x202E) || r >= 0x2060
	case r < 0x3164:
		return false
	default:
		return r == 0x3164 || (r >= 0xFE00 && r <= 0xFE0F) || r == 0xFEFF || r == 0xFFA0 ||
			(r >= 0xFFF9 && r <= 0xFFFB) || (r >= 0xE0000 && r <= 0xE0FFF)
	}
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
