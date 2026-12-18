// SPDX-License-Identifier: Apache-2.0

package jsonrpc

import "strconv"

// maxIntIDDigits is the longest accepted integer ID, in digits. 20 digits
// hold every uint64 and every int64.
const maxIntIDDigits = 20

// ID is a JSON-RPC message ID: absent, null, a string or an integer. It keeps
// the original token, so "01" and 9007199254740993 round-trip exactly. The
// zero value is an absent ID.
type ID struct {
	// raw is the JSON token exactly as received; "" means absent.
	raw string
}

// NullID returns the null ID.
func NullID() ID { return ID{raw: "null"} }

// StringID returns a string ID.
func StringID(s string) ID { return ID{raw: string(appendQuoted(nil, s))} }

// IntID returns an integer ID.
func IntID(n int64) ID { return ID{raw: strconv.FormatInt(n, 10)} }

// IsAbsent reports whether the message had no "id" member.
func (id ID) IsAbsent() bool { return id.raw == "" }

// IsNull reports whether the ID is JSON null.
func (id ID) IsNull() bool { return id.raw == "null" }

// IsString reports whether the ID is a string.
func (id ID) IsString() bool { return len(id.raw) > 0 && id.raw[0] == '"' }

// IsNumber reports whether the ID is an integer.
func (id ID) IsNumber() bool {
	return len(id.raw) > 0 && (id.raw[0] == '-' || (id.raw[0] >= '0' && id.raw[0] <= '9'))
}

// Raw returns the ID token exactly as received, or nil when absent.
func (id ID) Raw() []byte {
	if id.raw == "" {
		return nil
	}
	return []byte(id.raw)
}

// String renders the ID for logs and CallContext.RequestID: a string ID
// unquoted and unescaped, an integer as written, "null" for null and "" when
// absent.
func (id ID) String() string {
	if id.IsString() {
		s, _ := unquote([]byte(id.raw))
		return s
	}
	return id.raw
}

// Key returns a type-tagged key for correlating responses with requests:
// the string "1" and the integer 1 have different keys.
func (id ID) Key() string {
	switch {
	case id.IsString():
		return "s:" + id.String()
	case id.IsNumber():
		return "n:" + id.raw
	case id.IsNull():
		return "null"
	default:
		return ""
	}
}

// MarshalJSON writes the original token; an absent ID is written as null.
func (id ID) MarshalJSON() ([]byte, error) {
	if id.raw == "" {
		return []byte("null"), nil
	}
	return []byte(id.raw), nil
}

// parseID checks an "id" value token. It accepts a string of at most
// maxBytes bytes after unescaping, and an integer of at most 20 digits other
// than -0. Everything else, including null, is invalid.
func parseID(tok []byte, maxBytes int) (ID, bool) {
	if len(tok) == 0 {
		return ID{}, false
	}
	switch c := tok[0]; {
	case c == '"':
		s, ok := unquote(tok)
		if !ok || len(s) > maxBytes {
			return ID{}, false
		}
		return ID{raw: string(tok)}, true
	case c == '-' || (c >= '0' && c <= '9'):
		if !isIntegerToken(tok) || string(tok) == "-0" {
			return ID{}, false
		}
		digits := len(tok)
		if tok[0] == '-' {
			digits--
		}
		if digits > maxIntIDDigits {
			return ID{}, false
		}
		return ID{raw: string(tok)}, true
	default:
		return ID{}, false
	}
}

// isIntegerToken reports whether tok is a JSON number with no fraction and
// no exponent. tok must already be a valid JSON number.
func isIntegerToken(tok []byte) bool {
	if len(tok) == 0 {
		return false
	}
	for i, c := range tok {
		if c == '-' && i == 0 {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return tok[len(tok)-1] != '-'
}
