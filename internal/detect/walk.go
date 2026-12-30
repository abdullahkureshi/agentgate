// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
)

// step is one level of the path to a value.
type step struct {
	key   []byte // decoded name of the member
	index int    // of the member or element
	array bool
	hit   bool // a rule found the name
}

func (s step) is(key string) bool { return !s.array && string(s.key) == key }

// walk visits every string in s.raw, which is valid JSON.
func (s *scan) walk() error {
	s.pos = 0
	return s.node()
}

func (s *scan) space() {
	for s.pos < len(s.raw) && (s.raw[s.pos] == ' ' || s.raw[s.pos] == '\n' || s.raw[s.pos] == '\t' || s.raw[s.pos] == '\r') {
		s.pos++
	}
}

// node visits the value at s.pos.
func (s *scan) node() error {
	s.space()
	switch s.raw[s.pos] {
	case '{':
		return s.object()
	case '[':
		return s.array()
	case '"':
		t, decoded, err := s.token()
		if err != nil {
			return err
		}
		return s.stringValue(t, decoded)
	}
	for ; s.pos < len(s.raw); s.pos++ { // a number, true, false or null
		switch s.raw[s.pos] {
		case ',', ']', '}', ' ', '\t', '\r', '\n':
			return nil
		}
	}
	return nil
}

// members calls visit at each member or element up to the closing bracket.
func (s *scan) members(end byte, visit func(i int) error) error {
	s.pos++
	s.path = append(s.path, step{})
	defer func() { s.path = s.path[:len(s.path)-1] }()
	for i := 0; ; i++ {
		s.space()
		switch s.raw[s.pos] {
		case end:
			s.pos++
			return nil
		case ',':
			s.pos++
		}
		if err := visit(i); err != nil {
			return err
		}
	}
}

func (s *scan) array() error {
	return s.members(']', func(i int) error {
		s.path[len(s.path)-1] = step{array: true, index: i}
		return s.node()
	})
}

func (s *scan) object() error {
	level := len(s.path)
	// Whether data is base64 depends on the type, which can come after it.
	block := s.isBlock()
	var kind string
	var data token
	var dataValue []byte
	var dataStep step

	err := s.members('}', func(i int) error {
		s.space()
		t, name, err := s.token()
		if err != nil {
			return err
		}
		t.name = true
		if t.size != t.end-t.start-2 {
			name = bytes.Clone(name) // it was decoded
		}
		s.path[level] = step{key: name, index: i}
		if err := s.value(t, name, false); err != nil {
			return err
		}
		s.space()
		s.pos++ // the colon
		s.space()
		if !block || s.raw[s.pos] != '"' {
			return s.node()
		}
		v, decoded, err := s.token()
		if err != nil {
			return err
		}
		switch string(name) {
		case "data":
			data, dataValue, dataStep = v, bytes.Clone(decoded), s.path[level]
			return nil
		case "type":
			kind = string(decoded)
		}
		return s.stringValue(v, decoded)
	})
	if err != nil || data.end == 0 {
		return err
	}
	s.path = append(s.path, dataStep)
	defer func() { s.path = s.path[:level] }()
	return s.value(data, dataValue, kind == string(mcp.ContentImage) || kind == string(mcp.ContentAudio))
}

// token reads the string at s.pos and counts it. The decoded text is valid until
// the next call.
func (s *scan) token() (token, []byte, error) {
	if s.strings++; s.strings > s.engine.strings {
		return token{}, nil, errTooLarge
	}
	t := token{start: s.pos}
	end := t.start + 1 + bytes.IndexByte(s.raw[t.start+1:], '"')
	if bytes.IndexByte(s.raw[t.start+1:end], '\\') < 0 {
		t.end, t.size = end+1, end-t.start-1
		s.pos = t.end
		return t, s.raw[t.start+1 : end], nil
	}
	for i := t.start + 1; ; i++ {
		switch s.raw[i] {
		case '\\':
			i++
			continue
		case '"':
		default:
			continue
		}
		t.end = i + 1
		break
	}
	s.pos = t.end
	s.decoded = appendUnescaped(s.decoded[:0], s.raw[t.start+1:t.end-1])
	t.size = len(s.decoded)
	return t, s.decoded, nil
}

// appendUnescaped decodes the inside of a valid JSON string. jsonrpc.UnquoteString
// does the same, but checks the string again.
func appendUnescaped(dst, src []byte) []byte {
	for {
		i := bytes.IndexByte(src, '\\')
		if i < 0 {
			return append(dst, src...)
		}
		dst = append(dst, src[:i]...)
		c := src[i+1]
		src = src[i+2:]
		switch c {
		case 'b':
			c = '\b'
		case 'f':
			c = '\f'
		case 'n':
			c = '\n'
		case 'r':
			c = '\r'
		case 't':
			c = '\t'
		case 'u':
			r := hex4(src)
			src = src[4:]
			if utf16.IsSurrogate(r) { // the other half follows as \uXXXX
				r = utf16.DecodeRune(r, hex4(src[2:]))
				src = src[6:]
			}
			dst = utf8.AppendRune(dst, r)
			continue
		}
		dst = append(dst, c)
	}
}

func hex4(b []byte) (r rune) {
	for _, c := range b[:4] {
		switch {
		case c >= 'a':
			c -= 'a' - 10
		case c >= 'A':
			c -= 'A' - 10
		default:
			c -= '0'
		}
		r = r<<4 | rune(c)
	}
	return r
}

// stringValue scans the string value at the current path.
func (s *scan) stringValue(t token, decoded []byte) error {
	p := s.path
	if s.sub.content && len(p) >= 3 && p[0].is("content") && p[1].array {
		resource := len(p) == 4 && p[2].is("resource")
		switch last := p[len(p)-1]; {
		case (len(p) == 3 || resource) && last.is("text"):
			return s.contentText(t, decoded, p[1].index, resource)
		case resource && last.is("blob"):
			return s.value(t, decoded, true)
		}
	}
	return s.value(t, decoded, false)
}

// isBlock reports whether the current path is that of a content block.
func (s *scan) isBlock() bool {
	return s.sub.content && len(s.path) == 2 && s.path[0].is("content") && s.path[1].array
}

// Members whose value has a meaning for the protocol or for the caller. A masked
// one would change what the message says. * stands for any index.
var (
	protectedParams = [][]string{
		{"name"}, {"cursor"}, {"_meta", mcp.MetaProgressToken}, {"_meta", mcp.MetaProtocolVersion},
	}
	protectedResult = [][]string{
		{"resultType"}, {"nextCursor"}, {"cacheScope"}, {"protocolVersion"}, {"supportedVersions", "*"},
		{"tools", "*", "name"},
		{"content", "*", "type"}, {"content", "*", "mimeType"}, {"content", "*", "data"},
		{"content", "*", "resource", "type"}, {"content", "*", "resource", "mimeType"}, {"content", "*", "resource", "blob"},
	}
)

// protected reports whether the value at path cannot be masked.
func (s *scan) protected(path []step) bool {
	list := protectedParams
	if s.sub.result {
		list = protectedResult
	}
	for _, p := range list {
		if matches(p, path) {
			return true
		}
	}
	return s.sub.result && inSchema(path)
}

func matches(pattern []string, path []step) bool {
	if len(pattern) != len(path) {
		return false
	}
	for i, name := range pattern {
		if (name == "*") != path[i].array || (name != "*" && !path[i].is(name)) {
			return false
		}
	}
	return true
}

// inSchema reports whether path leads to a string in the schema of a tool that is
// more than a text for people. The values below default, const, enum and examples
// are data, also when a member there is called title.
func inSchema(path []step) bool {
	if len(path) < 4 || !path[0].is("tools") || !path[1].array || (!path[2].is("inputSchema") && !path[2].is("outputSchema")) {
		return false
	}
	for _, p := range path[3 : len(path)-1] {
		if p.is("default") || p.is("const") || p.is("enum") || p.is("examples") {
			return true
		}
	}
	last := path[len(path)-1]
	return !last.is("title") && !last.is("description") && !last.is("$comment")
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9_.$-]{1,64}$`)

// pointer returns the JSON Pointer of path. Names come from the other side, so
// one that is not a plain identifier, or that a rule found, is replaced by * and
// its position in the object.
func pointer(path []step) string {
	var b strings.Builder
	for _, p := range path {
		b.WriteByte('/')
		switch {
		case p.array:
			b.WriteString(strconv.Itoa(p.index))
		case !p.hit && plainName.Match(p.key):
			b.Write(p.key)
		default:
			b.WriteByte('*')
			b.WriteString(strconv.Itoa(p.index))
		}
	}
	return b.String()
}
