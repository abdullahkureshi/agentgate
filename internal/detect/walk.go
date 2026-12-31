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

// space skips white space, the only bytes up to ' ' between the tokens of valid
// JSON.
func (s *scan) space() {
	for s.pos < len(s.raw) && s.raw[s.pos] <= ' ' {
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
	i := s.pos // a number, true, false or null
	for i < len(s.raw) && s.raw[i] > ' ' && s.raw[i] != ',' && s.raw[i] != ']' && s.raw[i] != '}' {
		i++
	}
	s.pos = i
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
			if v.size != v.end-v.start-2 {
				decoded = bytes.Clone(decoded) // it is in s.decoded
			}
			data, dataValue, dataStep = v, decoded, s.path[level]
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
	start := s.pos
	text := s.raw[start+1:]
	if n := plainLength(text); n >= 0 {
		s.pos = start + n + 2
		return token{start: start, end: s.pos, size: n}, text[:n], nil
	}
	var n int
	s.decoded, n = appendUnquoted(s.decoded[:0], text)
	s.pos = start + 1 + n
	return token{start: start, end: s.pos, size: len(s.decoded)}, s.decoded, nil
}

// plainLength returns the length of the valid JSON string that starts at text,
// behind its first quote, or -1 when it has an escape.
func plainLength(text []byte) int {
	for i := range shortRun {
		switch text[i] {
		case '"':
			return i
		case '\\':
			return -1
		}
	}
	n := bytes.IndexByte(text, '"')
	if bytes.IndexByte(text[:n], '\\') >= 0 {
		return -1
	}
	return n
}

// shortRun is the length up to which a loop is faster than a call.
const shortRun = 16

// unescaped maps the letter of a short escape to its character.
var unescaped = [256]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

// appendUnquoted decodes a valid JSON string that starts at src, behind its first
// quote, and returns the length of the string with the quote that ends it.
// jsonrpc.UnquoteString does the same, but checks the string again.
func appendUnquoted(dst, src []byte) (out []byte, size int) {
	quote := 0 // no quote is between i and here
	for i := 0; ; {
		// JSON inside a string has an escape every few characters.
		for stop := i + shortRun; i < stop && src[i] != '"' && src[i] != '\\'; i++ {
			dst = append(dst, src[i])
		}
		if src[i] != '"' && src[i] != '\\' {
			if quote < i {
				quote = i + bytes.IndexByte(src[i:], '"')
			}
			n := bytes.IndexByte(src[i:quote], '\\')
			if n < 0 {
				n = quote - i
			}
			dst = append(dst, src[i:i+n]...)
			i += n
		}
		if src[i] == '"' {
			return dst, i + 1
		}
		c := src[i+1]
		i += 2
		if c != 'u' {
			dst = append(dst, unescaped[c])
			continue
		}
		r := hex4(src[i:])
		i += 4
		if utf16.IsSurrogate(r) { // the other half follows as \uXXXX
			r = utf16.DecodeRune(r, hex4(src[i+2:]))
			i += 6
		}
		dst = utf8.AppendRune(dst, r)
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
		{"content", "*", "type"}, {"content", "*", "mimeType"}, {"content", "*", "data"}, {"content", "*", "uri"},
		{"content", "*", "resource", "type"}, {"content", "*", "resource", "mimeType"}, {"content", "*", "resource", "blob"},
		{"content", "*", "resource", "uri"},
		{"content", "*", "annotations", "audience", "*"}, {"content", "*", "annotations", "lastModified"},
		{"tools", "*", "execution", "taskSupport"}, {"serverInfo", "websiteUrl"},
	}
	// The objects that can have icons. All strings of an icon have a fixed form.
	withIcons = [][]string{{"content", "*"}, {"tools", "*"}, {"serverInfo"}}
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
	return s.sub.result && (inIcon(path) || inSchema(path))
}

// inIcon reports whether path leads to a member of an icon that MCP defines: src,
// mimeType, sizes or theme.
func inIcon(path []step) bool {
	for _, p := range withIcons {
		n := len(p)
		if len(path) < n+3 || !matches(p, path[:n]) || !path[n].is("icons") || !path[n+1].array {
			continue
		}
		member := path[n+2]
		if len(path) == n+3 {
			return member.is("src") || member.is("mimeType") || member.is("theme")
		}
		return len(path) == n+4 && member.is("sizes") && path[n+3].array
	}
	return false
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
