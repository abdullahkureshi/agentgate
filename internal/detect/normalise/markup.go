// SPDX-License-Identifier: Apache-2.0

package normalise

import "bytes"

// htmlTags holds the elements that make a text look like HTML. The value says
// whether the element starts a new line; the others are part of a line.
var htmlTags = func() map[string]bool {
	t := make(map[string]bool)
	for _, name := range []string{
		"address", "article", "aside", "blockquote", "body", "br", "button", "caption", "center", "dd", "details", "dialog",
		"div", "dl", "dt", "fieldset", "figcaption", "figure", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "head",
		"header", "hr", "html", "iframe", "legend", "li", "main", "menu", "nav", "ol", "option", "p", "pre", "script",
		"section", "select", "style", "summary", "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead",
		"title", "tr", "ul", "video",
	} {
		t[name] = true
	}
	for _, name := range []string{
		"a", "abbr", "b", "bdi", "bdo", "big", "cite", "code", "data", "del", "dfn", "em", "font", "i", "img", "input", "ins",
		"kbd", "label", "link", "mark", "meta", "noscript", "q", "rp", "rt", "ruby", "s", "samp", "small", "span", "strike",
		"strong", "sub", "sup", "svg", "time", "tt", "u", "var", "wbr",
	} {
		t[name] = false
	}
	return t
}()

const maxTagName = 10 // the longest name in htmlTags

// appendWithoutTags appends b to dst without tags and comments. html is false when
// b does not look like HTML: it needs a tag of HTML, any end tag or a comment. A tag
// that starts a new line, such as <p> or <br>, becomes a line break, and every other
// tag nothing, as in a browser.
//
// A tag or comment never holds a "<", also not in quotes. So the text behind a
// quote that does not end stays, and so does a comment around other tags.
func appendWithoutTags(dst, b []byte) (out []byte, html bool) {
	for from, i := 0, 0; ; {
		n := bytes.IndexByte(b[i:], '<')
		if n < 0 {
			return append(dst, b[from:]...), html
		}
		i += n
		size, known, breaks := tagAt(b[i:])
		if size == 0 {
			i++
			continue
		}
		html = html || known
		dst = append(dst, b[from:i]...)
		if breaks {
			dst = append(dst, '\n')
		}
		i += size
		from = i
	}
}

// mayHoldTag reports whether b has a "<" that can start a tag. It keeps code with
// comparisons from being copied.
func mayHoldTag(b []byte) bool {
	for i := 0; ; i++ {
		n := bytes.IndexByte(b[i:], '<')
		if n < 0 || i+n+1 == len(b) {
			return false
		}
		i += n
		if c := b[i+1]; c == '/' || c == '!' || c == '?' || isASCIILetter(c) {
			return true
		}
	}
}

// tagAt reads the tag or comment at the start of b, which starts with "<". size is
// 0 when there is none. known says that it is a sign of HTML.
func tagAt(b []byte) (size int, known, breaks bool) {
	if len(b) < 3 {
		return 0, false, false
	}
	i := 1
	end := b[1] == '/'
	if end {
		i++
	}
	special := b[1] == '!' || b[1] == '?'
	if !special && !isASCIILetter(b[i]) {
		return 0, false, false
	}
	rest := b[1:]
	if n := bytes.IndexByte(rest, '<'); n >= 0 {
		rest = rest[:n]
	}
	if bytes.HasPrefix(rest, []byte("!--")) {
		if n := bytes.Index(rest[3:], []byte("-->")); n >= 0 {
			return 1 + 3 + n + 3, true, false
		}
	}
	n := tagEnd(rest)
	if n < 0 {
		return 0, false, false
	}
	if special {
		return 1 + n + 1, false, false
	}
	var name [maxTagName + 1]byte
	k := 0
	for _, c := range rest[i-1:] {
		if k == len(name) || (!isASCIILetter(c) && (c < '0' || c > '9') && c != '-') {
			break
		}
		name[k] = lower[c]
		k++
	}
	breaks, known = htmlTags[string(name[:k])]
	return 1 + n + 1, known || end, breaks
}

// tagEnd returns the position of the ">" that ends the tag b, or -1. One in quotes
// does not count, unless a quote does not end.
func tagEnd(b []byte) int {
	for i := 0; i < len(b); i++ {
		switch c := b[i]; c {
		case '>':
			return i
		case '"', '\'':
			n := bytes.IndexByte(b[i+1:], c)
			if n < 0 {
				return bytes.IndexByte(b, '>')
			}
			i += n + 1
		}
	}
	return bytes.IndexByte(b, '>')
}
