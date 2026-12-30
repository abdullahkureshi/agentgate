// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"bytes"
	"context"
	"errors"
	"hash/maphash"
	"slices"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Limits for one call and direction, counted from Reset.
const (
	MaxPasses      = 3       // decoding passes for HTML entities and percent escapes, per view
	MaxDepth       = 3       // base64 inside base64
	MaxCandidates  = 4096    // base64 runs that hold a text
	MaxOutputBytes = 4 << 20 // bytes of all views together

	// MaxDecodeBytes bounds the base64 that is decoded, also when no text is in
	// it. File paths look like base64, so there can be many such runs.
	MaxDecodeBytes = 16 << 20
)

// checkEvery is how many bytes are processed between two looks at the context.
const checkEvery = 64 << 10

var (
	// ErrTooLarge says that a limit is exceeded, so part of the value was not
	// looked at.
	ErrTooLarge = errors.New("normalise: limit exceeded")
	// ErrUnprocessable says that a value is not valid UTF-8, or that a base64
	// member does not decode.
	ErrUnprocessable = errors.New("normalise: value cannot be decoded")
)

// Kind says where the text of a view was found.
type Kind uint8

// Kinds of views. Next returns a view of the kind Main when a value can be read
// in more than one way: it is not a hidden text.
const (
	Main   Kind = iota // the value itself
	Base64             // decoded from base64
	Tags               // written in Unicode tag characters
)

// View is one normalised text.
type View struct {
	Text []byte // valid until the next call of a method of the Normaliser
	Kind Kind
}

type pending struct {
	text  []byte
	kind  Kind
	depth int
	own   bool // the text is in a buffer of the Normaliser and in no other pending
	reading
}

// maxEscapes is how often JSON escapes are decoded in a text that is not JSON as
// a whole.
const maxEscapes = 2

// reading says how a text is read. The zero value is the first reading of every
// text. Others are queued only when the text gives a reason for them, so a text
// without escapes, tags or terminal codes pays nothing. Each one goes on from the text
// of the one before, and none replaces another, so a reading never hides what the
// first one shows. The reading without tags comes last, and only for the text with all
// escapes decoded: a "<" that was an escape can then break a tag (docs/detection.md).
//
// A text has at most 2 * (2 + maxEscapes) readings: the two for terminal codes, and
// for each of them the text as it is, with escapes decoded once and twice, and then
// without HTML tags. All of them count for MaxOutputBytes.
type reading struct {
	keepFinal bool // see appendWithoutCSI
	forked    bool // the reading with keepFinal is queued, or is this one
	escapes   int  // how often escapes were decoded
	stripped  bool // without HTML tags; always the last reading
}

func (r reading) first() bool { return r == reading{} }

// Normaliser makes the views of the values of one call. It keeps its buffers, so
// it can be reused after Reset. It is not safe for concurrent use.
type Normaliser struct {
	ctx        context.Context
	unchecked  int // bytes processed since the last look at ctx
	candidates int
	decoded    int // bytes of base64
	output     int
	queue      []pending
	next       int

	scratch [2][]byte // the steps write to these in turn
	turn    int
	joined  []byte   // lines of a base64 run
	data    []byte   // decoded from base64
	view    []byte   // text of the last View
	spare   [][]byte // for the texts of readings
	reread  bool     // spare was used in this call
	tags    []byte   // tag characters of the current view
	wide    bool     // the current view has letters that may look Latin
	coded   bool     // the current view had terminal codes
	again   bool     // the current view is not the first reading of its text

	seed maphash.Seed
	seen map[uint64]struct{} // texts found in base64 in the current value
}

// Reset prepares n for the next call.
func (n *Normaliser) Reset(ctx context.Context) {
	n.ctx = ctx
	n.unchecked, n.candidates, n.decoded, n.output = 0, 0, 0, 0
	n.dropQueue()
}

// Release drops everything that belongs to a call, and buffers larger than
// maxBuffer bytes.
func (n *Normaliser) Release(maxBuffer int) {
	n.ctx = nil
	n.dropQueue()
	if len(n.seen) > 1<<8 {
		n.seen = nil // a map never gets smaller
	}
	clear(n.seen)
	for _, b := range []*[]byte{&n.scratch[0], &n.scratch[1], &n.joined, &n.data, &n.view, &n.tags} {
		if cap(*b) > maxBuffer {
			*b = nil
		}
		clear((*b)[:cap(*b)])
	}
	if n.reread { // the usual call does not pay for the buffers of an earlier one
		n.reread = false
		spare := n.spare[:0]
		for _, b := range n.spare {
			if cap(b) <= maxBuffer {
				clear(b[:cap(b)])
				spare = append(spare, b)
			}
		}
		clear(n.spare[len(spare):])
		n.spare = spare
	}
}

func (n *Normaliser) dropQueue() {
	clear(n.queue)
	n.queue, n.next = n.queue[:0], 0
}

// Append appends the main view of value to dst and queues its hidden views for
// Next. White space at the start of value joins a separator at the end of dst.
// value must stay as it is until Next has returned all views.
func (n *Normaliser) Append(dst, value []byte) ([]byte, error) {
	// Most strings are short and need no step but the last.
	if len(value) < minCandidate && classify(value) == 0 {
		return n.finish(dst, value, 0)
	}
	n.forget()
	return n.process(dst, pending{text: value}, true)
}

// forget starts a new value.
func (n *Normaliser) forget() {
	if len(n.seen) > 0 { // most payloads have thousands of values without base64
		clear(n.seen)
	}
}

// AppendBase64 is Append for a member that MCP defines as base64. The decoded
// data becomes a hidden view.
func (n *Normaliser) AppendBase64(dst, value []byte) ([]byte, error) {
	n.forget()
	n.again = false
	if ok, err := n.decodeMember(value); err != nil {
		return dst, err
	} else if !ok {
		return dst, ErrUnprocessable
	}
	if err := n.queueDecoded(0); err != nil {
		return dst, err
	}
	return n.process(dst, pending{text: value}, false)
}

// Pending reports whether Next has a view or an error to return.
func (n *Normaliser) Pending() bool { return n.next < len(n.queue) }

// Next returns the next hidden view of the values appended so far. ok is false
// when there is none.
func (n *Normaliser) Next() (v View, ok bool, err error) {
	if n.next == len(n.queue) {
		n.dropQueue()
		return View{}, false, nil
	}
	p := n.queue[n.next]
	n.queue[n.next].text = nil
	n.next++
	n.view, err = n.process(n.view[:0], p, true)
	if p.own && (p.forked || !n.coded) { // or else a new reading holds it, too
		n.keep(p.text)
	}
	if err != nil {
		return View{}, false, err
	}
	return View{Text: n.view, Kind: p.kind}, true, nil
}

// work counts processed bytes and looks at the context now and then.
func (n *Normaliser) work(bytes int) error {
	if n.unchecked += bytes; n.unchecked < checkEvery {
		return nil
	}
	n.unchecked = 0
	return n.ctx.Err()
}

// swap returns the buffer for the output of the next step. Its input is in the
// other one, or in the value itself.
func (n *Normaliser) swap() *[]byte {
	n.turn ^= 1
	b := &n.scratch[n.turn]
	*b = (*b)[:0]
	return b
}

func (n *Normaliser) process(dst []byte, p pending, search bool) ([]byte, error) {
	text := p.text
	if err := n.work(len(text)); err != nil {
		return dst, err
	}
	n.tags, n.wide, n.coded = n.tags[:0], false, false
	n.again = !p.first()
	f := classify(text)
	if f != 0 { // most strings need none of the steps
		var err error
		if text, f, err = n.decode(text, f, p.keepFinal); err != nil {
			return dst, err
		}
	}
	if n.coded && !p.forked {
		p.forked = true // also for the readings that follow this one
		again := p
		again.keepFinal, again.own = true, false
		n.queue = append(n.queue, again)
	}
	if f&(classBackslash|classLess) != 0 && !p.stripped {
		n.queueNext(p, text, f)
	}
	if len(n.tags) > 0 && !p.keepFinal {
		// A tag character takes at least four bytes, so tags inside tags end.
		n.queue = append(n.queue, pending{text: append([]byte(nil), n.tags...), kind: Tags, depth: p.depth})
	}
	if search && len(text) >= minCandidate {
		if err := n.findBase64(text, p.depth); err != nil {
			return dst, err
		}
	}
	if n.wide {
		text = n.latinise(text)
	}
	return n.finish(dst, text, f)
}

// queueNext queues the reading that follows p, whose decoded text is text.
func (n *Normaliser) queueNext(p pending, text []byte, f class) {
	var b []byte
	if last := len(n.spare) - 1; last >= 0 {
		b, n.spare = n.spare[last], n.spare[:last]
	}
	n.reread = true
	p.own = true
	var ok bool
	if f&classBackslash != 0 && p.escapes < maxEscapes {
		if b, ok = appendUnescaped(slices.Grow(b, len(text)), text); ok {
			p.text = b
			p.escapes++
			n.queue = append(n.queue, p)
			return
		}
	}
	if f&classLess != 0 && mayHoldTag(text) {
		if b, ok = appendWithoutTags(slices.Grow(b, len(text)), text); ok {
			p.text = b
			p.stripped = true
			n.queue = append(n.queue, p)
			return
		}
	}
	n.keep(b)
}

// keep saves the buffer of a reading for the next one.
func (n *Normaliser) keep(b []byte) {
	if cap(b) > 0 && len(n.spare) < 2 { // two are in use at most, unless a call has many values with readings
		n.spare = append(n.spare, b[:0])
	}
}

// finish appends text to dst after the last step.
func (n *Normaliser) finish(dst, text []byte, f class) ([]byte, error) {
	before := len(dst)
	if f&classWide == 0 {
		dst = appendFinalASCII(dst, text)
	} else {
		dst = appendFinal(dst, text)
	}
	if n.output += len(dst) - before; n.output > MaxOutputBytes {
		return dst, ErrTooLarge
	}
	return dst, n.work(len(text))
}

// decode cleans text and decodes what is encoded in place.
func (n *Normaliser) decode(text []byte, f class, keepFinal bool) ([]byte, class, error) {
	if f&classWide != 0 && !utf8.Valid(text) {
		return nil, 0, ErrUnprocessable
	}
	// NFKC can put quotes into the text that break the JSON, so look before it.
	unescaped := false
	if f&classBackslash != 0 && isJSON(text) {
		text, unescaped = n.unescapeJSON(text), true
		f = classify(text)
	}
	text, f, err := n.clean(text, f, keepFinal)
	if err != nil {
		return nil, 0, err
	}
	if !unescaped && f&classBackslash != 0 && isJSON(text) {
		text = n.unescapeJSON(text)
		if text, f, err = n.clean(text, classify(text), keepFinal); err != nil {
			return nil, 0, err
		}
	}
	for pass := 0; f&(classAmp|classPercent) != 0; pass++ {
		next, changed := n.decodeOnce(text, f)
		if !changed {
			// decodeOnce may have used the buffer of text again, but then it wrote
			// the same bytes at the same places.
			break
		}
		if pass == MaxPasses {
			return nil, 0, ErrTooLarge
		}
		if text, f, err = n.clean(next, classify(next), keepFinal); err != nil {
			return nil, 0, err
		}
	}
	return text, f, nil
}

func (n *Normaliser) unescapeJSON(text []byte) []byte {
	b := n.swap()
	*b = appendJSONUnescaped(*b, text)
	return *b
}

// decodeOnce decodes HTML entities and then percent escapes.
func (n *Normaliser) decodeOnce(text []byte, f class) (out []byte, changed bool) {
	if f&classAmp != 0 {
		b := n.swap()
		*b, changed = appendEntities(*b, text)
		text = *b
	}
	// An entity can stand for a percent sign.
	if f&classPercent != 0 || changed {
		b := n.swap()
		var c bool
		*b, c = appendPercent(*b, text)
		text, changed = *b, changed || c
	}
	return text, changed
}

// clean removes terminal codes, applies NFKC, collects the tag characters and
// removes what shows nothing.
func (n *Normaliser) clean(text []byte, f class, keepFinal bool) ([]byte, class, error) {
	if f&classEscape != 0 || (f&classWide != 0 && bytes.Contains(text, []byte(c1CSI))) {
		b := n.swap()
		var removed bool
		*b, removed = appendWithoutCSI(*b, text, keepFinal)
		text = *b
		n.coded = n.coded || removed
	}
	if f&(classWide|classControl) == 0 {
		return text, f, nil
	}
	// NFKC can make a text many times longer. White space that a later step
	// removes is at most the length of the text.
	limit := MaxOutputBytes - n.output + len(text)
	b := n.swap()
	out := *b
	var segment [128]byte
	for len(text) > 0 {
		plain, end := n.spans(text)
		out = append(out, text[:plain]...)
		if err := n.work(plain); err != nil {
			*b = out
			return nil, 0, err
		}
		other := text[plain:end]
		text = text[end:]
		for len(other) > 0 {
			span := norm.NFKC.QuickSpan(other)
			if span > 0 {
				out = n.appendVisible(out, other[:span])
			} else {
				span = norm.NFKC.NextBoundary(other, true)
				out = n.appendVisible(out, norm.NFKC.Append(segment[:0], other[:span]...))
			}
			other = other[span:]
			if len(out) > limit {
				*b = out
				return nil, 0, ErrTooLarge
			}
			if err := n.work(span); err != nil {
				*b = out
				return nil, 0, err
			}
		}
	}
	*b = out
	return out, classify(out), nil
}

// spans splits the start of text: text[:plain] stays as it is, and text[plain:end]
// has to be normalised. A plain character never combines with what stands before
// it, so the parts can be handled one by one.
func (n *Normaliser) spans(text []byte) (plain, end int) {
	last := 0 // start of the last plain character
	for plain < len(text) {
		if c := text[plain]; c < utf8.RuneSelf && traits[c] != 0 { // the usual case, without a call
			last = plain
			plain++
			continue
		}
		t, size := traitsAt(text, plain)
		if t&traitPlain == 0 {
			break
		}
		n.wide = n.wide || t&traitWide != 0
		last = plain
		plain += size
	}
	if plain == len(text) {
		return plain, plain
	}
	end = plain
	for end < len(text) {
		t, size := traitsAt(text, end)
		if t&traitPlain != 0 {
			break
		}
		end += size
	}
	return last, end // the next character can change the last one, as in e and U+0301
}

// appendVisible appends the characters of b that are kept.
func (n *Normaliser) appendVisible(dst, b []byte) []byte {
	kept := 0 // b[kept:i] is not copied yet
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			if classes[c]&classControl != 0 {
				dst = append(dst, b[kept:i]...)
				kept = i + 1
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if removed(r) {
			dst = append(dst, b[kept:i]...)
			kept = i + size
			if letter, ok := tagLetter(r); ok {
				n.tags = append(n.tags, letter)
			}
		} else if mayLookLatin(r) {
			n.wide = true
		}
		i += size
	}
	return append(dst, b[kept:]...)
}

// latinise replaces lookalikes in every run of letters that also has an ASCII
// letter. Words in one alphabet stay as they are.
func (n *Normaliser) latinise(text []byte) []byte {
	b := n.swap()
	out := *b
	for i := 0; i < len(text); {
		end, ascii, other := i, false, false
		for end < len(text) {
			r, size := utf8.DecodeRune(text[end:])
			if r < utf8.RuneSelf {
				if !isASCIILetter(byte(r)) {
					break
				}
				ascii = true
			} else if !unicode.IsLetter(r) {
				break
			} else {
				other = true
			}
			end += size
		}
		if end == i { // one character that is not a letter
			_, size := utf8.DecodeRune(text[i:])
			out = append(out, text[i:i+size]...)
			i += size
			continue
		}
		if !ascii || !other {
			out = append(out, text[i:end]...)
		} else {
			for _, r := range string(text[i:end]) {
				if latin, ok := lookalikes[r]; ok {
					r = rune(latin)
				}
				out = utf8.AppendRune(out, r)
			}
		}
		i = end
	}
	*b = out
	return out
}

// appendFinalASCII lowers ASCII text and merges white space.
func appendFinalASCII(dst, text []byte) []byte {
	j := len(dst)
	if need := j + len(text); cap(dst) < need {
		dst = append(make([]byte, 0, need+need/4), dst...)
	}
	dst = dst[:j+len(text)]
	for _, c := range text {
		if l := lower[c&0x7F]; l != 0 {
			dst[j] = l
			j++
			continue
		}
		breaks := c != ' ' && c != '\t'
		switch {
		case j > 0 && (dst[j-1] == ' ' || dst[j-1] == '\n'):
			if breaks {
				dst[j-1] = '\n'
			}
		case breaks:
			dst[j] = '\n'
			j++
		default:
			dst[j] = ' '
			j++
		}
	}
	return dst[:j]
}

// appendFinal is appendFinalASCII for any text; it also makes quotes plain.
func appendFinal(dst, text []byte) []byte {
	for i := 0; i < len(text); {
		r := rune(text[i])
		size := 1
		if r < utf8.RuneSelf {
			if l := lower[r]; l != 0 {
				dst = append(dst, l)
				i++
				continue
			}
		} else {
			var t trait
			if t, size = traitsAt(text, i); t&traitFinal != 0 {
				if size == 2 { // most letters; faster than copying a slice
					dst = append(dst, text[i], text[i+1])
				} else {
					dst = append(dst, text[i:i+size]...)
				}
				i += size
				continue
			}
			r, size = utf8.DecodeRune(text[i:])
			if !unicode.IsSpace(r) {
				dst = utf8.AppendRune(dst, toLower(plainQuote(r)))
				i += size
				continue
			}
		}
		i += size
		switch {
		case len(dst) > 0 && (dst[len(dst)-1] == ' ' || dst[len(dst)-1] == '\n'):
			if isLineBreak(r) {
				dst[len(dst)-1] = '\n'
			}
		case isLineBreak(r):
			dst = append(dst, '\n')
		default:
			dst = append(dst, ' ')
		}
	}
	return dst
}
