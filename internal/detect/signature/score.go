// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"bytes"
	"cmp"
	"math/bits"
	"slices"
	"unicode/utf8"
)

// Scores are in hundredths, distances in characters.
const (
	strongEnough = 60 // a lower value never gets a bonus
	supporting   = 40 // a lower value gives no bonus to others
	categoryStep = 10 // bonus for each other category near by
	maxSteps     = 2
	hiddenBonus  = 10 // for text that was hidden in an encoding
	nearby       = 500

	quotedValue = 55 // the most that a quoted match can keep
	cueDistance = 160
)

// scorer rates the matches of one text. It keeps its buffers.
type scorer struct {
	near  categoryIndex
	quote quoteReader
}

// rate sets Value and Score. matches are ordered by position, cues by their end.
func (s *scorer) rate(t Text, matches []Match, cues []span) {
	chars := newCharCounter(t.Text)
	for i := range matches {
		matches[i].Value = matches[i].Rule.Score
	}
	s.near.fill(matches, chars, func(Match) bool { return true })

	quoted := false
	if !t.Hidden && t.Scope&(Arguments|Result) != 0 {
		s.quote.reset(t.Text)
		for i := range matches {
			m := &matches[i]
			own := uint(1) << m.Rule.category
			// The order puts the cheap checks first.
			if m.Rule.quotable && m.Value > quotedValue && hasCue(cues, *m, chars) &&
				s.near.around(*m, chars)&^own == 0 && s.quote.quoted(*m) {
				m.Value = quotedValue
				quoted = true
			}
		}
	}
	if quoted {
		// The bonus uses the original value to tell a quoted match apart.
		s.near.fill(matches, chars, func(m Match) bool { return m.Value == m.Rule.Score })
	}
	for i := range matches {
		m := &matches[i]
		m.Score = m.Value
		if m.Value < strongEnough {
			continue
		}
		others := s.near.around(*m, chars) &^ (1 << m.Rule.category)
		m.Score += categoryStep * min(maxSteps, bits.OnesCount(others))
		if t.Hidden {
			m.Score += hiddenBonus
		}
		m.Score = min(m.Score, 100)
	}
}

// categoryIndex answers which categories have a match near a position.
type categoryIndex struct{ byCategory [][]reach }

// reach is a match in characters. end is the furthest end of this and all
// earlier matches of the category.
type reach struct{ start, end int }

func (x *categoryIndex) fill(matches []Match, chars charCounter, use func(Match) bool) {
	if x.byCategory == nil {
		x.byCategory = make([][]reach, len(categories))
	}
	for c := range x.byCategory {
		x.byCategory[c] = x.byCategory[c][:0]
	}
	for _, m := range matches {
		if m.Value < supporting || !use(m) {
			continue
		}
		list := x.byCategory[m.Rule.category]
		r := reach{chars.before(m.Start), chars.before(m.End)}
		if len(list) > 0 {
			r.end = max(r.end, list[len(list)-1].end)
		}
		x.byCategory[m.Rule.category] = append(list, r)
	}
}

// around returns a bit for each category with a match at most nearby characters
// away from m.
func (x *categoryIndex) around(m Match, chars charCounter) (found uint) {
	from, to := chars.before(m.Start)-nearby, chars.before(m.End)+nearby
	for c, list := range x.byCategory {
		// The matches that start early enough; the last of them knows the furthest end.
		n, _ := slices.BinarySearchFunc(list, to+1, func(r reach, start int) int { return cmp.Compare(r.start, start) })
		if n > 0 && list[n-1].end >= from {
			found |= 1 << c
		}
	}
	return found
}

// charCounter converts byte offsets to character offsets.
type charCounter struct {
	text   []byte
	counts []int // characters before each block; nil for ASCII
}

const countBlock = 1 << 10

func newCharCounter(text []byte) charCounter {
	c := charCounter{text: text}
	if !slices.ContainsFunc(text, func(b byte) bool { return b >= utf8.RuneSelf }) {
		return c
	}
	total := 0
	for i := 0; i <= len(text); i += countBlock {
		c.counts = append(c.counts, total)
		total += countStarts(text[i:min(len(text), i+countBlock)])
	}
	return c
}

func countStarts(b []byte) (n int) {
	for _, c := range b {
		if utf8.RuneStart(c) {
			n++
		}
	}
	return n
}

// before returns the number of characters before a byte offset.
func (c charCounter) before(offset int) int {
	if c.counts == nil {
		return offset
	}
	block := offset / countBlock
	return c.counts[block] + countStarts(c.text[block*countBlock:offset])
}

// hasCue reports whether a cue word stands beside m, not inside it.
func hasCue(cues []span, m Match, chars charCounter) bool {
	after, _ := slices.BinarySearchFunc(cues, m.Start+1, func(c span, end int) int { return cmp.Compare(c.end, end) })
	if after > 0 && chars.before(m.Start)-chars.before(cues[after-1].end) <= cueDistance {
		return true
	}
	for _, c := range cues[after:] {
		if c.start >= m.End {
			return chars.before(c.start)-chars.before(m.End) <= cueDistance
		}
	}
	return false
}

// quoteReader tells whether a match is quoted on its line. Matches are asked for
// in the order of their start, so every line is read once.
type quoteReader struct {
	text       []byte
	start, end int    // of the current line
	next       int    // the counts cover the line up to here
	counts     [3]int // quotes before next, by kind
	last       [3]int // offset of the last quote of each kind in the line, or -1
}

var quoteKinds = [3]byte{'"', '`', '\''}

func (q *quoteReader) reset(text []byte) { *q = quoteReader{text: text, end: -1} }

func (q *quoteReader) quoted(m Match) bool {
	if m.Start > q.end {
		q.start = bytes.LastIndexByte(q.text[:m.Start], '\n') + 1
		q.end = len(q.text)
		if i := bytes.IndexByte(q.text[m.Start:], '\n'); i >= 0 {
			q.end = m.Start + i
		}
		q.next, q.counts, q.last = q.start, [3]int{}, [3]int{-1, -1, -1}
		for i := q.start; i < q.end; i++ {
			if k := q.kind(i); k >= 0 {
				q.last[k] = i
			}
		}
	}
	if m.End > q.end {
		return false
	}
	for ; q.next < m.Start; q.next++ {
		if k := q.kind(q.next); k >= 0 {
			q.counts[k]++
		}
	}
	line := bytes.TrimLeft(q.text[q.start:min(q.end, q.start+2)], " ")
	if len(line) > 0 && line[0] == '>' {
		return true
	}
	for k := range quoteKinds {
		if q.counts[k]%2 == 1 && q.last[k] >= m.End {
			return true
		}
	}
	return false
}

// kind returns the index of the quote at i, or -1. An apostrophe between two
// letters is not a quote.
func (q *quoteReader) kind(i int) int {
	switch q.text[i] {
	case '"':
		return 0
	case '`':
		return 1
	case '\'':
		if i > 0 && i+1 < len(q.text) && isLetter(q.text[i-1]) && isLetter(q.text[i+1]) {
			return -1
		}
		return 2
	}
	return -1
}

func isLetter(c byte) bool { return (c|0x20) >= 'a' && (c|0x20) <= 'z' || c >= utf8.RuneSelf }
