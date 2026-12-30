// SPDX-License-Identifier: Apache-2.0

package signature

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"unicode/utf8"
)

// MaxPatternBytes is how much text the expressions may read per call and
// direction. It bounds the work for a text made of anchors.
const MaxPatternBytes = 4 << 20

// pieceSize is how many bytes an expression reads between two looks at the context
// when a window is long.
const pieceSize = 16 << 10

// checkEvery is how many bytes are read between two looks at the context.
const checkEvery = 64 << 10

// ErrTooLarge says that MaxPatternBytes is exceeded, so part of the text was not
// looked at.
var ErrTooLarge = errors.New("signature: limit exceeded")

// Match is one place where a rule matched. Offsets are bytes in the scanned text.
type Match struct {
	Rule       *Rule
	Start, End int
	Value      int // score of the rule in hundredths, after the quotation discount
	Score      int // Value with the bonus for its surroundings
}

// Text is one unit for matching and scoring.
type Text struct {
	Text  []byte // normalised
	Scope Scope
	// Hidden marks text that was decoded from base64 or tag characters.
	Hidden bool
}

// Scanner runs a pack over the texts of one call. It keeps its buffers, so it can
// be reused after Reset. It is not safe for concurrent use.
type Scanner struct {
	pack  *Pack
	limit int // bytes for expressions; MaxPatternBytes outside tests

	ctx     context.Context
	read    int // bytes given to expressions
	rules   []ruleState
	touched []int32 // rules with an anchor in the current text
	endings [2][]ending
	states  []blockState // by state of the automaton
	reached []uint32     // states with an ending in the current block
	cues    []span
	matches []Match
	score   scorer
}

type span struct{ start, end int }

type ruleState struct {
	last    [3]int // latest start of an anchor per group
	seen    uint8  // a bit for each group with an anchor
	inBlock uint8  // seen, as it will be at the end of the current block
	windows []span
}

// blockState is what a block has for one state of the automaton.
type blockState struct {
	last   int  // end of the last ending
	useful bool // for a cue, or for a rule that has an anchor of each group
}

// NewScanner returns a Scanner for the pack.
func (p *Pack) NewScanner() *Scanner {
	return &Scanner{pack: p, limit: MaxPatternBytes, rules: make([]ruleState, len(p.rules)),
		states: make([]blockState, len(p.uses))}
}

// Reset prepares s for the next call.
func (s *Scanner) Reset(ctx context.Context) { s.ctx, s.read = ctx, 0 }

// Release drops everything that belongs to a call.
func (s *Scanner) Release() {
	s.ctx = nil
	s.clearText()
	s.score.quote = quoteReader{}
	if cap(s.cues) > 1<<12 || cap(s.matches) > 1<<12 {
		s.cues, s.matches, s.score = nil, nil, scorer{}
	}
	if max(cap(s.endings[0]), cap(s.endings[1])) > 1<<14 {
		s.endings = [2][]ending{}
	}
}

func (s *Scanner) clearText() {
	for _, i := range s.touched {
		st := &s.rules[i]
		*st = ruleState{windows: st.windows[:0]}
	}
	s.touched, s.cues, s.matches = s.touched[:0], s.cues[:0], s.matches[:0]
}

// Scan returns all matches in t, by position. The slice is valid until the next
// call of a method.
func (s *Scanner) Scan(t Text) ([]Match, error) {
	s.clearText()
	if err := s.findAnchors(t); err != nil {
		return nil, err
	}
	for _, i := range s.touched {
		for _, w := range s.rules[i].windows {
			if err := s.runWindow(s.pack.rules[i], t.Text, w); err != nil {
				return nil, err
			}
		}
	}
	if len(s.matches) > 0 {
		s.rate(t)
	}
	return s.matches, nil
}

// rate orders and scores the matches.
func (s *Scanner) rate(t Text) {
	slices.SortFunc(s.matches, func(a, b Match) int {
		return cmp.Or(cmp.Compare(a.Start, b.Start), cmp.Compare(a.Rule.index, b.Rule.index))
	})
	s.score.rate(t, s.matches, s.cues)
}

// findAnchors finds the anchors and cues, and the windows in which a rule can
// match.
func (s *Scanner) findAnchors(t Text) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	a := s.pack.automaton
	if len(t.Text) < minSplit {
		row := uint32(0)
		for i, c := range t.Text {
			if row = a.next[row+uint32(a.class[c])]; row >= accepting {
				row &^= accepting
				s.anchors(t, row, i+1)
			}
		}
		return nil
	}
	for done := 0; done < len(t.Text); {
		// The blocks overlap, so that no literal is cut, and none is too short.
		from := max(0, min(done-a.longest+1, len(t.Text)-minSplit))
		block := t.Text[from:min(len(t.Text), from+checkEvery)]
		s.endings[0], s.endings[1] = a.find(block, s.endings[0][:0], s.endings[1][:0])
		s.lookAhead(t.Scope)
		for _, list := range s.endings {
			for _, e := range list {
				st := &s.states[e.row>>a.shift]
				if (st.useful || st.last == e.end) && from+e.end > done {
					s.anchors(t, e.row, from+e.end)
				}
			}
		}
		done = from + len(block)
		if err := s.ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// lookAhead sets s.states for the endings of a block. Ordinary text is full of
// anchors of rules that miss another group. Such a rule gets no window in the
// block, and later blocks only need its latest anchors, so of each state that is
// not useful the last ending is enough.
func (s *Scanner) lookAhead(scope Scope) {
	for _, state := range s.reached {
		s.states[state] = blockState{}
	}
	s.reached = s.reached[:0]
	for _, list := range s.endings {
		for _, e := range list {
			state := e.row >> s.pack.automaton.shift
			if s.states[state].last == 0 {
				s.reached = append(s.reached, state)
			}
			s.states[state].last = e.end
		}
	}
	for _, state := range s.reached {
		for _, u := range s.pack.uses[state] {
			if u.rule != cueRule && u.scopes&scope != 0 {
				s.rules[u.rule].inBlock |= 1 << u.group
			}
		}
	}
	for _, state := range s.reached {
		for _, u := range s.pack.uses[state] {
			if u.rule == cueRule || (u.scopes&scope != 0 && s.rules[u.rule].inBlock == u.all) {
				s.states[state].useful = true
			}
		}
	}
}

// anchors records the literals that end at end, where the automaton is in the
// state with this row.
func (s *Scanner) anchors(t Text, row uint32, end int) {
	uses := s.pack.uses[row>>s.pack.automaton.shift]
	for i := range uses {
		u := &uses[i]
		at := span{end - u.size, end}
		if u.rule == cueRule {
			s.cues = append(s.cues, at)
			continue
		}
		if u.scopes&t.Scope == 0 {
			continue
		}
		st := &s.rules[u.rule]
		if st.seen == 0 {
			s.touched = append(s.touched, u.rule)
		}
		st.seen |= 1 << u.group
		// Anchors come ordered by their end, so a longer one can start earlier.
		st.last[u.group] = max(st.last[u.group], at.start)
		if st.seen != u.all {
			continue
		}
		// A match holds an anchor of each group. When the last of them is read,
		// the match starts at or before the latest anchor of every group.
		r, first := s.pack.rules[u.rule], at.start
		for g := range r.groups {
			first = min(first, st.last[g])
		}
		if tooFar(t.Text, first, end, r.size) {
			continue
		}
		// One more character on each side is for \b and (?m:^).
		w := span{back(t.Text, end, r.size.max+1), forward(t.Text, first, r.size.max+1)}
		if n := len(st.windows); n > 0 && w.start <= st.windows[n-1].end {
			// An anchor can start before the anchor that ended before it.
			for n > 1 && w.start <= st.windows[n-2].end {
				st.windows[n-2].end = st.windows[n-1].end
				n--
			}
			st.windows = st.windows[:n]
			st.windows[n-1].start = min(st.windows[n-1].start, w.start)
			st.windows[n-1].end = max(st.windows[n-1].end, w.end)
			continue
		}
		st.windows = append(st.windows, w)
	}
}

// tooFar reports whether text[from:to] is longer than the longest match.
func tooFar(text []byte, from, to int, s size) bool {
	n := to - from
	return n > s.maxBytes || (n > s.max && utf8.RuneCount(text[from:to]) > s.max)
}

// runWindow finds the matches of r in a window. Every real match lies inside the
// window with a character to spare on each side. A match that touches an edge can
// be wrong, because the expression does not see the character behind it, and is
// dropped. On the left it can also hide a real match that starts inside it. The
// window is then made longer by one match length, so that a wrong match ends
// before the first real one starts.
func (s *Scanner) runWindow(r *Rule, text []byte, w span) error {
	first := w.start
	found, err := s.find(r, text, w)
	if err == nil && len(found) > 0 && found[0][0] == 0 && first > 0 {
		w.start = back(text, first, r.size.max)
		found, err = s.find(r, text, w)
	}
	if err != nil {
		return err
	}
	for _, m := range found {
		start, end := w.start+m[0], w.start+m[1]
		if (start <= first && first > 0) || (end == w.end && end < len(text)) {
			continue
		}
		s.matches = append(s.matches, Match{Rule: r, Start: start, End: end})
	}
	return nil
}

func (s *Scanner) find(r *Rule, text []byte, w span) ([][]int, error) {
	if s.read += w.end - w.start; s.read > s.limit {
		return nil, ErrTooLarge
	}
	if w.end-w.start > 2*pieceSize {
		return s.findLong(r, text[w.start:w.end])
	}
	return r.re.FindAllIndex(text[w.start:w.end], -1), s.ctx.Err()
}

// findLong returns the same as FindAllIndex, but reads text in pieces and looks at
// the context after each, because an expression cannot be interrupted.
func (s *Scanner) findLong(r *Rule, text []byte) (found [][]int, err error) {
	for pos := 0; pos < len(text); {
		if err := s.ctx.Err(); err != nil {
			return nil, err
		}
		// The expressions below take the start of their text for the start of the
		// whole text, so what stands at pos needs the character before it.
		if pos > 0 {
			before := back(text, pos, 1)
			if m := r.behind().FindIndex(text[before:forward(text, pos, r.size.max+1)]); m != nil {
				found = append(found, []int{pos, before + m[1]})
				pos = before + m[1]
				continue
			}
		}
		// A match that starts before next has all it depends on before end.
		next := len(text)
		if len(text)-pos > pieceSize {
			next = forward(text, back(text, pos+pieceSize, 1), 1)
		}
		m := r.re.FindIndex(text[pos:forward(text, next, r.size.max+1)])
		switch {
		case m == nil || pos+m[0] >= next:
			pos = next
		case m[0] == 0 && pos > 0: // wrong, as seen above
			pos = forward(text, pos, 1)
		default:
			found = append(found, []int{pos + m[0], pos + m[1]})
			pos += m[1]
		}
	}
	return found, nil
}

// back returns the offset n characters before i, or 0.
func back(text []byte, i, n int) int {
	for ; n > 0 && i > 0; n-- {
		i--
		for i > 0 && !utf8.RuneStart(text[i]) {
			i--
		}
	}
	return i
}

// forward returns the offset n characters after i, or the length of text.
func forward(text []byte, i, n int) int {
	for ; n > 0 && i < len(text); n-- {
		i++
		for i < len(text) && !utf8.RuneStart(text[i]) {
			i++
		}
	}
	return i
}
