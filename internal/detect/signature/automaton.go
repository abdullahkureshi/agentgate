// SPDX-License-Identifier: Apache-2.0

package signature

import "math/bits"

// automaton finds all occurrences of a set of literals in one pass
// (Aho-Corasick, with every transition computed in advance).
type automaton struct {
	class   [256]uint8 // bytes that no literal has share class 0
	classes uint32
	// next holds one row per state, with room for 1<<shift classes. An entry is
	// the start of the row of the next state, with accepting set when a literal
	// ends there.
	next  []uint32
	shift int
	// ends lists the literals that end in a state, by row number.
	ends    [][]int32
	longest int // bytes of the longest literal
}

// ending is a place where at least one literal ends.
type ending struct {
	end int
	row uint32 // of the state
}

const accepting = 1 << 31

// minSplit is the length from which find is worth its buffers.
const minSplit = 1 << 10

// find appends the endings in text to first and second; those in second come
// after those in first. Each step has to wait for the state of the step before
// it, so the two halves of the text are read at the same time, which takes little
// more than half as long. text is at least twice as long as the longest literal.
func (a *automaton) find(text []byte, first, second []ending) (_, _ []ending) {
	// The second half starts early enough to see all of a literal that ends
	// behind the middle.
	middle := (len(text) + a.longest) / 2
	start := len(text) - middle
	left, right := text[:middle], text[start:]
	next, class := a.next, &a.class
	var row1, row2 uint32
	for i, c := range left {
		row1 = next[row1+uint32(class[c])]
		row2 = next[row2+uint32(class[right[i]])]
		if (row1 | row2) < accepting {
			continue
		}
		if row1 >= accepting {
			row1 &^= accepting
			first = append(first, ending{i + 1, row1})
		}
		if row2 >= accepting {
			row2 &^= accepting
			if end := start + i + 1; end > middle {
				second = append(second, ending{end, row2})
			}
		}
	}
	return first, second
}

func newAutomaton(literals []string) *automaton {
	a := &automaton{classes: 1}
	for _, l := range literals {
		a.longest = max(a.longest, len(l))
		for i := range len(l) {
			if c := l[i]; a.class[c] == 0 {
				a.class[c] = uint8(a.classes) // valid UTF-8 has fewer than 256 byte values
				a.classes++
			}
		}
	}

	// A trie; 0 means no child, because no edge leads back to the root.
	children := [][]uint32{make([]uint32, a.classes)}
	ends := [][]int32{nil}
	for id, l := range literals {
		state := uint32(0)
		for i := range len(l) {
			c := a.class[l[i]]
			if children[state][c] == 0 {
				children[state][c] = uint32(len(children))
				children = append(children, make([]uint32, a.classes))
				ends = append(ends, nil)
			}
			state = children[state][c]
		}
		ends[state] = append(ends[state], int32(id))
	}

	// Breadth first, so the state of the longest proper suffix is complete.
	suffix := make([]uint32, len(children))
	order := make([]uint32, 1, len(children))
	for i := 0; i < len(order); i++ {
		state := order[i]
		for c := range children[state] {
			child := children[state][c]
			fallback := uint32(0)
			if state != 0 {
				fallback = children[suffix[state]][c]
			}
			if child == 0 {
				children[state][c] = fallback
				continue
			}
			suffix[child] = fallback
			ends[child] = append(ends[child], ends[fallback]...)
			order = append(order, child)
		}
	}

	// The rows keep this order: the first states are visited most, and side by
	// side they stay in the cache.
	a.shift = bits.Len32(a.classes - 1)
	row := make([]uint32, len(children))
	for i, state := range order {
		row[state] = uint32(i) << a.shift
		if len(ends[state]) > 0 {
			row[state] |= accepting
		}
	}
	a.next = make([]uint32, len(children)<<a.shift)
	for i, state := range order {
		a.ends = append(a.ends, ends[state])
		for c, next := range children[state] {
			a.next[i<<a.shift+c] = row[next]
		}
	}
	return a
}
