// SPDX-License-Identifier: Apache-2.0

package signature

// automaton finds all occurrences of a set of literals in one pass
// (Aho-Corasick, with every transition computed in advance).
type automaton struct {
	class   [256]uint8 // bytes that no literal has share class 0
	classes uint32
	// next holds one row of classes per state. An entry is the start of the row
	// of the next state, with accepting set when a literal ends there.
	next []uint32
	// ends lists the literals that end in a state, by row number.
	ends [][]int32
}

const accepting = 1 << 31

func newAutomaton(literals []string) *automaton {
	a := &automaton{classes: 1}
	for _, l := range literals {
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
	row := make([]uint32, len(children))
	for i, state := range order {
		row[state] = uint32(i) * a.classes
		if len(ends[state]) > 0 {
			row[state] |= accepting
		}
	}
	a.next = make([]uint32, 0, uint32(len(children))*a.classes)
	for _, state := range order {
		a.ends = append(a.ends, ends[state])
		for _, next := range children[state] {
			a.next = append(a.next, row[next])
		}
	}
	return a
}
