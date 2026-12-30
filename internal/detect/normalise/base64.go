// SPDX-License-Identifier: Apache-2.0

package normalise

import (
	"bytes"
	"encoding/base64"
	"hash/maphash"
	"slices"
	"unicode/utf8"
)

const (
	minCandidate   = 24 // shorter runs are ordinary words
	minWrappedLine = 60 // lines from this length on can continue on the next line
	minPrintable   = 16 // shorter runs of text in binary data are noise
)

const (
	b64Common byte = 1 << iota // A-Z a-z 0-9
	b64Std                     // + /
	b64URL                     // - _
	b64Any    = b64Common | b64Std | b64URL
)

var b64Class = func() (t [256]byte) {
	for c := '0'; c <= '9'; c++ {
		t[c] = b64Common
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c], t[c-'a'+'A'] = b64Common, b64Common
	}
	t['+'], t['/'] = b64Std, b64Std
	t['-'], t['_'] = b64URL, b64URL
	return t
}()

// findBase64 queues the text of every base64 run in b.
func (n *Normaliser) findBase64(b []byte, depth int) error {
	// The byte before b[i] never belongs to a run.
	for i := 0; i+minCandidate <= len(b); {
		j := i + minCandidate
		for j > i && b64Class[b[j-1]] != 0 {
			j--
		}
		if j > i {
			if err := n.work(j - i); err != nil {
				return err
			}
			i = j
			continue
		}
		end, err := n.wrappedRun(b, i, depth)
		if err != nil {
			return err
		}
		i = end
	}
	return nil
}

// wrappedRun handles the run that starts at b[i], including the lines that
// continue it, and returns the index after it.
func (n *Normaliser) wrappedRun(b []byte, i, depth int) (int, error) {
	joined := n.joined[:0]
	aligned := true
	lines := 0
	start := i
	for {
		end := i
		for end < len(b) && b64Class[b[end]] != 0 {
			end++
		}
		joined = append(joined, b[i:end]...)
		lines++
		next := end
		if next < len(b) && b[next] == '\r' {
			next++
		}
		length := end - i
		i = end
		if length < minWrappedLine || next >= len(b) || b[next] != '\n' || next+1 >= len(b) || b64Class[b[next+1]] == 0 {
			break
		}
		aligned = aligned && length%4 == 0
		i = next + 1
	}
	n.joined = joined
	if err := n.work(i - start); err != nil {
		return 0, err
	}
	if err := n.run(joined, depth); err != nil {
		return 0, err
	}
	// Lines of another length than whole groups can also be separate texts.
	if lines > 1 && !aligned {
		for _, line := range bytes.Split(b[start:i], []byte("\n")) {
			if err := n.run(bytes.TrimSuffix(line, []byte("\r")), depth); err != nil {
				return 0, err
			}
		}
	}
	return i, nil
}

// run splits a run into candidates that use one of the two alphabets.
func (n *Normaliser) run(b []byte, depth int) error {
	var all byte
	for _, c := range b {
		all |= b64Class[c]
	}
	if all != b64Any {
		return n.candidate(b, depth)
	}
	for _, other := range []byte{b64URL, b64Std} {
		start := 0
		for i := 0; i <= len(b); i++ {
			if i == len(b) || b64Class[b[i]] == other {
				if err := n.candidate(b[start:i], depth); err != nil {
					return err
				}
				start = i + 1
			}
		}
	}
	return nil
}

// candidate decodes b and queues the text in it. Text without both upper and
// lower case is not decoded: it is a hex digest, a UUID or a path.
func (n *Normaliser) candidate(b []byte, depth int) error {
	if len(b) < minCandidate {
		return nil
	}
	var up, low bool
	for _, c := range b {
		up = up || (c >= 'A' && c <= 'Z')
		low = low || (c >= 'a' && c <= 'z')
		if up && low {
			break
		}
	}
	if !up || !low {
		return nil
	}
	if len(b)%4 == 1 {
		b = b[:len(b)-1]
	}
	if ok, err := n.decodeBase64(b); err != nil || !ok {
		return err
	}
	return n.queueDecoded(depth)
}

// queueDecoded queues the text in n.data. Another reading of a value finds most
// texts again; they are not queued twice.
func (n *Normaliser) queueDecoded(depth int) error {
	text := readable(n.data)
	if len(text) == 0 {
		return nil
	}
	if n.seen == nil {
		n.seed, n.seen = maphash.MakeSeed(), make(map[uint64]struct{})
	}
	key := maphash.Bytes(n.seed, text)
	if _, ok := n.seen[key]; ok && n.again {
		return nil
	}
	n.seen[key] = struct{}{}
	if n.candidates++; n.candidates > MaxCandidates || depth >= MaxDepth {
		return ErrTooLarge
	}
	n.queue = append(n.queue, pending{text: text, kind: Base64, depth: depth + 1})
	return nil
}

// decodeBase64 decodes b without padding, in either alphabet, to n.data. Trailing
// bits that are not zero are accepted. An error means that the limit is exceeded.
func (n *Normaliser) decodeBase64(b []byte) (ok bool, err error) {
	if n.decoded += len(b); n.decoded > MaxDecodeBytes {
		return false, ErrTooLarge
	}
	enc := base64.RawStdEncoding
	if bytes.IndexByte(b, '-') >= 0 || bytes.IndexByte(b, '_') >= 0 {
		enc = base64.RawURLEncoding
	}
	var bad error
	n.data, bad = enc.AppendDecode(n.data[:0], b)
	return bad == nil, nil
}

// decodeMember decodes a member that MCP defines as base64 to n.data. White space
// is ignored and padding is optional.
func (n *Normaliser) decodeMember(value []byte) (ok bool, err error) {
	b := value
	if slices.ContainsFunc(value, isASCIISpace) {
		b = make([]byte, 0, len(value))
		for _, c := range value {
			if !isASCIISpace(c) {
				b = append(b, c)
			}
		}
	}
	for range 2 {
		b = bytes.TrimSuffix(b, []byte("="))
	}
	return n.decodeBase64(b) // which rejects every other character
}

// readable returns a copy of the text in decoded data. NUL bytes are dropped
// first, in place, which also reads UTF-16. Data that is not text gives its runs
// of printable ASCII.
func readable(data []byte) []byte {
	data = withoutNUL(data)
	if utf8.Valid(data) && mostlyText(data) {
		return bytes.Clone(data)
	}
	var out []byte
	// The byte before data[i] never belongs to a run.
	for i := 0; i+minPrintable <= len(data); {
		j := i + minPrintable
		for j > i && isPrintable(data[j-1]) {
			j--
		}
		if j > i {
			i = j
			continue
		}
		end := i + minPrintable
		for end < len(data) && isPrintable(data[end]) {
			end++
		}
		if len(out) > 0 {
			out = append(out, '\n')
		}
		out = append(out, data[i:end]...)
		i = end
	}
	return out
}

// withoutNUL removes the NUL bytes from b in place.
func withoutNUL(b []byte) []byte {
	out := b[:0]
	for {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			return append(out, b...)
		}
		out = append(out, b[:i]...)
		b = b[i+1:]
	}
}

func isPrintable(c byte) bool { return c >= 0x20 && c < 0x7F }

// mostlyText reports whether at most 5 % of the characters are controls.
func mostlyText(data []byte) bool {
	total, controls := 0, 0
	for _, r := range string(data) {
		total++
		if isControl(r) {
			controls++
		}
	}
	return controls*20 <= total
}
