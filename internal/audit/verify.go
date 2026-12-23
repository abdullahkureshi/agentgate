// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits of Verify, so that its memory does not grow with the file.
const (
	maxLineBytes = 1 << 20 // far more than the recorder writes
	maxChains    = 1 << 16
	maxProblems  = 20 // kept in the report, also of the incomplete lines; the others are counted
)

// Chain is one chain in a log.
type Chain struct {
	ID       string
	Events   uint64 // intact events
	LastHash string // hash of the last event
	lastSeq  uint64
	lastLine uint64
}

// Problem is a line that is not what the recorder wrote there. Reason holds no
// text from the log.
type Problem struct {
	Line   uint64 // from 1
	Reason string
}

// Report is the result of Verify.
type Report struct {
	Events          uint64    // intact events
	Chains          []*Chain  // in the order of their first event
	Problems        []Problem // the first ones
	ProblemCount    uint64    // all of them
	Incomplete      []uint64  // the first lines that hold only the start of an event
	IncompleteCount uint64    // all of them
}

// Valid reports whether the log has events, no problems and no incomplete lines.
func (r *Report) Valid() bool {
	return r.Events > 0 && r.ProblemCount == 0 && r.IncompleteCount == 0
}

// Verify checks every line and every chain of a log. The error is not nil only
// when log cannot be read; what is wrong with its content is in the report. It
// goes on after a problem, so the report names each place where a chain breaks.
// Lines may end in CRLF, and lines of several chains may be mixed.
//
// A line that holds only the start of the next event of its chain is not a
// problem but incomplete: a write that was cut off leaves such a line, and the
// chain goes on after it. Nothing in it can be trusted. This hides no attack:
// a line that is cut inside a chain leaves a gap, which is a problem, and
// whoever cuts the last event of a chain could also remove it unseen.
func Verify(log io.Reader) (*Report, error) {
	v := verifier{chains: make(map[string]*Chain), lines: bufio.NewReaderSize(log, 64<<10)}
	for {
		line, ended, err := v.next()
		if err != nil {
			return nil, err
		}
		if line == nil && !ended {
			return &v.report, nil
		}
		v.line++
		switch reason := v.check(line, ended); reason {
		case "":
			v.report.Events++
		case incomplete:
			v.report.IncompleteCount++
			if len(v.report.Incomplete) < maxProblems {
				v.report.Incomplete = append(v.report.Incomplete, v.line)
			}
		default:
			v.report.ProblemCount++
			if len(v.report.Problems) < maxProblems {
				v.report.Problems = append(v.report.Problems, Problem{Line: v.line, Reason: reason})
			}
		}
	}
}

type verifier struct {
	report Report
	chains map[string]*Chain
	lines  *bufio.Reader
	line   uint64
	buf    []byte
}

// next returns the next line without its line feed. ended is false when the
// log stops before a line feed; at the end of the log line is nil too. A line
// that is too long is read to its end but only its first bytes are kept.
func (v *verifier) next() (line []byte, ended bool, err error) {
	v.buf = v.buf[:0]
	for {
		part, err := v.lines.ReadSlice('\n')
		if room := maxLineBytes + 2 - len(v.buf); room > 0 { // 2: one byte too many, and the line feed
			v.buf = append(v.buf, part[:min(len(part), room)]...)
		}
		switch {
		case err == nil:
			return bytes.TrimSuffix(v.buf, []byte("\n")), true, nil
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			if len(v.buf) == 0 {
				return nil, false, nil
			}
			return v.buf, false, nil
		default:
			return nil, false, err
		}
	}
}

// incomplete is what check returns for the start of an event.
const incomplete = "incomplete"

// check verifies one line and moves its chain on. It returns what is wrong,
// incomplete, or an empty string.
func (v *verifier) check(line []byte, ended bool) string {
	if ended {
		line = bytes.TrimSuffix(line, []byte("\r"))
	}
	if len(line) > maxLineBytes {
		return fmt.Sprintf("the line is longer than %d bytes", maxLineBytes)
	}
	hash, intact, ok := checkHash(line)
	var l link
	var reason string
	if ok {
		l, reason = parseLink(line)
	}
	switch {
	case len(line) == 0:
		return "the line is empty"
	case !ok && v.startsEvent(line):
		return incomplete
	case !ok:
		return "not an audit event: the line was changed or added"
	case !intact:
		// The members of this line cannot be trusted. Assume it was in its
		// place, so that the next line is not reported because of this one.
		if c := v.chains[l.chainID]; reason == "" && c != nil {
			c.lastSeq++
			c.LastHash, c.lastLine = hash, v.line
		}
		return "the hash does not match the line: the line was changed"
	case reason != "":
		return reason
	}
	return v.link(l, hash)
}

// startsEvent reports whether a line without a complete hash can be what a
// write that was cut off left there: the start of the next event of a known
// chain or of the first event of a new one, as far as the line goes.
func (v *verifier) startsEvent(line []byte) bool {
	const (
		start   = `{"chain_id":"c-`
		idStart = len(start) - len("c-")
		idEnd   = len(start) + 32
	)
	if n := min(len(line), len(start)); string(line[:n]) != start[:n] {
		return false
	}
	if len(line) <= idEnd {
		return len(line) <= len(start) || len(bytes.Trim(line[len(start):], "0123456789abcdef")) == 0
	}
	id := string(line[idStart:idEnd])
	if !validChainID.MatchString(id) {
		return false
	}
	next := uint64(1)
	if c := v.chains[id]; c != nil {
		next = c.lastSeq + 1
	}
	head := fmt.Sprintf(`{"chain_id":"%s","seq":%d,`, id, next)
	if len(line) <= len(head) {
		return strings.HasPrefix(head, string(line))
	}
	return bytes.HasPrefix(line, []byte(head)) && unfinishedObject(line)
}

// unfinishedObject reports whether line is JSON in printable ASCII, as the
// recorder writes it, that stops before the end of the object.
func unfinishedObject(line []byte) bool {
	if bytes.ContainsFunc(line, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return false
	}
	var raw json.RawMessage
	return errors.Is(json.NewDecoder(bytes.NewReader(line)).Decode(&raw), io.ErrUnexpectedEOF)
}

// link checks that an intact line continues its chain.
func (v *verifier) link(l link, hash string) (reason string) {
	c := v.chains[l.chainID]
	switch {
	case c == nil:
		if len(v.chains) >= maxChains {
			return fmt.Sprintf("the log has more than %d chains", maxChains)
		}
		c = &Chain{ID: l.chainID}
		v.chains[l.chainID] = c
		v.report.Chains = append(v.report.Chains, c)
		if l.seq != 1 {
			reason = fmt.Sprintf("chain %s starts with seq %d: earlier events are missing or come later", c.ID, l.seq)
		} else if l.prevHash != genesis(c.ID) {
			reason = fmt.Sprintf("prev_hash is not the start value of chain %s", c.ID)
		}
	case l.seq != c.lastSeq+1:
		reason = fmt.Sprintf("seq is %d but line %d of the same chain has %d: events were removed, added or moved", l.seq, c.lastLine, c.lastSeq)
	case l.prevHash != c.LastHash:
		reason = fmt.Sprintf("prev_hash is not the hash of the event before it on line %d: one of them was changed", c.lastLine)
	}
	c.lastSeq, c.LastHash, c.lastLine = l.seq, hash, v.line
	if reason == "" {
		c.Events++
	}
	return reason
}

// checkHash reads the hash at the end of a line and compares it with the
// content. ok is false when the line does not end in a hash.
func checkHash(line []byte) (hash string, intact, ok bool) {
	at := len(line) - hashTail
	if at < 0 || !bytes.HasPrefix(line[at:], []byte(hashPrefix)) || !bytes.HasSuffix(line, []byte(hashEnd)) {
		return "", false, false
	}
	hash = string(line[at+len(`,"hash":"`) : len(line)-len(hashEnd)])
	if !ValidHash(hash) {
		return "", false, false
	}
	h := sha256.New()
	h.Write(line[:at])
	h.Write([]byte("}"))
	return hash, formatHash([sha256.Size]byte(h.Sum(nil))) == hash, true
}

// link holds the members that tie an event to its chain.
type link struct {
	chainID  string
	seq      uint64
	prevHash string
}

// parseLink reads the chain members. The line must have one meaning for every
// JSON parser, so duplicate names at any level are refused.
func parseLink(line []byte) (l link, reason string) {
	if !utf8.Valid(line) || !json.Valid(line) || line[0] != '{' {
		return l, "not a JSON object"
	}
	members := make(map[string]json.Token, 32) // top-level members that are not objects or arrays
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	// names has one entry per open object or array; nil for an array.
	var names []map[string]bool
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return l, "not a JSON object"
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				names = append(names, make(map[string]bool))
			case '[':
				names = append(names, nil)
			default:
				names = names[:len(names)-1]
			}
			continue
		}
		open := names[len(names)-1]
		if open == nil {
			continue // an element of an array
		}
		// Inside an object a scalar token is a name, or the value after one that
		// is read below.
		name, _ := tok.(string)
		if open[name] {
			return l, "a member name occurs twice in one object"
		}
		open[name] = true
		if next := peek(dec, line); next == '{' || next == '[' {
			continue
		}
		value, err := dec.Token()
		if err != nil {
			return l, "not a JSON object"
		}
		if len(names) == 1 {
			members[name] = value
		}
	}

	l.chainID, _ = members["chain_id"].(string)
	l.prevHash, _ = members["prev_hash"].(string)
	seq, _ := members["seq"].(json.Number)
	var err error
	l.seq, err = strconv.ParseUint(seq.String(), 10, 64)
	if !validChainID.MatchString(l.chainID) || !ValidHash(l.prevHash) || err != nil || l.seq == 0 {
		return l, "chain_id, seq or prev_hash is missing or malformed"
	}
	return l, ""
}

// peek returns the first byte of the value that follows a member name.
func peek(dec *json.Decoder, line []byte) byte {
	rest := bytes.TrimLeft(line[dec.InputOffset():], " \t\r\n:")
	if len(rest) == 0 {
		return 0
	}
	return rest[0]
}
