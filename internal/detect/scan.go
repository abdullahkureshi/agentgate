// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"bytes"
	"context"
	"slices"

	"github.com/abdullahkureshi/agentgate/internal/detect/normalise"
	"github.com/abdullahkureshi/agentgate/internal/detect/signature"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// maxKeptBuffer is the largest buffer that is kept for the next call.
const maxKeptBuffer = 256 << 10

// scan is the state of one payload.
type scan struct {
	engine     *engine
	matcher    *signature.Scanner
	normaliser normalise.Normaliser

	sub     subject
	raw     []byte // the payload
	pos     int    // of the walk in raw
	strings int    // seen so far
	path    []step

	decoded []byte // text of the last string that had escapes
	text    []byte // normalised text of one string
	content []byte // normalised texts of all content blocks
	parts   []part // of content

	score    int // highest score so far, in hundredths
	places   []place
	byStart  map[int]int // index in places by the position in raw
	findings []finding
	byKey    map[findingKey]int
}

// token is a string in the payload.
type token struct {
	start, end int // in raw, with the quotes
	size       int // decoded
	name       bool
}

// part is the text of one content block in scan.content.
type part struct {
	start, end int
	token      token
	block      int
	resource   bool // the text is in the resource of the block
}

// place is a string with a finding.
type place struct {
	token
	pointer   string
	protected bool // cannot be masked

	// The rule with the highest score of a unit that reached the threshold.
	rule  *signature.Rule
	score int
}

// finding is the best match of a rule in a place.
type finding struct {
	rule         *signature.Rule
	place        int
	value, score int
	acting       bool // its unit reached the threshold
}

type findingKey struct {
	rule  *signature.Rule
	place int
}

// release drops everything that belongs to the call.
func (s *scan) release() {
	s.matcher.Release()
	s.normaliser.Release(maxKeptBuffer)
	for _, b := range []*[]byte{&s.decoded, &s.text, &s.content} {
		if cap(*b) > maxKeptBuffer {
			*b = nil
		}
		clear((*b)[:cap(*b)])
	}
	parts := s.parts[:0]
	if cap(parts) > 1<<12 {
		parts = nil
	}
	*s = scan{engine: s.engine, matcher: s.matcher, normaliser: s.normaliser,
		decoded: s.decoded[:0], text: s.text[:0], content: s.content[:0], parts: parts}
}

// payload scans raw.
func (s *scan) payload(ctx context.Context, raw []byte, sub subject) error {
	if len(raw) > s.engine.maxBytes {
		return errTooLarge
	}
	if err := jsonrpc.Valid(raw, 0); err != nil {
		return err
	}
	s.matcher.Reset(ctx)
	s.normaliser.Reset(ctx)
	s.sub, s.raw = sub, raw
	if err := s.walk(); err != nil {
		return err
	}
	if len(s.parts) == 0 {
		return nil
	}
	return s.match(s.content, false, s.parts)
}

// value scans one string value or member name. base64 is for a member that MCP
// defines as base64.
func (s *scan) value(t token, decoded []byte, base64 bool) error {
	var err error
	if base64 {
		s.text, err = s.normaliser.AppendBase64(s.text[:0], decoded)
	} else {
		s.text, err = s.normaliser.Append(s.text[:0], decoded)
	}
	if err != nil {
		return err
	}
	matches, err := s.matcher.Scan(signature.Text{Text: s.text, Scope: s.sub.scope})
	if err != nil {
		return err
	}
	// Most payloads have thousands of short strings without either.
	if len(matches) == 0 && !s.normaliser.Pending() {
		return nil
	}
	p := part{end: len(s.text), token: t, block: -1}
	s.record(matches, []part{p})
	return s.hidden(p)
}

// contentText adds the text of a content block to the text of all blocks.
func (s *scan) contentText(t token, decoded []byte, block int, resource bool) error {
	if n := len(s.content); n > 0 && s.content[n-1] != '\n' {
		if s.content[n-1] == ' ' {
			s.content = s.content[:n-1]
			if last := &s.parts[len(s.parts)-1]; last.end == n {
				last.end = max(last.start, n-1)
			}
		}
		s.content = append(s.content, '\n')
	}
	p := part{start: len(s.content), token: t, block: block, resource: resource}
	var err error
	if s.content, err = s.normaliser.Append(s.content, decoded); err != nil {
		return err
	}
	p.end = len(s.content)
	s.parts = append(s.parts, p)
	return s.hidden(p)
}

// hidden scans the texts that were found in the encodings of p, and p itself when
// it can be read in another way.
func (s *scan) hidden(p part) error {
	for {
		v, ok, err := s.normaliser.Next()
		if err != nil || !ok {
			return err
		}
		p.start, p.end = 0, len(v.Text)
		if err := s.match(v.Text, v.Kind != normalise.Main, []part{p}); err != nil {
			return err
		}
	}
}

// match runs the rules over one unit. parts are the strings it consists of, in
// order and without overlap.
func (s *scan) match(text []byte, hidden bool, parts []part) error {
	matches, err := s.matcher.Scan(signature.Text{Text: text, Scope: s.sub.scope, Hidden: hidden})
	if err == nil {
		s.record(matches, parts)
	}
	return err
}

// record keeps the matches of one unit.
func (s *scan) record(matches []signature.Match, parts []part) {
	if len(matches) == 0 {
		return
	}
	unit := 0
	for _, m := range matches {
		unit = max(unit, m.Score)
	}
	s.score = max(s.score, unit)
	acting := unit >= s.engine.threshold
	for _, m := range matches {
		i, _ := slices.BinarySearchFunc(parts, m.Start, func(p part, start int) int {
			if p.end <= start {
				return -1
			}
			return 1
		})
		for first := true; i < len(parts) && parts[i].start < m.End; i++ {
			if parts[i].start == parts[i].end {
				continue
			}
			at := s.place(parts[i])
			if p := &s.places[at]; acting && (p.rule == nil || m.Score > p.score || (m.Score == p.score && m.Rule.Score > p.rule.Score)) {
				p.rule, p.score = m.Rule, m.Score
			}
			if first {
				s.found(finding{rule: m.Rule, place: at, value: m.Value, score: m.Score, acting: acting})
				first = false
			}
		}
	}
}

// found keeps the best match of each rule in each place.
func (s *scan) found(f finding) {
	key := findingKey{f.rule, f.place}
	i, ok := s.byKey[key]
	if !ok {
		if s.byKey == nil {
			s.byKey = make(map[findingKey]int)
		}
		s.byKey[key] = len(s.findings)
		s.findings = append(s.findings, f)
		return
	}
	old := &s.findings[i]
	old.value, old.score = max(old.value, f.value), max(old.score, f.score)
	old.acting = old.acting || f.acting
}

// place returns the index of the place of p. It is called while the walk is at
// that string, or later for content texts, whose path is known.
func (s *scan) place(p part) int {
	if i, ok := s.byStart[p.token.start]; ok {
		return i
	}
	path := s.path
	if p.block >= 0 {
		path = []step{{key: []byte("content"), index: 0}, {array: true, index: p.block}}
		if p.resource {
			path = append(path, step{key: []byte("resource")})
		}
		path = append(path, step{key: []byte("text")})
	} else if p.token.name {
		s.path[len(s.path)-1].hit = true
		path = path[:len(path)-1]
	}
	if s.byStart == nil {
		s.byStart = make(map[int]int)
	}
	s.byStart[p.token.start] = len(s.places)
	s.places = append(s.places, place{
		token:     p.token,
		pointer:   pointer(path),
		protected: p.token.name || s.protected(path),
	})
	return len(s.places) - 1
}

// redacted returns the payload with every string masked that a rule found in a
// unit over the threshold. Without a result it returns the rule and the reason of
// the denial.
func (s *scan) redacted() (content []byte, ruleID, problem string) {
	const unmaskable = "that cannot be masked"
	masked := make([]*place, 0, len(s.places))
	for i := range s.places {
		p := &s.places[i]
		if p.rule == nil {
			continue
		}
		if p.protected {
			return nil, ruleProtected, unmaskable
		}
		masked = append(masked, p)
	}
	slices.SortFunc(masked, func(a, b *place) int { return a.start - b.start })
	var out bytes.Buffer
	from := 0
	for _, p := range masked {
		out.Write(s.raw[from:p.start])
		out.WriteString(`"[REDACTED:` + p.rule.ID + `]"`)
		from = p.end
	}
	out.Write(s.raw[from:])
	// The result is what the other side gets, so it is read once more the way
	// the rest of the gateway reads it.
	if out.Len() > s.engine.maxBytes {
		return nil, ruleTooLarge, unmaskable
	}
	if jsonrpc.Valid(out.Bytes(), 0) != nil || (s.sub.decode != nil && s.sub.decode(out.Bytes()) != nil) {
		return nil, ruleUnprocessable, unmaskable
	}
	return out.Bytes(), "", ""
}
