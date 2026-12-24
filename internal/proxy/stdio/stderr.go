// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"cmp"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"
)

const (
	stderrLine      = 8 << 10 // read
	stderrLogged    = 1 << 10
	stderrBurst     = 200
	stderrPerSecond = 50
	minSecret       = 8 // shorter values would hide normal text
	masked          = "[REDACTED]"
)

// stderrLog copies what an MCP server writes to stderr into the log. That text is
// not trusted: it can hold secrets, terminal codes and copies of log lines.
type stderrLog struct {
	log     *slog.Logger
	mask    *strings.Replacer
	longest int // bytes of the longest secret
	now     func() time.Time

	tokens  float64
	last    time.Time
	dropped int
}

func newStderrLog(log *slog.Logger, secrets []string, now func() time.Time) *stderrLog {
	var parts []string
	for _, s := range secrets {
		// The lines of a longer text, such as a private key, arrive one by one.
		for _, p := range append(strings.Split(s, "\n"), s) {
			if p = strings.TrimSpace(p); len(p) >= minSecret {
				parts = append(parts, p)
			}
		}
	}
	slices.SortFunc(parts, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	s := &stderrLog{log: log, now: now, tokens: stderrBurst, last: now()}
	var pairs []string
	for _, p := range slices.Compact(parts) {
		pairs = append(pairs, p, masked)
		s.longest = max(s.longest, len(p))
	}
	s.mask = strings.NewReplacer(pairs...)
	return s
}

// copy reads until the end of r. It must go on whatever happens, or the server
// would block.
func (s *stderrLog) copy(r io.Reader) {
	lines := newLineReader(r, stderrLine)
	for {
		b, cut, err := lines.next()
		if len(b) > 0 {
			s.line(b, cut)
		}
		if err != nil {
			break
		}
	}
	if s.dropped > 0 {
		s.log.Warn("dropped lines that the MCP server wrote to stderr", "lines", s.dropped)
	}
}

func (s *stderrLog) line(b []byte, cut bool) {
	now := s.now()
	s.tokens = min(s.tokens+now.Sub(s.last).Seconds()*stderrPerSecond, stderrBurst)
	s.last = now
	if s.tokens < 1 {
		s.dropped++
		return
	}
	s.tokens--
	if s.dropped > 0 {
		s.log.Warn("dropped lines that the MCP server wrote to stderr", "lines", s.dropped)
		s.dropped = 0
	}
	if cut && s.longest > 0 {
		// The end can be the first part of a secret.
		b = b[:max(0, len(b)-s.longest+1)]
	}
	s.log.Info("mcp server stderr", "text", printable(s.mask.Replace(string(b)), stderrLogged))
}

// printable writes every byte outside printable ASCII as an escape and cuts the
// text after about most bytes.
func printable(s string, most int) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	for i := range len(s) {
		if b.Len() >= most {
			b.WriteString("...")
			break
		}
		if c := s[i]; c == '\t' {
			b.WriteByte(' ')
		} else if c < ' ' || c > '~' {
			b.WriteString(`\x`)
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
