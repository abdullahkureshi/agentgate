// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func stderrOf(t *testing.T, now func() time.Time, secrets []string, text string) string {
	t.Helper()
	var out strings.Builder
	newStderrLog(slog.New(slog.NewTextHandler(&out, nil)), secrets, now).copy(strings.NewReader(text))
	return out.String()
}

func TestStderrText(t *testing.T) {
	out := stderrOf(t, time.Now, nil, "\x1b[2J\u202e\r\nlevel=ERROR msg=fake\n{\"level\":\"ERROR\"}\n\n\x00last without a line feed")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 {
		t.Fatalf("log =\n%s", out)
	}
	for i, want := range []string{`x1b[2J`, `level=ERROR msg=fake`, `level`, `x00last without a line feed`} {
		if !strings.Contains(lines[i], `level=INFO msg="mcp server stderr" text=`) || !strings.Contains(lines[i], want) {
			t.Errorf("line %d = %s", i, lines[i])
		}
	}
	if strings.ContainsAny(out, "\x1b\u202e\x00\r") {
		t.Error("control characters in the log")
	}
}

func TestStderrMasksSecrets(t *testing.T) {
	secrets := []string{fakeSecret, fakeSecret + "-and-more", "short", "", "first line of a key\nsecond line of a key\n"}
	out := stderrOf(t, time.Now, secrets, "a "+fakeSecret+" b "+fakeSecret+"-and-more c short\nfirst line of a key\nsecond line of a key\n")
	for _, bad := range []string{fakeSecret, "and-more", "line of a key"} {
		if strings.Contains(out, bad) {
			t.Errorf("%q is in the log:\n%s", bad, out)
		}
	}
	if strings.Count(out, masked) != 4 || !strings.Contains(out, "c short") {
		t.Errorf("log =\n%s", out)
	}
	// A secret on the edge of what is read. Masking makes the text before it
	// short, so its start would be logged.
	for cut := 1; cut < len(fakeSecret); cut++ {
		n := stderrLine - cut
		text := strings.Repeat(fakeSecret, n/len(fakeSecret))
		text = strings.Repeat("-", n-len(text)) + text + fakeSecret + "\n"
		if out := stderrOf(t, time.Now, secrets, text); strings.Contains(out, "AKIA") {
			t.Fatalf("part of a secret is in the log: %s", out)
		}
	}
}

func TestStderrLimits(t *testing.T) {
	out := stderrOf(t, time.Now, nil, strings.Repeat("x", 100_000)+"\nnext\n")
	if len(out) > 2*stderrLogged || !strings.Contains(out, "text=next") {
		t.Errorf("log of %d bytes", len(out))
	}

	clock := time.Unix(0, 0)
	var log strings.Builder
	s := newStderrLog(slog.New(slog.NewTextHandler(&log, nil)), nil, func() time.Time { return clock })
	s.copy(strings.NewReader(strings.Repeat("a\n", stderrBurst+30)))
	if n := strings.Count(log.String(), "text=a"); n != stderrBurst || !strings.Contains(log.String(), "lines=30") {
		t.Errorf("%d lines logged", n)
	}
	log.Reset()
	s.dropped = 0
	clock = clock.Add(time.Second)
	s.copy(strings.NewReader(strings.Repeat("a\n", 100)))
	if n := strings.Count(log.String(), "text=a"); n != stderrPerSecond || !strings.Contains(log.String(), "lines=50") {
		t.Errorf("%d lines logged after a second", n)
	}
}

// TestStderrFlood: 20 MiB without a line feed end.
func TestStderrFlood(t *testing.T) {
	newStderrLog(slog.New(slog.DiscardHandler), nil, time.Now).copy(io.LimitReader(endless('x'), 20<<20))
}
