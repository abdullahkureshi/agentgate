// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"fmt"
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
}

// TestStderrCutSecret: the end of what is read is anywhere in a long secret. Masking
// makes the text before it short, so that the end is within the part that is logged.
func TestStderrCutSecret(t *testing.T) {
	var secret string
	for i := range 10 { // no part of it is the start of it
		secret += fmt.Sprint(i, fakeSecret)
	}
	for cut := range len(secret) + 1 { // so many bytes of the last secret are read
		n := stderrLine - cut
		text := strings.Repeat(secret, n/len(secret))
		text = strings.Repeat("-", n-len(text)) + text + secret + " and more\n"
		out := stderrOf(t, time.Now, []string{secret}, text)
		if strings.Contains(out, "AKIA") {
			_, part, _ := strings.Cut(out, "AKIA")
			t.Fatalf("cut %d: %d bytes of the secret are in the log", cut, 4+len(strings.TrimRight(part, "\n\"")))
		}
		want := n / len(secret)
		if cut > 0 {
			want++
		}
		if got := strings.Count(out, masked); got != want {
			t.Fatalf("cut %d: %d secrets are masked, want %d", cut, got, want)
		}
	}
}

// TestStderrUnfinishedSecret: the server ends in the middle of a line.
func TestStderrUnfinishedSecret(t *testing.T) {
	for n := 1; n <= len(fakeSecret); n++ {
		if out := stderrOf(t, time.Now, []string{fakeSecret}, "key="+fakeSecret[:n]); !strings.Contains(out, "key="+masked+"\"") && !strings.Contains(out, `"key=`+masked+`"`) {
			t.Errorf("%d bytes: %s", n, out)
		}
	}
	// Only the end of the text can be half a secret.
	if out := stderrOf(t, time.Now, []string{fakeSecret}, "AKIA x\nAKIA y"); !strings.Contains(out, "AKIA x") || !strings.Contains(out, "AKIA y") {
		t.Errorf("log = %s", out)
	}
}

// TestStderrSecretInParts: a pipe gives the text in any parts, also in the middle of
// a secret.
func TestStderrSecretInParts(t *testing.T) {
	text := strings.Repeat("-", 700) + fakeSecret + strings.Repeat("-", 50) + "\nb " + fakeSecret + "\n"
	for cut := range len(text) {
		var out strings.Builder
		r := io.MultiReader(strings.NewReader(text[:cut]), strings.NewReader(text[cut:]))
		newStderrLog(slog.New(slog.NewTextHandler(&out, nil)), []string{fakeSecret}, time.Now).copy(r)
		if s := out.String(); strings.Contains(s, "AKIA") || strings.Contains(s, "PLE00") || strings.Count(s, masked) != 2 {
			t.Fatalf("cut %d: %s", cut, s)
		}
	}
}

// TestStderrOverlappingSecrets: no part of any of them is left.
func TestStderrOverlappingSecrets(t *testing.T) {
	secrets := []string{"alpha-beta", "beta-gamma", "beta-gamma-delta"}
	for text, want := range map[string]string{
		"x alpha-beta-gamma y":                           "x " + masked + " y",
		"x alpha-beta-gamma-delta y":                     "x " + masked + " y",
		"alpha-betabeta-gamma":                           masked + masked,
		"alpha-bet":                                      masked, // unfinished
		"x beta-gamma-del":                               "x " + masked,
		"x beta-gamma-del\n":                             "x " + masked + "-del",
		strings.Repeat("alpha-beta ", 3) + "beta-gamm\n": strings.Repeat(masked+" ", 3) + "beta-gamm",
	} {
		if out := stderrOf(t, time.Now, secrets, text); !strings.Contains(out, `text="`+want+`"`) && !strings.Contains(out, "text="+want+"\n") {
			t.Errorf("%q: %s", text, out)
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
