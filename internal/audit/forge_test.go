// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// chainOf returns the ID of the chain of a line.
func chainOf(t testing.TB, line string) string {
	t.Helper()
	return decode(t, line)["chain_id"].(string)
}

// reseal changes a line and gives it a correct hash again, as a forger can.
func reseal(t testing.TB, line, old, new string) string {
	t.Helper()
	if !strings.Contains(line, old) {
		t.Fatalf("%q is not in the line", old)
	}
	return seal(strings.Replace(unseal(line), old, new, 1))
}

// TestForgery attacks a log of two mixed chains: a1 b1 a2 b2 a3 b3 a4 b4.
// Every attack is reported on the line where it happened.
func TestForgery(t *testing.T) {
	a, b := testLog(t, 4), testLog(t, 4)
	idA, idB := chainOf(t, a[0]), chainOf(t, b[0])
	var good []string
	for i := range a {
		good = append(good, a[i], b[i])
	}
	wantValid(t, joinLines(good), 8, 2)

	line := func(n int, f func(l string) string) string {
		l := slices.Clone(good)
		l[n-1] = f(l[n-1])
		return joinLines(l)
	}
	raw := func(n int, old, new string) string {
		return line(n, func(l string) string {
			if !strings.Contains(l, old) {
				t.Fatalf("%q is not in the line", old)
			}
			return strings.Replace(l, old, new, 1)
		})
	}
	sealed := func(n int, old, new string) string {
		return line(n, func(l string) string { return reseal(t, l, old, new) })
	}
	const changed = "the line was changed"
	for _, tt := range []struct {
		name   string
		log    string
		line   uint64
		reason string
	}{
		{"space after a colon", raw(3, `"seq":2`, `"seq": 2`), 3, changed},
		{"space in front", raw(3, `{"chain_id"`, ` {"chain_id"`), 3, changed},
		{"tab before the hash", raw(3, `,"hash"`, "\t"+`,"hash"`), 3, changed},
		{"space inside the hash member", raw(3, `"hash":"`, `"hash": "`), 3, "not an audit event"},
		{"order of members", raw(3, `"seq":2,"time":"2026-12-24T09:14:22.481Z"`, `"time":"2026-12-24T09:14:22.481Z","seq":2`), 3, changed},
		{"member after the hash", line(3, func(l string) string { return strings.TrimSuffix(l, "}") + `,"x":1}` }), 3, "not an audit event"},
		{"second hash", line(3, func(l string) string { return strings.TrimSuffix(l, "}") + l[len(l)-hashTail:] }), 3, changed},
		{"upper case hash", line(3, func(l string) string { return l[:len(l)-66] + strings.ToUpper(l[len(l)-66:]) }), 3, "not an audit event"},
		{"duplicate member", raw(3, `"seq":2`, `"seq":2,"seq":2`), 3, changed},
		{"same number, exponent", raw(3, `"seq":2`, `"seq":2e0`), 3, changed},
		{"same number, fraction", raw(3, `"risk_score":0`, `"risk_score":0.0`), 3, changed},
		{"same string, escaped", raw(3, `alice`, `\u0061lice`), 3, changed},
		{"line separator", raw(3, `alice`, "alice\u2028"), 3, changed},
		{"next line", raw(3, `alice`, "alice\u0085"), 3, changed},
		{"carriage return in the line", raw(3, `alice`, "alice\r"), 3, changed},
		{"NUL in the line", raw(3, `alice`, "alice\x00"), 3, changed},
		{"invalid UTF-8", raw(3, `alice`, "alice\xff"), 3, changed},
		{"byte order mark in the middle", raw(3, `{"chain_id"`, "\ufeff"+`{"chain_id"`), 3, changed},
		{"line feed in the line", raw(3, `alice`, "alice\n"), 4, changed},
		{"cut in the middle", line(3, func(l string) string { return l[:100] + l[200:] }), 3, changed},
		{"end of a line cut", line(3, func(l string) string { return l[:200] }), 5, "seq is 3 but line 1"},
		{"line of NUL", joinLines(slices.Insert(slices.Clone(good), 2, strings.Repeat("\x00", 4096))), 3, "not an audit event"},
		{"empty line at the end", joinLines(good) + "\n", 9, "empty"},
		{"carriage return at the end", joinLines(good) + "\r", 9, "not an audit event"},
		{"two lines joined", strings.Replace(joinLines(good), a[1]+"\n", a[1], 1), 3, changed},

		// With a new hash on the changed line only.
		{"new hash: duplicate member", sealed(3, `"decision":"allow"`, `"decision":"deny","decision":"allow"`), 3, "twice"},
		{"new hash: escaped duplicate", sealed(3, `"decision":"allow"`, `"d\u0065cision":"deny","decision":"allow"`), 3, "twice"},
		{"new hash: exponent", sealed(3, `"seq":2`, `"seq":2e0`), 3, "malformed"},
		{"new hash: leading zero", sealed(3, `"seq":2`, `"seq":02`), 3, "not a JSON object"},
		{"new hash: negative", sealed(3, `"seq":2`, `"seq":-2`), 3, "malformed"},
		{"new hash: plus sign", sealed(3, `"seq":2`, `"seq":+2`), 3, "not a JSON object"},
		{"new hash: NUL", sealed(3, `alice`, "alice\x00"), 3, "not a JSON object"},
		{"new hash: space", sealed(3, `"seq":2`, `"seq": 2`), 5, "event before it on line 3"},
		{"new hash: another seq", sealed(3, `"seq":2`, `"seq":7`), 3, "seq is 7"},
		{"new hash: event of the other chain", sealed(3, idA, idB), 3, "event before it on line 2"},
		{"new hash: moved to a new chain", sealed(3, idA, "c-"+strings.Repeat("0", 32)), 3, "starts with seq 2"},
		{"new hash: chain start moved", sealed(1, idA, "c-"+strings.Repeat("0", 32)), 1, "not the start value"},

		{"chain ID used again", joinLines(append(slices.Clone(good), reseal(t, b[0], idB, idA))), 9, "seq is 1 but line 7"},
		{"chain added twice", joinLines(append(slices.Clone(good), a...)), 9, "seq is 1 but line 7"},
		{"range removed", joinLines(slices.Delete(slices.Clone(good), 2, 6)), 3, "seq is 4 but line 1"},
		{"tail of one chain moved to the front", joinLines(append([]string{a[3]}, good[:6]...)), 1, "starts with seq 4"},
	} {
		t.Run(tt.name, func(t *testing.T) { wantProblem(t, tt.log, tt.line, tt.reason) })
	}
}

// TestShuffledLogs removes, copies and moves random intact lines. A log is
// valid exactly when each chain in it is complete from its start, and the first
// problem is on the first line that does not continue its chain.
func TestShuffledLogs(t *testing.T) {
	logs := [][]string{testLog(t, 4), testLog(t, 3), testLog(t, 1)}
	type event struct{ chain, seq int }
	var original []event
	for c, l := range logs {
		for i := range l {
			original = append(original, event{c, i + 1})
		}
	}
	rnd := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- repeatable test data
	valid := 0
	for range 1000 {
		events := slices.Clone(original)
		for range rnd.IntN(4) {
			i, j := rnd.IntN(len(events)), rnd.IntN(len(events))
			switch rnd.IntN(4) {
			case 0:
				events[i], events[j] = events[j], events[i]
			case 1:
				events = slices.Insert(events, i, events[j])
			case 2:
				if len(events) > 1 {
					events = slices.Delete(events, i, i+1)
				}
			case 3:
				events = events[:max(i, 1)]
			}
		}
		last := make(map[int]int)
		want := uint64(0)
		var lines []string
		for i, e := range events {
			if want == 0 && e.seq != last[e.chain]+1 {
				want = uint64(i + 1)
			}
			last[e.chain] = e.seq
			lines = append(lines, logs[e.chain][e.seq-1])
		}
		rep := verify(t, joinLines(lines))
		if rep.Valid() != (want == 0) || want != 0 && rep.Problems[0].Line != want {
			t.Fatalf("%v: valid = %t, problems %v, want the first on line %d", events, rep.Valid(), rep.Problems, want)
		}
		if want == 0 {
			valid++
		}
	}
	if valid == 0 || valid == 1000 {
		t.Errorf("%d valid logs: the test does not cover both results", valid)
	}
}

// TestKnownLimits fixes what docs/audit.md says a chain without a key does not
// show. If one of these becomes visible, change the documentation too.
func TestKnownLimits(t *testing.T) {
	a, b := testLog(t, 4), testLog(t, 2)
	// rewrite changes line n and computes every hash after it.
	rewrite := func(n int) []string {
		l := slices.Clone(a)
		if n == 0 {
			l[n] = reseal(t, l[n], "enforce", "shadow")
		} else {
			l[n] = reseal(t, l[n], "alice", "mallory")
		}
		for i := n + 1; i < len(l); i++ {
			l[i] = reseal(t, l[i], fmt.Sprint(decode(t, a[i-1])["hash"]), fmt.Sprint(decode(t, l[i-1])["hash"]))
		}
		return l
	}
	last := func(log []string) string { return verify(t, joinLines(log)).Chains[0].LastHash }
	for name, log := range map[string][]string{
		"rewrite from the start":  rewrite(0),
		"rewrite from the middle": rewrite(2),
		"rewrite of the last":     rewrite(3),
		"missing end":             a[:3],
	} {
		wantValid(t, joinLines(log), uint64(len(log)), 1)
		if last(log) == last(a) {
			t.Errorf("%s: the last hash is the same, so a stored copy of it shows nothing", name)
		}
	}
	wantValid(t, joinLines(slices.Concat(b, a)), 6, 2) // chains in another order
	wantValid(t, joinLines(b), 2, 1)                   // the other chain is missing
}
