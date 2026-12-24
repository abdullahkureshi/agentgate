// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestTampering(t *testing.T) {
	good := testLog(t, 6)
	other := testLog(t, 2)
	edit := func(f func(l []string) []string) string { return joinLines(f(slices.Clone(good))) }
	swapText := func(line, old, new string) string {
		if !strings.Contains(line, old) {
			t.Fatalf("%q is not in the line", old)
		}
		return strings.Replace(line, old, new, 1)
	}
	tests := []struct {
		name   string
		log    string
		line   uint64
		reason string
		count  uint64
	}{
		{"edit", edit(func(l []string) []string { l[2] = swapText(l[2], `"decision":"allow"`, `"decision":"deny"`); return l }), 3, "the line was changed", 1},
		{"edit first", edit(func(l []string) []string { l[0] = swapText(l[0], "enforce", "shadow"); return l }), 1, "the line was changed", 2},
		{"edit last", edit(func(l []string) []string { l[5] = swapText(l[5], "alice", "mallo"); return l }), 6, "the line was changed", 1},
		{"edit and new hash", edit(func(l []string) []string { l[2] = seal(swapText(unseal(l[2]), "alice", "mallo")); return l }), 4, "event before it on line 3", 1},
		{"edit first and new hash", edit(func(l []string) []string { l[0] = seal(swapText(unseal(l[0]), "enforce", "shadow")); return l }), 2, "event before it on line 1", 1},
		{"edit hash", edit(func(l []string) []string { l[2] = l[2][:len(l[2])-66] + strings.Repeat("0", 64) + `"}`; return l }), 3, "the line was changed", 2},
		{"delete", edit(func(l []string) []string { return slices.Delete(l, 2, 3) }), 3, "seq is 4 but line 2 of the same chain has 2", 1},
		{"delete first", edit(func(l []string) []string { return l[1:] }), 1, "starts with seq 2", 1},
		{"swap", edit(func(l []string) []string { l[2], l[3] = l[3], l[2]; return l }), 3, "seq is 4", 3},
		{"copy", edit(func(l []string) []string { return slices.Insert(l, 3, l[2]) }), 4, "seq is 3", 1},
		{"insert text", edit(func(l []string) []string { return slices.Insert(l, 3, "hello") }), 4, "not an audit event", 1},
		{"insert object", edit(func(l []string) []string { return slices.Insert(l, 3, "{}") }), 4, "not an audit event", 1},
		{"insert empty", edit(func(l []string) []string { return slices.Insert(l, 3, "") }), 4, "empty", 1},
		{"insert of another chain", edit(func(l []string) []string { return slices.Insert(l, 3, other[1]) }), 4, "starts with seq 2", 1},
		{"insert sealed", edit(func(l []string) []string { return slices.Insert(l, 3, seal(`{"a":1}`)) }), 4, "chain_id, seq or prev_hash is missing", 1},
		{"wrong start", joinLines([]string{seal(strings.Replace(unseal(good[0]), genesis(verify(t, joinLines(good)).Chains[0].ID), genesis("x"), 1))}), 1, "not the start value", 1},
		{"whole log twice", joinLines(good) + joinLines(good), 7, "seq is 1 but line 6", 1},
		{"byte order mark", "\ufeff" + joinLines(good), 1, "the line was changed", 0},
		{"spaces at the end", edit(func(l []string) []string { l[2] += " "; return l }), 3, "not an audit event", 0},
		{"two carriage returns", strings.Replace(joinLines(good), "\n", "\r\r\n", 1), 1, "not an audit event", 0},
		{"utf-16", "{\x00\"\x00\n\x00", 1, "not an audit event", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep := wantProblem(t, tt.log, tt.line, tt.reason)
			if tt.count != 0 && rep.ProblemCount != tt.count {
				t.Errorf("%d problems, want %d: %v", rep.ProblemCount, tt.count, rep.Problems)
			}
		})
	}
}

// TestEveryByte changes each byte of a log in turn; none can change unnoticed.
func TestEveryByte(t *testing.T) {
	log := []byte(joinLines(testLog(t, 2)))
	for i := range log {
		for _, flip := range []byte{0x01, 0x80} {
			log[i] ^= flip
			if rep, err := Verify(bytes.NewReader(log)); err != nil || rep.Valid() {
				t.Fatalf("byte %d changed with %#x is not noticed", i, flip)
			}
			log[i] ^= flip
		}
	}
	wantValid(t, string(log), 2, 1)
}

// TestDuplicateNames: a line with a correct hash must still have one meaning.
func TestDuplicateNames(t *testing.T) {
	line := unseal(testLog(t, 1)[0])
	for _, add := range []string{
		`"mode":"shadow"`, `"seq":1`, `"event":{}`, `"\u006dode":"shadow"`, `"x":{"a":1,"a":2}`, `"x":[{"b":{"a":[],"a":null}}]`,
	} {
		wantProblem(t, seal(strings.TrimSuffix(line, "}")+","+add+"}")+"\n", 1, "occurs twice")
	}
	for _, add := range []string{`"x":{"a":{"a":"a"},"b":["a","a",{"a":1}]}`, `"y":["x","x"],"z":null`} {
		wantValid(t, seal(strings.TrimSuffix(line, "}")+","+add+"}")+"\n", 1, 1)
	}
}

func TestMalformedMembers(t *testing.T) {
	id, prev := "c-"+strings.Repeat("0", 32), genesis("c-"+strings.Repeat("0", 32))
	for _, l := range []string{
		`{"chain_id":1,"seq":1,"prev_hash":"` + prev + `"}`,
		`{"chain_id":"` + id + `\n","seq":1,"prev_hash":"` + prev + `"}`,
		`{"chain_id":"` + id + `","seq":"1","prev_hash":"` + prev + `"}`,
		`{"chain_id":"` + id + `","seq":1.0,"prev_hash":"` + prev + `"}`,
		`{"chain_id":"` + id + `","seq":0,"prev_hash":"` + prev + `"}`,
		`{"chain_id":"` + id + `","seq":18446744073709551616,"prev_hash":"` + prev + `"}`,
		`{"chain_id":"` + id + `","seq":1,"prev_hash":"SHA256:00"}`,
		`{"Chain_ID":"` + id + `","seq":1,"prev_hash":"` + prev + `"}`,
		`{"x":{"chain_id":"` + id + `","seq":1,"prev_hash":"` + prev + `"}}`,
	} {
		wantProblem(t, seal(l)+"\n", 1, "missing or malformed")
	}
	for _, l := range []string{`[1}`, `{"a":1}}`, "{\"a\":\"\xff\"}", `{"a" 1}`, `1}`} {
		wantProblem(t, seal(l)+"\n", 1, "not a JSON object")
	}
}

func TestValidLogs(t *testing.T) {
	a, b := testLog(t, 3), testLog(t, 2)
	wantValid(t, joinLines([]string{a[0], b[0], a[1], b[1], a[2]}), 5, 2)
	wantValid(t, strings.ReplaceAll(joinLines(a), "\n", "\r\n"), 3, 1)
	wantValid(t, strings.Join(a, "\n"), 3, 1)   // only the last line feed is missing
	rep := wantValid(t, joinLines(a[:2]), 2, 1) // a missing end is not visible, see the package comment
	if rep.Chains[0].LastHash != decode(t, a[1])["hash"] {
		t.Errorf("last hash = %s", rep.Chains[0].LastHash)
	}
	if rep := verify(t, ""); rep.Valid() || rep.Events != 0 || rep.ProblemCount != 0 {
		t.Errorf("empty log: %+v", rep)
	}
}

// TestIncomplete cuts a line at every byte. At the end of a chain that is
// incomplete, wherever the line is in the file. Inside a chain it is a problem.
func TestIncomplete(t *testing.T) {
	a, b := testLog(t, 4), testLog(t, 2)
	last := a[3]
	for n := 1; n < len(last); n++ {
		wantIncomplete(t, joinLines(a[:3])+last[:n], 3, 4)                                                                   // crash
		wantIncomplete(t, joinLines([]string{a[0], a[1], a[2], last[:n], b[0], b[1]}), 5, 4)                                 // and a new chain
		wantIncomplete(t, joinLines([]string{a[0], a[1], a[2], last[:n], last}), 4, 4)                                       // full disk, the chain goes on
		wantIncomplete(t, strings.ReplaceAll(joinLines([]string{a[0], b[0][:n%(len(b[0])-1)+1], b[0]}), "\n", "\r\n"), 2, 2) // start of a chain
		wantProblem(t, joinLines([]string{a[0], a[1], a[2][:n], a[3]}), 4, "seq is 4 but line 2 of the same chain has 2")
	}
	wantIncomplete(t, joinLines(slices.Concat(a[:1], slices.Repeat([]string{a[1][:80]}, 5))), 1, 2, 3, 4, 5, 6)
	rep := verify(t, joinLines(slices.Repeat([]string{"{"}, 30)))
	if rep.Valid() || rep.IncompleteCount != 30 || len(rep.Incomplete) != maxProblems {
		t.Errorf("30 incomplete lines: %+v", rep)
	}

	// Lines that no write can leave there.
	for name, line := range map[string]string{
		"later event":           strings.Replace(last, `"seq":4`, `"seq":5`, 1)[:200],
		"later event, seq cut":  last[:len(`{"chain_id":"c-","seq":`)+32] + "5",
		"seq of two digits":     strings.Replace(last, `"seq":4`, `"seq":44`, 1)[:200],
		"written event":         a[2][:200],
		"new chain, not at 1":   strings.Replace(last, a[0][13:47], "c-"+strings.Repeat("0", 32), 1)[:200],
		"wrong first member":    `{"seq":4`,
		"ID in capitals":        strings.ToUpper(last[:40]),
		"ID is not hexadecimal": `{"chain_id":"c-5x`,
		"long ID":               last[:47] + `0","seq":4,`,
		"complete without hash": unseal(last),
		"changed, hash damaged": strings.Replace(last, `"hash":"sha256:`, `"hash":"sha256-`, 1),
		"text after the event":  last + " ",
		"text after the start":  last[:200] + "\x01",
		"not JSON":              last[:strings.Index(last, `,"time"`)] + `,time`,
		"not ASCII":             last[:strings.Index(last, `alice`)] + "\u00e9",
		"spaces":                strings.Replace(last, `"seq":4`, `"seq": 4`, 1)[:200],
		"tab between members":   strings.Replace(last, `,"event"`, "\t"+`,"event"`, 1)[:200],
		"full ID in capitals":   strings.Replace(last, a[0][15:47], strings.Repeat("F", 32), 1)[:len(`{"chain_id":"c-","seq":`)+32] + `1,"time":"`,
		"NUL, as after a crash": strings.Repeat("\x00", 100),
		"start, then NUL":       last[:100] + "\x00\x00",
	} {
		t.Run(name, func(t *testing.T) {
			rep := wantProblem(t, joinLines([]string{a[0], a[1], a[2], line, b[0], b[1]}), 4, "")
			if rep.ProblemCount != 1 || rep.IncompleteCount != 0 {
				t.Errorf("report = %+v", rep)
			}
		})
	}
}

// TestLongLines: a line of any length is one problem, and the lines after it
// are checked.
func TestLongLines(t *testing.T) {
	lines := testLog(t, 2)
	for _, n := range []int{maxLineBytes, maxLineBytes + 1, maxLineBytes + 2, 5 * maxLineBytes} {
		rep := wantProblem(t, joinLines([]string{lines[0], strings.Repeat("x", n), lines[1]}), 2, "")
		if rep.ProblemCount != 1 || rep.Events != 2 {
			t.Errorf("%d bytes: %+v", n, rep)
		}
	}
	wantProblem(t, strings.Repeat("x", 3*maxLineBytes), 1, "longer than")
}

// repeated is a reader of the same bytes, n times.
type repeated struct {
	data []byte
	n    int
	at   int
}

func (r *repeated) Read(p []byte) (int, error) {
	if r.n == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.at:])
	if r.at += n; r.at == len(r.data) {
		r.at, r.n = 0, r.n-1
	}
	return n, nil
}

// TestBoundedMemory: a log of 1 GiB in one line, and one with a problem on
// every line, need a few MiB.
func TestBoundedMemory(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	rep, err := Verify(&repeated{data: bytes.Repeat([]byte("x"), 1<<20), n: 1 << 10})
	if err != nil || rep.ProblemCount != 1 {
		t.Fatalf("%+v, %v", rep, err)
	}
	rep, err = Verify(&repeated{data: []byte("x\n"), n: 1 << 20})
	if err != nil || rep.ProblemCount != 1<<20 || len(rep.Problems) != maxProblems {
		t.Fatalf("%d problems, %d kept, %v", rep.ProblemCount, len(rep.Problems), err)
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 64<<20 {
		t.Errorf("allocated %d bytes", got)
	}
}

func TestTooManyChains(t *testing.T) {
	v := verifier{chains: make(map[string]*Chain)}
	first := func(i int) string {
		id := fmt.Sprintf("c-%032x", i)
		return v.link(link{chainID: id, seq: 1, prevHash: genesis(id)}, "")
	}
	for i := range maxChains {
		if reason := first(i); reason != "" {
			t.Fatal(reason)
		}
	}
	if reason := first(maxChains); !strings.Contains(reason, "more than") || len(v.chains) != maxChains {
		t.Errorf("reason = %q, %d chains", reason, len(v.chains))
	}
}

func TestReadError(t *testing.T) {
	broken := errors.New("broken disk")
	log := io.MultiReader(strings.NewReader(joinLines(testLog(t, 1))), iotest.ErrReader(broken))
	if rep, err := Verify(log); !errors.Is(err, broken) || rep != nil {
		t.Errorf("Verify = %v, %v", rep, err)
	}
}

// FuzzVerify: Verify never panics or fails on content, and calls a log valid
// only when every line is an event.
func FuzzVerify(f *testing.F) {
	lines := testLog(f, 3)
	f.Add([]byte(joinLines(lines)))
	f.Add([]byte(strings.Join(lines, "\r\n")))
	f.Add([]byte(lines[0][:90]))
	f.Add([]byte(joinLines([]string{lines[0], lines[1][:200], lines[1], lines[2][:300]})))
	f.Add([]byte(joinLines([]string{lines[1], lines[0], ""})))
	f.Add([]byte(seal(`{"chain_id":"c-00000000000000000000000000000000","seq":1,"a":[{"b":{}},"c",1],"prev_hash":"`+genesis("c-00000000000000000000000000000000")+`"}`) + "\n"))
	f.Add([]byte(seal(`{"a":{"a":[[]],"a":1}}`)))
	f.Fuzz(func(t *testing.T, data []byte) {
		// As it is, and as content with a correct hash, to get past the hash.
		sealed := append([]byte(seal(string(bytes.TrimSuffix(data, []byte("\n"))))), '\n')
		for _, log := range [][]byte{data, sealed} {
			rep, err := Verify(bytes.NewReader(log))
			if err != nil {
				t.Fatal(err)
			}
			events := uint64(0)
			for _, c := range rep.Chains {
				events += c.Events
			}
			rows := uint64(bytes.Count(log, []byte("\n")))
			if len(log) > 0 && log[len(log)-1] != '\n' {
				rows++
			}
			if events != rep.Events || rep.Events+rep.ProblemCount+rep.IncompleteCount != rows {
				t.Fatalf("%d events, %d in chains, %d problems, %d incomplete, %d lines", rep.Events, events, rep.ProblemCount, rep.IncompleteCount, rows)
			}
			if rep.Valid() && rep.ProblemCount+rep.IncompleteCount != 0 {
				t.Fatalf("valid with a finding: %+v", rep)
			}
			if !rep.Valid() {
				continue
			}
			for _, line := range bytes.Split(bytes.TrimSuffix(log, []byte("\n")), []byte("\n")) {
				if m := decode(t, string(line)); m["chain_id"] == nil || m["prev_hash"] == nil {
					t.Fatalf("not an event: %q", line)
				}
			}
		}
	})
}
