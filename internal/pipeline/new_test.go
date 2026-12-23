// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestNewRejectsInvalidWiring is ADR-004 test 18.
func TestNewRejectsInvalidWiring(t *testing.T) {
	tr := &trace{}
	auth := &fakeStage{name: "auth", stage: StageAuthenticate}
	audit := &fakeAudit{fakeRecorder: fakeRecorder{name: "audit", tr: tr}}
	stage := func(name string, s Stage) Interceptor { return &fakeStage{name: name, stage: s} }
	open := func(reason string, until time.Time) Options {
		return Options{FailOpen: FailOpen{Enabled: true, Reason: reason, Until: until}}
	}
	for _, c := range []struct {
		name string
		opts Options
		ics  []Interceptor
		recs []Recorder
		want string
	}{
		{"nil interceptor", Options{}, []Interceptor{auth, nil}, []Recorder{audit}, "interceptor 1 is nil"},
		{"typed-nil interceptor", Options{}, []Interceptor{auth, (*fakeStage)(nil)}, []Recorder{audit}, "interceptor 1 is nil"},
		{"nil recorder", Options{}, []Interceptor{auth}, []Recorder{audit, nil}, "recorder 1 is nil"},
		{"typed-nil recorder", Options{}, []Interceptor{auth}, []Recorder{audit, (*fakeRecorder)(nil)}, "recorder 1 is nil"},
		{"duplicate interceptor", Options{}, []Interceptor{auth, stage("x", 2), stage("x", 3)}, []Recorder{audit}, `duplicate name "x"`},
		{"duplicate across kinds", Options{}, []Interceptor{auth, stage("audit", 2)}, []Recorder{audit}, `duplicate name "audit"`},
		{"empty name", Options{}, []Interceptor{auth, stage("", 2)}, []Recorder{audit}, "invalid name"},
		{"name with a line break", Options{}, []Interceptor{auth, stage("a\n", 2)}, []Recorder{audit}, "invalid name"},
		{"upper case name", Options{}, []Interceptor{auth, stage("Policy", 2)}, []Recorder{audit}, "invalid name"},
		{"long name", Options{}, []Interceptor{auth, stage(strings.Repeat("a", 65), 2)}, []Recorder{audit}, "invalid name"},
		{"bad recorder name", Options{}, []Interceptor{auth}, []Recorder{audit, &fakeRecorder{name: "0"}}, "invalid name"},
		{"stage 0", Options{}, []Interceptor{auth, stage("x", 0)}, []Recorder{audit}, "stage 0"},
		{"stage 7", Options{}, []Interceptor{auth, stage("x", StageRecord)}, []Recorder{audit}, "stage 7"},
		{"no stage 1", Options{}, []Interceptor{stage("x", 2)}, []Recorder{audit}, "no stage-1 interceptor"},
		{"no primary recorder", Options{}, []Interceptor{auth}, []Recorder{&fakeRecorder{name: "telemetry"}}, "no primary recorder"},
		{"mode", Options{Mode: 9}, []Interceptor{auth}, []Recorder{audit}, "unknown mode"},
		{"record timeout", Options{RecordTimeout: -1}, []Interceptor{auth}, []Recorder{audit}, "record timeout"},
		{"fail-open without reason", open(" \t", testStart), []Interceptor{auth}, []Recorder{audit}, "needs a reason"},
		{"fail-open without end", open("x", time.Time{}), []Interceptor{auth}, []Recorder{audit}, "needs an end time"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := New(c.opts, c.ics, c.recs)
			if err == nil || p != nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want %q", err, c.want)
			}
		})
	}

	_, err := New(Options{Mode: 9, RecordTimeout: -1}, nil, nil)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"mode", "record timeout", "stage-1", "primary recorder"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is missing from the error: %v", want, err)
		}
	}
}

func TestNewDefaults(t *testing.T) {
	p, err := New(Options{}, []Interceptor{&fakeStage{name: "auth", stage: StageAuthenticate}},
		[]Recorder{&fakeAudit{fakeRecorder: fakeRecorder{name: "audit"}}})
	if err != nil {
		t.Fatal(err)
	}
	if p.opts.RecordTimeout != 2*time.Second || p.opts.Logger == nil || p.opts.Now == nil || p.opts.Mode != ModeEnforce {
		t.Errorf("options = %+v", p.opts)
	}
}

func TestNewWarnsAboutFailOpen(t *testing.T) {
	var buf bytes.Buffer
	r := newRig().failOpen()
	r.opts.Logger = slog.New(slog.NewTextHandler(&buf, nil))
	r.build(t)
	if s := buf.String(); !strings.Contains(s, "level=WARN") || !strings.Contains(s, "sidecar outage") || !strings.Contains(s, "2026-12-21T13:00") {
		t.Errorf("log = %s", s)
	}
}

// movingStage changes its stage and name after New has read them.
type movingStage struct {
	fakeStage
	calls int
}

func (m *movingStage) Stage() Stage {
	m.calls++
	if m.calls > 1 {
		return StageScanResult
	}
	return StagePolicy
}

func TestStageIsReadOnce(t *testing.T) {
	r := newRig()
	m := &movingStage{fakeStage: fakeStage{name: "mover", tr: r.tr, fn: returns(Deny("x", "y"))}}
	r.stages = append(r.stages, m)
	wantDeny(t, r.run(t), "x")
	wantForwarded(t, r, false)
	if m.calls != 1 {
		t.Errorf("Stage called %d times", m.calls)
	}
}
