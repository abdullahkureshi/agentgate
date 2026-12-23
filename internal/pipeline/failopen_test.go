// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var errDown = errors.New("connection refused")

// TestFailOpenScope is ADR-004 test 15, one subtest per clause.
func TestFailOpenScope(t *testing.T) {
	down := fails(Unavailable(errDown))
	ask := returns(RequireApproval("tools.write", "x"))

	for _, s := range []Stage{StageVerifyPin, StagePolicy, StageScanArguments, StageScanResult} {
		t.Run(fmt.Sprintf("stage %d is let through", s), func(t *testing.T) {
			r := newRig().failOpen().add("dep", s, down)
			out := r.run(t)
			wantVerdict(t, out.Decision, VerdictAllow)
			if !out.FailOpen || out.Shadow || out.Evaluated.RuleID != ruleStageError || out.Evaluated.Reason != "dep unavailable" {
				t.Errorf("outcome = %v", out)
			}
			n := 0
			for _, tm := range r.cc.Timings {
				if tm.FailOpen {
					n++
					if tm.Name != "dep" {
						t.Errorf("timing = %+v", tm)
					}
				}
			}
			if n != 1 {
				t.Errorf("%d timings with FailOpen", n)
			}
			if logs := r.logs.String(); !strings.Contains(logs, "connection refused") || !strings.Contains(logs, `"stage":`) {
				t.Errorf("logs = %s", logs)
			}
		})
	}

	denied := func(name, rule string, forwarded bool, r *rig) {
		t.Run(name, func(t *testing.T) {
			out := r.run(t)
			if out.Decision.RuleID != rule || out.Allowed() {
				t.Errorf("decision = %v, want deny by %s", out.Decision, rule)
			}
			wantForwarded(t, r, forwarded)
		})
	}
	denied("wrapped again", ruleStageError, false, newRig().failOpen().add("dep", StageScanArguments, fails(fmt.Errorf("x: %w", Unavailable(errDown)))))
	denied("joined", ruleStageError, false, newRig().failOpen().add("dep", StageScanArguments, fails(errors.Join(Unavailable(errDown), errors.New("content")))))
	denied("explicit deny of another stage", "x", false, newRig().failOpen().add("dep", StagePolicy, down).add("args", StageScanArguments, returns(Deny("x", "y"))))
	denied("panic", ruleInternalError, false, newRig().failOpen().add("dep", StageScanArguments, panics(ErrUnavailable)))
	denied("stage 1", ruleStageError, false, newRig().failOpen().add("dep", StageAuthenticate, down))
	denied("approval channel down", ruleStageError, false, newRig().failOpen().add("policy", StagePolicy, ask).add("approval", StageForward, down))
	denied("no approval channel", ruleApprovalUnavailable, false, newRig().failOpen().add("policy", StagePolicy, ask))
	denied("outage after an approval was asked for", ruleApprovalUnavailable, false, newRig().failOpen().add("policy", StagePolicy, ask).add("dep", StageScanArguments, down))
	expired := newRig().failOpen().add("dep", StageScanArguments, down)
	expired.opts.FailOpen.Until = testStart
	denied("expired", ruleStageError, false, expired)
	recorder := newRig().failOpen()
	recorder.audit.fn = func(context.Context, *CallContext, Outcome) error { return ErrUnavailable }
	denied("recorder", ruleAuditUnavailable, true, recorder)
	ready := newRig().failOpen()
	ready.audit.ready = func(context.Context) error { return ErrUnavailable }
	denied("ready", ruleAuditUnavailable, false, ready)
	denied("switched off", ruleStageError, false, newRig().add("dep", StageScanArguments, down))

	t.Run("an earlier redact stays", func(t *testing.T) {
		out := newRig().failOpen().add("policy", StagePolicy, returns(RedactFindings("mask", "x"))).add("dep", StageScanArguments, down).run(t)
		if out.Decision.RuleID != "mask" || !out.FailOpen {
			t.Errorf("outcome = %v", out)
		}
	})
}

// TestFailOpenExpiresDuringCall: the end time is checked when the error comes.
func TestFailOpenExpiresDuringCall(t *testing.T) {
	r := newRig().failOpen()
	c := &clock{t: testStart, step: time.Millisecond}
	r.opts.Now = c.now
	r.add("dep", StageScanArguments, func(context.Context, *CallContext) (Decision, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.t = c.t.Add(2 * time.Hour)
		return Decision{}, ErrUnavailable
	})
	wantDeny(t, r.run(t), ruleStageError)
}

// TestFailOpenExpiryIsLoggedOnce: also when no stage fails.
func TestFailOpenExpiryIsLoggedOnce(t *testing.T) {
	r := newRig().failOpen()
	r.opts.FailOpen.Until = testStart
	p := r.build(t)
	for range 3 {
		p.Run(context.Background(), newCall(), r.forward)
	}
	if n := strings.Count(r.logs.String(), "fail-closed again"); n != 1 {
		t.Errorf("logged %d times: %s", n, r.logs.String())
	}
}

// TestFailOpenNeverCoversContentFailures is ADR-004 test 29.
func TestFailOpenNeverCoversContentFailures(t *testing.T) {
	for _, c := range []struct {
		stage Stage
		fn    handleFunc
		rule  string
	}{
		{StagePolicy, returns(Deny("policy.eval_error", "conflict")), "policy.eval_error"},
		{StageScanArguments, returns(Deny("detect.unprocessable", "invalid UTF-8")), "detect.unprocessable"},
		{StageScanResult, fails(errors.New("broken base64")), ruleStageError},
		{StageScanArguments, returns(Decision{}), ruleInvalidDecision},
		{StageScanArguments, returns(Redact(nil, "x", "y")), ruleInvalidRedact},
	} {
		r := newRig().failOpen().add("s", c.stage, c.fn)
		out := r.run(t)
		wantDeny(t, out, c.rule)
		if out.FailOpen {
			t.Error("FailOpen set")
		}
		wantForwarded(t, r, c.stage == StageScanResult)
	}
}

// agreeable matches every target of errors.Is and errors.As.
type agreeable struct{}

func (agreeable) Error() string { return "x" }
func (agreeable) Is(error) bool { return true }
func (agreeable) As(any) bool   { return true }

// circular unwraps to itself.
type circular struct{}

func (c *circular) Error() string { return "circular" }
func (c *circular) Unwrap() error { return c }

// chain returns an error chain of n values.
func chain(n int) error {
	err := errors.New("end")
	for range n - 1 {
		err = fmt.Errorf("x: %w", err)
	}
	return err
}

// TestFailOpenIgnoresJoinedErrors: an error that combines several, or that is
// not itself marked, could be about the call's content.
func TestFailOpenIgnoresJoinedErrors(t *testing.T) {
	content := errors.New("content")
	join := errors.Join(content, errDown)
	for name, err := range map[string]error{
		"join":                errors.Join(content, ErrUnavailable),
		"join, other order":   errors.Join(ErrUnavailable, content),
		"join of one":         errors.Join(ErrUnavailable),
		"two %w":              fmt.Errorf("%w: %w", ErrUnavailable, content),
		"marked join":         Unavailable(join),
		"marked two %w":       Unavailable(fmt.Errorf("%w %w", content, errDown)),
		"marked wrapped join": Unavailable(fmt.Errorf("x: %w", join)),
		"join marked twice":   Unavailable(Unavailable(join)),
		"wrapper":             fmt.Errorf("x: %w", Unavailable(errDown)),
		"wrapped sentinel":    fmt.Errorf("x: %w", ErrUnavailable),
		"foreign Is":          agreeable{},
		"circular":            Unavailable(&circular{}),
		"chain of 33":         Unavailable(chain(32)),
		"same text":           errors.New("dependency unavailable"),
		"upstream error":      &UpstreamError{Err: ErrUnavailable},
		"plain timeout":       context.DeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig().failOpen().add("dep", StageScanArguments, fails(err))
			out := r.run(t)
			wantDeny(t, out, ruleStageError)
			if out.FailOpen || out.Decision.Reason != "dep failed" {
				t.Errorf("outcome = %v", out)
			}
			wantForwarded(t, r, false)
		})
	}
}

func TestFailOpenAcceptsMarkedErrors(t *testing.T) {
	for name, err := range map[string]error{
		"sentinel":       ErrUnavailable,
		"nil cause":      Unavailable(nil),
		"cause":          Unavailable(errDown),
		"wrapped cause":  Unavailable(fmt.Errorf("x: %w", errDown)),
		"marked twice":   Unavailable(Unavailable(errDown)),
		"timeout":        Unavailable(context.DeadlineExceeded),
		"chain of 32":    Unavailable(chain(31)),
		"unwraps to nil": Unavailable(&UpstreamError{}),
	} {
		t.Run(name, func(t *testing.T) {
			out := newRig().failOpen().add("dep", StageScanArguments, fails(err)).run(t)
			if !out.Allowed() || !out.FailOpen {
				t.Errorf("outcome = %v", out)
			}
		})
	}
}

func TestFailOpenFlagInShadow(t *testing.T) {
	r := newRig().failOpen().shadow().add("dep", StageScanArguments, fails(Unavailable(errDown)))
	out := r.run(t)
	wantForwarded(t, r, true)
	wantVerdict(t, out.Evaluated, VerdictDeny)
	if out.FailOpen || !out.Allowed() || !out.Shadow {
		t.Errorf("outcome = %v", out)
	}
	for _, tm := range r.cc.Timings {
		if tm.FailOpen {
			t.Errorf("timing = %+v", tm)
		}
	}
}
