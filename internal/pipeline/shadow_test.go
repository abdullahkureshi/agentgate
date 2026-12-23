// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

// TestShadowForwardsAndReportsWouldDeny is ADR-004 test 13.
func TestShadowForwardsAndReportsWouldDeny(t *testing.T) {
	masked := json.RawMessage(maskedParams)
	for name, c := range map[string]struct {
		fn   handleFunc
		want Verdict
		rule string
	}{
		"deny":     {returns(Deny("x", "y")), VerdictDeny, "x"},
		"panic":    {panics("boom"), VerdictDeny, ruleInternalError},
		"error":    {fails(errors.New("x")), VerdictDeny, ruleStageError},
		"zero":     {returns(Decision{}), VerdictDeny, ruleInvalidDecision},
		"approval": {returns(RequireApproval("w", "x")), VerdictRequireApproval, "w"},
		"redact":   {returns(Redact(masked, "pii", "masked")), VerdictRedact, "pii"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig().shadow().
				add("pin", StageVerifyPin, c.fn).
				add("policy", StagePolicy, nil).
				add("args", StageScanArguments, nil).
				add("approval", StageForward, func(_ context.Context, cc *CallContext) (Decision, error) {
					if cc.Verdict() != VerdictAllow {
						t.Errorf("approval sees %v", cc.Verdict())
					}
					return Allow(), nil
				}).
				add("result", StageScanResult, nil)
			r.forward = func(_ context.Context, cc *CallContext) (json.RawMessage, error) {
				if string(cc.Params) != callParams {
					t.Errorf("payload changed: %s", cc.Params)
				}
				return json.RawMessage(callResult), nil
			}
			out := r.run(t)
			wantVerdict(t, out.Decision, VerdictAllow)
			wantVerdict(t, out.Evaluated, c.want)
			if out.Evaluated.RuleID != c.rule || !out.Shadow || out.FailOpen || string(out.Result) != callResult {
				t.Errorf("outcome = %v, result = %s", out, out.Result)
			}
			r.tr.want(t, "auth", "pin", "policy", "args", "approval", "ready", "forward", "result", "audit", "telemetry")
		})
	}
	t.Run("result chain", func(t *testing.T) {
		r := newRig().shadow().
			add("result", StageScanResult, returns(Deny("inj", "x"))).
			add("mask", StageScanResult, returns(Redact(json.RawMessage(`{}`), "pii", "x")))
		out := r.run(t)
		if !out.Allowed() || out.Evaluated.RuleID != "inj" || string(out.Result) != callResult {
			t.Errorf("outcome = %v, result = %s", out, out.Result)
		}
	})
	t.Run("nothing to report", func(t *testing.T) {
		if out := newRig().shadow().run(t); out.Shadow || !out.Allowed() {
			t.Errorf("outcome = %v", out)
		}
	})
}

// TestShadowEnforcesAuthentication is ADR-004 test 14.
func TestShadowEnforcesAuthentication(t *testing.T) {
	for name, c := range map[string]struct {
		fn   handleFunc
		rule string
	}{
		"deny":       {returns(Deny("auth.invalid_key", "invalid key")), "auth.invalid_key"},
		"error":      {fails(errors.New("x")), ruleStageError},
		"marked":     {fails(ErrUnavailable), ruleStageError},
		"panic":      {panics("x"), ruleInternalError},
		"zero":       {returns(Decision{}), ruleInvalidDecision},
		"approval":   {returns(RequireApproval("auth.step_up", "x")), "auth.step_up"},
		"redact":     {returns(Redact(json.RawMessage(maskedParams), "auth.redact", "x")), "auth.redact"},
		"obligation": {returns(RedactFindings("auth.redact", "x")), "auth.redact"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig().shadow().failOpen().add("second", StageAuthenticate, c.fn).add("policy", StagePolicy, nil)
			out := r.run(t)
			wantDeny(t, out, c.rule)
			if out.Shadow || out.FailOpen {
				t.Errorf("outcome = %v", out)
			}
			r.tr.want(t, "auth", "second", "audit", "telemetry")
		})
	}
}

// TestShadowRecorderFailureDenies is ADR-004 test 25.
func TestShadowRecorderFailureDenies(t *testing.T) {
	r := newRig().shadow()
	r.audit.fn = func(context.Context, *CallContext, Outcome) error { return errors.New("disk full") }
	wantDeny(t, r.run(t), ruleAuditUnavailable)
}

// TestShadowUpstreamFailureDenies is ADR-004 test 30.
func TestShadowUpstreamFailureDenies(t *testing.T) {
	for _, c := range []struct {
		code int
		rule string
	}{{0, ruleUpstreamUnavailable}, {-32602, ruleUpstreamError}} {
		r := newRig().shadow()
		r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
			return nil, &UpstreamError{Code: c.code}
		}
		out := r.run(t)
		wantDeny(t, out, c.rule)
		if out.UpstreamErr == nil || out.UpstreamErr.Code != c.code || out.Shadow {
			t.Errorf("outcome = %v", out)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := newRig().shadow()
	r.ctx = ctx
	r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
		cancel()
		return nil, &UpstreamError{Err: ctx.Err()}
	}
	wantDeny(t, r.run(t), ruleCancelled)
}

// TestShadowKeepsWouldDenyWhenUpstreamFails: the policy finding is not lost.
func TestShadowKeepsWouldDenyWhenUpstreamFails(t *testing.T) {
	r := newRig().shadow().add("policy", StagePolicy, returns(Deny("x", "y")))
	r.forward = func(context.Context, *CallContext) (json.RawMessage, error) { return nil, errors.New("down") }
	out := r.run(t)
	wantDeny(t, out, ruleUpstreamUnavailable)
	if out.Evaluated.RuleID != "x" {
		t.Errorf("evaluated = %v", out.Evaluated)
	}
}
