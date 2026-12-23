// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type recordFunc func(ctx context.Context, cc *CallContext, out Outcome) error

func recordFailures() map[string]recordFunc {
	return map[string]recordFunc{
		"error": func(context.Context, *CallContext, Outcome) error { return errors.New(fakeKey) },
		"panic": func(context.Context, *CallContext, Outcome) error { panic(fakeKey) },
		"timeout": func(ctx context.Context, _ *CallContext, _ Outcome) error {
			<-ctx.Done()
			return nil // claims success although it was too late
		},
	}
}

// TestRunRecorderFailureDenies is ADR-004 test 4.
func TestRunRecorderFailureDenies(t *testing.T) {
	for name, fn := range recordFailures() {
		for _, primary := range []bool{true, false} {
			r := newRig()
			r.opts.RecordTimeout = 20 * time.Millisecond
			if primary {
				r.audit.fn = fn
			} else {
				r.telemetry.fn = fn
			}
			out := r.run(t)
			if out.Decision.RuleID != ruleAuditUnavailable || out.Allowed() || out.Result != nil {
				t.Errorf("%s, primary %t: outcome = %v", name, primary, out)
			}
			if logs := r.logs.String(); !strings.Contains(logs, `"forwarded":true`) || !strings.Contains(logs, `"level":"ERROR"`) {
				t.Errorf("%s: log = %s", name, logs)
			}
			wantNoSecret(t, "logs", r.logs.String())
		}
	}
}

// TestRecordersSurviveCancellation is ADR-004 test 23.
func TestRecordersSurviveCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := newRig()
	r.ctx = ctx
	r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
		cancel()
		return json.RawMessage(callResult), nil
	}
	live := func(ctx context.Context, _ *CallContext, _ Outcome) error {
		if ctx.Err() != nil {
			t.Error("recorder context is over")
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Error("recorder context has no deadline")
		}
		return nil
	}
	r.audit.fn, r.telemetry.fn = live, live
	wantDeny(t, r.run(t), ruleCancelled)
}

// TestPrimaryFailureReachesTelemetry is ADR-004 test 24.
func TestPrimaryFailureReachesTelemetry(t *testing.T) {
	r := newRig()
	r.audit.fn = func(context.Context, *CallContext, Outcome) error { return errors.New("disk full") }
	r.run(t)
	out, cc := r.telemetry.last(t)
	wantDeny(t, &out, ruleAuditUnavailable)
	if cc.Verdict() != VerdictDeny {
		t.Errorf("verdict = %v", cc.Verdict())
	}
	r.tr.want(t, "auth", "ready", "forward", "audit", "telemetry")
}

// TestPrimaryFailureOverridesDeny: the failure of the audit log is what the
// client and telemetry see, also after another deny.
func TestPrimaryFailureOverridesDeny(t *testing.T) {
	r := newRig().add("policy", StagePolicy, returns(Deny("x", "y")))
	r.audit.fn = func(context.Context, *CallContext, Outcome) error { return errors.New("disk full") }
	wantDeny(t, r.run(t), ruleAuditUnavailable)
}

// TestBlockedResultHiddenFromRecorders covers finding M3.
func TestBlockedResultHiddenFromRecorders(t *testing.T) {
	r := newRig().add("result", StageScanResult, returns(Deny("inj", "injection")))
	wantDeny(t, r.run(t), "inj")
	for _, rec := range []*fakeRecorder{&r.audit.fakeRecorder, r.telemetry} {
		if out, _ := rec.last(t); out.Result != nil || out.Decision.RuleID != "inj" {
			t.Errorf("%s sees %v with result %s", rec.name, out, out.Result)
		}
	}
}

// TestRecorderCannotChangeOutcome covers what an Outcome shares by pointer.
func TestRecorderCannotChangeOutcome(t *testing.T) {
	r := newRig()
	r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
		return nil, &UpstreamError{Code: -5, Reply: &Reply{Code: -5, Message: "fixed"}}
	}
	r.audit.fn = func(_ context.Context, cc *CallContext, out Outcome) error {
		out.Decision = Allow()
		out.UpstreamErr.Code = 1
		out.UpstreamErr.Reply.Message = "changed"
		*cc = CallContext{verdict: VerdictAllow, Credentials: Credentials{APIKey: fakeKey}}
		return nil
	}
	out := r.run(t)
	wantDeny(t, out, ruleUpstreamError)
	if out.UpstreamErr.Code != -5 || out.UpstreamErr.Reply.Message != "fixed" {
		t.Errorf("UpstreamErr = %+v", out.UpstreamErr)
	}
	if _, cc := r.telemetry.last(t); cc.Tool != "read_file" || cc.Identity.Agent == "" || cc.Verdict() != VerdictDeny || !cc.Credentials.Empty() {
		t.Errorf("telemetry sees %v", &cc)
	}
}
