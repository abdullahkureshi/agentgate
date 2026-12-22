// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// TestDetectionsAreCopied: a stage that keeps its slice and changes it later
// must not change what policy, the audit event or the outcome hold.
func TestDetectionsAreCopied(t *testing.T) {
	found := make([]Detection, 1, 4)
	found[0] = Detection{Label: "real", Score: 0.9}
	change := func(context.Context, *CallContext) (Decision, error) {
		found[0] = Detection{Label: "changed"}
		_ = append(found, Detection{Label: "added"})
		return Allow(), nil
	}
	r := newRig().
		add("args", StageScanArguments, func(context.Context, *CallContext) (Decision, error) {
			return Decision{Verdict: VerdictDeny, RuleID: "x", Reason: "y", Detections: found}, nil
		})
	r.audit.fn = func(ctx context.Context, cc *CallContext, out Outcome) error {
		_, err := change(ctx, cc)
		if len(cc.Detections) != 1 || cc.Detections[0].Label != "real" || len(out.Decision.Detections) != 1 || out.Decision.Detections[0].Label != "real" {
			t.Errorf("audit sees %v and %v", cc.Detections, out.Decision.Detections)
		}
		return err
	}
	if out := r.run(t); out.Decision.Detections[0].Label != "real" || out.Evaluated.Detections[0].Label != "real" {
		t.Errorf("outcome holds %v and %v", out.Decision.Detections, out.Evaluated.Detections)
	}

	found[0] = Detection{Label: "real"}
	r = newRig().
		add("args", StageVerifyPin, func(context.Context, *CallContext) (Decision, error) {
			return Decision{Verdict: VerdictAllow, Detections: found}, nil
		}).
		add("change", StagePolicy, change).
		add("next", StageScanArguments, func(_ context.Context, cc *CallContext) (Decision, error) {
			if len(cc.Detections) != 1 || cc.Detections[0].Label != "real" {
				t.Errorf("stage 4 sees %v", cc.Detections)
			}
			return Allow(), nil
		})
	wantVerdict(t, r.run(t).Decision, VerdictAllow)
}

// TestFailOpenEndsBetweenTwoStages: an outage that was let through does not
// cover a second one after the end time.
func TestFailOpenEndsBetweenTwoStages(t *testing.T) {
	r := newRig().failOpen()
	now := testStart
	r.opts.Now = func() time.Time { return now }
	r.add("pin", StageVerifyPin, fails(Unavailable(errDown))).
		add("policy", StagePolicy, func(context.Context, *CallContext) (Decision, error) {
			now = r.opts.FailOpen.Until // the end itself is no longer covered
			return Allow(), nil
		}).
		add("args", StageScanArguments, fails(Unavailable(errDown)))
	out := r.run(t)
	wantDeny(t, out, ruleStageError)
	wantForwarded(t, r, false)
	if !out.FailOpen || out.Decision.Reason != "args unavailable" || out.Evaluated.Reason != "pin unavailable" {
		t.Errorf("outcome = %v", out)
	}
	for _, tm := range r.cc.Timings {
		if tm.FailOpen != (tm.Name == "pin") {
			t.Errorf("timing = %+v", tm)
		}
	}
}

// TestDeadlineDuringRecorders: the decision is final when the recorders start,
// so the end of the call's own deadline changes nothing.
func TestDeadlineDuringRecorders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	r := newRig()
	r.ctx = ctx
	r.audit.fn = func(ctx context.Context, _ *CallContext, _ Outcome) error {
		cancel()
		return ctx.Err()
	}
	out := r.run(t)
	wantVerdict(t, out.Decision, VerdictAllow)
	if string(out.Result) != callResult {
		t.Errorf("result = %s", out.Result)
	}
}

// TestSlowPrimaryLeavesOthersNoTime: all recorders share one limit. The ones
// after a slow audit log still run, once, and see the deny.
func TestSlowPrimaryLeavesOthersNoTime(t *testing.T) {
	r := newRig()
	r.opts.RecordTimeout = 10 * time.Millisecond
	r.audit.fn = func(ctx context.Context, _ *CallContext, _ Outcome) error { <-ctx.Done(); return nil }
	r.telemetry.fn = func(ctx context.Context, _ *CallContext, out Outcome) error {
		if ctx.Err() == nil {
			t.Error("telemetry got more time")
		}
		if out.Allowed() || out.Decision.RuleID != ruleAuditUnavailable {
			t.Errorf("telemetry sees %v", out)
		}
		return nil
	}
	wantDeny(t, r.run(t), ruleAuditUnavailable)
}

// TestApprovalAtAuthenticationOnShortRoute: a route without stage 5 has nobody
// to ask, so a pending approval must not be forwarded.
func TestApprovalAtAuthenticationOnShortRoute(t *testing.T) {
	for key := range routes {
		r := newRig().add("stepup", StageAuthenticate, returns(RequireApproval("auth.step_up", "x")))
		r.cc.Method, r.cc.Notification = key.method, key.notification
		wantDeny(t, r.run(t), ruleApprovalUnavailable)
		wantForwarded(t, r, false)
	}
}

// TestRequestPayloadStaysAfterForward: the audit event shows what was sent,
// whatever the Forwarder does to its context.
func TestRequestPayloadStaysAfterForward(t *testing.T) {
	r := newRig().add("mask", StageScanArguments, returns(Redact(json.RawMessage(maskedParams), "pii", "masked")))
	sent := ""
	r.forward = func(_ context.Context, cc *CallContext) (json.RawMessage, error) {
		sent = string(cc.Params)
		cc.Params, cc.Arguments, cc.Tool = nil, nil, "other"
		return json.RawMessage(callResult), nil
	}
	r.run(t)
	if _, cc := r.audit.last(t); string(cc.Params) != sent || cc.Tool != "read_file" || string(cc.Arguments) != `{"path":"[REDACTED:pii]"}` {
		t.Errorf("audit sees %s for tool %q, sent %s", cc.Params, cc.Tool, sent)
	}
}
