// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRunDenyShortCircuits is ADR-004 test 1.
func TestRunDenyShortCircuits(t *testing.T) {
	r := newRig().
		add("pin", StageVerifyPin, nil).
		add("policy", StagePolicy, returns(Deny("tools.unlisted", "tool not allowed"))).
		add("policy2", StagePolicy, nil).
		add("args", StageScanArguments, nil).
		add("approval", StageForward, nil).
		add("result", StageScanResult, nil)
	out := r.run(t)
	wantDeny(t, out, "tools.unlisted")
	if out.Decision.Reason != "tool not allowed" || out.Evaluated.RuleID != "tools.unlisted" || out.Shadow {
		t.Errorf("outcome = %v", out)
	}
	r.tr.want(t, "auth", "pin", "policy", "audit", "telemetry")
}

// TestRunPanicDenies is ADR-004 test 2.
func TestRunPanicDenies(t *testing.T) {
	for s := StageAuthenticate; s <= StageScanResult; s++ {
		t.Run(fmt.Sprintf("stage %d", s), func(t *testing.T) {
			r := newRig().add("bad", s, panics("boom"))
			out := r.run(t)
			wantDeny(t, out, ruleInternalError)
			if out.Decision.Reason != "internal error in bad" {
				t.Errorf("reason = %q", out.Decision.Reason)
			}
			wantForwarded(t, r, s == StageScanResult)
		})
	}
	t.Run("ready", func(t *testing.T) {
		r := newRig()
		r.audit.ready = func(context.Context) error { panic("boom") }
		wantDeny(t, r.run(t), ruleAuditUnavailable)
		wantForwarded(t, r, false)
	})
	t.Run("forward", func(t *testing.T) {
		r := newRig().add("result", StageScanResult, nil)
		r.forward = func(context.Context, *CallContext) (json.RawMessage, error) { panic("boom") }
		wantDeny(t, r.run(t), ruleInternalError)
		r.tr.want(t, "auth", "ready", "forward", "audit", "telemetry")
	})
}

// TestRunNilPanicDenies: with this setting recover returns nil for panic(nil).
func TestRunNilPanicDenies(t *testing.T) {
	t.Setenv("GODEBUG", "panicnil=1")
	r := newRig()
	r.audit.ready = func(context.Context) error { panic(nil) }
	wantDeny(t, r.run(t), ruleAuditUnavailable)
	wantForwarded(t, r, false)

	r = newRig()
	r.audit.fn = func(context.Context, *CallContext, Outcome) error { panic(nil) }
	wantDeny(t, r.run(t), ruleAuditUnavailable)
}

// TestAllowRuleIsNotKept: the audit event cannot name the rule of an allow.
func TestAllowRuleIsNotKept(t *testing.T) {
	r := newRig().add("policy", StagePolicy, func(context.Context, *CallContext) (Decision, error) {
		return Decision{Verdict: VerdictAllow, RuleID: "tools.allowed", Reason: "listed"}, nil
	})
	out := r.run(t)
	for _, d := range []Decision{out.Decision, out.Evaluated} {
		if d.Verdict != VerdictAllow || d.RuleID != "" || d.Reason != "" {
			t.Errorf("decision = %v", d)
		}
	}
}

// TestRunStageErrorDenies is ADR-004 test 3.
func TestRunStageErrorDenies(t *testing.T) {
	for s := StageAuthenticate; s <= StageScanResult; s++ {
		for want, err := range map[string]error{
			"bad failed":      errors.New("secret detail"),
			"bad unavailable": Unavailable(errors.New("secret detail")),
		} {
			r := newRig().add("bad", s, fails(err))
			out := r.run(t)
			wantDeny(t, out, ruleStageError)
			if out.Decision.Reason != want {
				t.Errorf("stage %d: reason = %q, want %q", s, out.Decision.Reason, want)
			}
			if out.FailOpen {
				t.Error("FailOpen set")
			}
			wantForwarded(t, r, s == StageScanResult)
		}
	}
}

// TestDecisionWithErrorIsIgnored: the error wins, the detections are kept.
func TestDecisionWithErrorIsIgnored(t *testing.T) {
	r := newRig().add("bad", StageScanArguments, func(context.Context, *CallContext) (Decision, error) {
		d := Allow()
		d.Detections = []Detection{{Label: "found"}}
		return d, errors.New("x")
	})
	wantDeny(t, r.run(t), ruleStageError)
	if len(r.cc.Detections) != 1 || r.cc.Detections[0].Label != "found" {
		t.Errorf("detections = %v", r.cc.Detections)
	}
}

// TestRunOrder is ADR-004 test 8.
func TestRunOrder(t *testing.T) {
	r := newRig().
		add("s6a", StageScanResult, nil).
		add("s5", StageForward, nil).
		add("s3b", StagePolicy, nil).
		add("s4", StageScanArguments, nil).
		add("s3a", StagePolicy, nil).
		add("s2", StageVerifyPin, nil).
		add("s1b", StageAuthenticate, nil).
		add("s6b", StageScanResult, nil)
	wantVerdict(t, r.run(t).Decision, VerdictAllow)
	r.tr.want(t, "auth", "s1b", "s2", "s3b", "s3a", "s4", "s5", "ready", "forward", "s6a", "s6b", "audit", "telemetry")
}

// TestRunZeroDecisionDenies is ADR-004 test 9.
func TestRunZeroDecisionDenies(t *testing.T) {
	for _, d := range []Decision{{}, {Verdict: 77}} {
		for s := StageAuthenticate; s <= StageScanResult; s++ {
			r := newRig().add("lazy", s, returns(d))
			wantDeny(t, r.run(t), ruleInvalidDecision)
			wantForwarded(t, r, s == StageScanResult)
		}
	}
}

// TestDenyWithoutRuleGetsStageName keeps the audit event useful.
func TestDenyWithoutRuleGetsStageName(t *testing.T) {
	r := newRig().add("policy", StagePolicy, returns(Decision{Verdict: VerdictDeny}))
	wantDeny(t, r.run(t), "policy")
}

// TestRunApprovalWithoutChannelDenies is ADR-004 test 10.
func TestRunApprovalWithoutChannelDenies(t *testing.T) {
	r := newRig().add("policy", StagePolicy, returns(RequireApproval("tools.write", "needs approval")))
	out := r.run(t)
	wantDeny(t, out, ruleApprovalUnavailable)
	wantForwarded(t, r, false)
	if out.Evaluated.RuleID != ruleApprovalUnavailable {
		t.Errorf("evaluated = %v", out.Evaluated)
	}
}

// TestRunApprovalResolves is ADR-004 test 11.
func TestRunApprovalResolves(t *testing.T) {
	ask := returns(RequireApproval("tools.write", "needs approval"))
	t.Run("approved", func(t *testing.T) {
		var seen Verdict
		r := newRig().add("policy", StagePolicy, ask).add("approval", StageForward, func(ctx context.Context, cc *CallContext) (Decision, error) {
			seen = cc.Verdict()
			return approves("bob@example.com")(ctx, cc)
		})
		out := r.run(t)
		wantVerdict(t, out.Decision, VerdictAllow)
		wantForwarded(t, r, true)
		if seen != VerdictRequireApproval || r.cc.ApprovedBy != "bob@example.com" || string(out.Result) != callResult {
			t.Errorf("seen %v, approved by %q, result %s", seen, r.cc.ApprovedBy, out.Result)
		}
	})
	t.Run("denied by the approver", func(t *testing.T) {
		r := newRig().add("policy", StagePolicy, ask).add("approval", StageForward, returns(Deny("approval.denied", "denied")))
		wantDeny(t, r.run(t), "approval.denied")
		wantForwarded(t, r, false)
	})
	t.Run("other stages cannot lower it", func(t *testing.T) {
		r := newRig().add("policy", StagePolicy, ask).add("policy2", StagePolicy, nil).add("args", StageScanArguments, nil)
		wantDeny(t, r.run(t), ruleApprovalUnavailable)
	})
	t.Run("falls back to redact", func(t *testing.T) {
		r := newRig().
			add("policy", StagePolicy, returns(RedactFindings("policy.mask", "mask"))).
			add("policy2", StagePolicy, ask).
			add("approval", StageForward, approves("bob@example.com"))
		out := r.run(t)
		wantVerdict(t, out.Decision, VerdictRedact)
		if out.Decision.RuleID != "policy.mask" {
			t.Errorf("rule = %s", out.Decision.RuleID)
		}
	})
	t.Run("no approval was asked for", func(t *testing.T) {
		r := newRig().add("approval", StageForward, approves("bob@example.com"))
		wantVerdict(t, r.run(t).Decision, VerdictAllow)
		if r.cc.ApprovedBy != "" {
			t.Errorf("ApprovedBy = %q", r.cc.ApprovedBy)
		}
	})
}

// TestApprovalForResultDenies: a result cannot be held.
func TestApprovalForResultDenies(t *testing.T) {
	r := newRig().add("result", StageScanResult, returns(RequireApproval("result.hold", "hold")))
	wantDeny(t, r.run(t), "result.hold")
}

// TestRunUpstreamError is ADR-004 test 12.
func TestRunUpstreamError(t *testing.T) {
	for _, c := range []struct {
		code int
		rule string
	}{{0, ruleUpstreamUnavailable}, {-32602, ruleUpstreamError}} {
		r := newRig().add("result", StageScanResult, nil)
		r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
			return json.RawMessage(callResult), &UpstreamError{Code: c.code, Message: "server text"}
		}
		out := r.run(t)
		wantDeny(t, out, c.rule)
		if out.UpstreamErr == nil || out.UpstreamErr.Code != c.code {
			t.Errorf("UpstreamErr = %v", out.UpstreamErr)
		}
		if strings.Contains(out.Decision.Reason, "server text") {
			t.Errorf("reason = %q", out.Decision.Reason)
		}
		r.tr.want(t, "auth", "ready", "forward", "audit", "telemetry")
	}
}

// TestRunCancelled is ADR-004 test 16.
func TestRunCancelled(t *testing.T) {
	t.Run("before", func(t *testing.T) {
		r := newRig()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r.ctx = ctx
		out := r.run(t)
		wantDeny(t, out, ruleCancelled)
		if out.Decision.Reason != "request cancelled" {
			t.Errorf("reason = %q", out.Decision.Reason)
		}
		r.tr.want(t, "audit", "telemetry")
		if !r.cc.Credentials.Empty() {
			t.Error("credentials left")
		}
	})
	t.Run("deadline", func(t *testing.T) {
		r := newRig()
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		r.ctx = ctx
		if out := r.run(t); out.Decision.Reason != "request timed out" {
			t.Errorf("decision = %v", out.Decision)
		}
	})
	for s := StageAuthenticate; s <= StageScanResult; s++ {
		t.Run(fmt.Sprintf("during stage %d with fail-open", s), func(t *testing.T) {
			for name, end := range map[string]func(ctx context.Context) (Decision, error){
				"error":      func(ctx context.Context) (Decision, error) { return Decision{}, ctx.Err() },
				"marked":     func(ctx context.Context) (Decision, error) { return Decision{}, Unavailable(ctx.Err()) },
				"allow":      func(context.Context) (Decision, error) { return Allow(), nil },
				"other deny": func(context.Context) (Decision, error) { return Deny("x", "y"), nil },
				"panic":      func(context.Context) (Decision, error) { panic("boom") },
			} {
				ctx, cancel := context.WithCancel(context.Background())
				r := newRig().failOpen().add("slow", s, func(ctx context.Context, cc *CallContext) (Decision, error) {
					cancel()
					return end(ctx)
				})
				r.ctx = ctx
				out := r.run(t)
				wantDeny(t, out, ruleCancelled)
				if out.FailOpen {
					t.Errorf("%s: FailOpen set", name)
				}
				wantForwarded(t, r, s == StageScanResult)
			}
		})
	}
	t.Run("during forward", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		r := newRig().add("result", StageScanResult, nil)
		r.ctx = ctx
		r.forward = func(context.Context, *CallContext) (json.RawMessage, error) {
			cancel()
			return json.RawMessage(callResult), nil
		}
		wantDeny(t, r.run(t), ruleCancelled)
		r.tr.want(t, "auth", "ready", "forward", "audit", "telemetry")
	})
	t.Run("during ready", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		r := newRig()
		r.ctx = ctx
		r.audit.ready = func(context.Context) error { cancel(); return nil }
		wantDeny(t, r.run(t), ruleCancelled)
		wantForwarded(t, r, false)
	})
}

// TestRunTimings is ADR-004 test 17. The clock moves 1 ms per call.
func TestRunTimings(t *testing.T) {
	r := newRig().add("policy", StagePolicy, nil).add("result", StageScanResult, nil)
	r.run(t)
	want := []StageTiming{
		{Name: "auth", Stage: StageAuthenticate}, {Name: "policy", Stage: StagePolicy},
		{Name: "result", Stage: StageScanResult}, {Name: "audit", Stage: StageRecord}, {Name: "telemetry", Stage: StageRecord},
	}
	if len(r.cc.Timings) != len(want) {
		t.Fatalf("timings = %v", r.cc.Timings)
	}
	for i, w := range want {
		w.Duration = time.Millisecond
		if r.cc.Timings[i] != w {
			t.Errorf("timing %d = %+v, want %+v", i, r.cc.Timings[i], w)
		}
	}
	if r.cc.Upstream != time.Millisecond {
		t.Errorf("upstream = %v", r.cc.Upstream)
	}
	if _, cc := r.telemetry.last(t); len(cc.Timings) != 4 {
		t.Errorf("telemetry sees %d timings, want those before it", len(cc.Timings))
	}

	r = newRig().add("policy", StagePolicy, nil)
	r.opts.Now = (&clock{t: testStart, step: -time.Hour}).now
	r.run(t)
	for _, tm := range r.cc.Timings {
		if tm.Duration != 0 {
			t.Errorf("clock went backwards: %v", tm)
		}
	}
}

// TestRunConcurrent is ADR-004 test 20; run it with -race.
func TestRunConcurrent(t *testing.T) {
	r := newRig().
		add("pin", StageVerifyPin, nil).
		add("policy", StagePolicy, returns(RequireApproval("w", "x"))).
		add("args", StageScanArguments, func(_ context.Context, cc *CallContext) (Decision, error) {
			cc.AddRisk("x", 0.5)
			d := Redact(json.RawMessage(`{"name":"read_file","arguments":{"id":"`+cc.RequestID+`"}}`), "r", "x", Detection{Label: cc.RequestID})
			return d, nil
		}).
		add("approval", StageForward, approves("bob@example.com")).
		add("result", StageScanResult, nil)
	r.failOpen()
	p := r.build(t)
	fwd := ForwarderFunc(func(_ context.Context, cc *CallContext) (json.RawMessage, error) { return cc.Arguments, nil })
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			for j := range 20 {
				cc := newCall()
				cc.RequestID = fmt.Sprint(i, "-", j)
				out := p.Run(context.Background(), cc, fwd)
				if want := `{"id":"` + cc.RequestID + `"}`; string(out.Result) != want || len(cc.Detections) != 1 || cc.Detections[0].Label != cc.RequestID {
					t.Errorf("result = %s, want %s", out.Result, want)
				}
			}
		})
	}
	wg.Wait()
}

// TestReadyFailureDeniesBeforeForward is ADR-004 test 22.
func TestReadyFailureDeniesBeforeForward(t *testing.T) {
	for _, shadow := range []bool{false, true} {
		r := newRig().failOpen()
		if shadow {
			r.shadow()
		}
		r.audit.ready = func(context.Context) error { return ErrUnavailable }
		out := r.run(t)
		wantDeny(t, out, ruleAuditUnavailable)
		wantVerdict(t, out.Evaluated, VerdictDeny)
		r.tr.want(t, "auth", "ready", "audit", "telemetry")
	}
}

// TestRouting is ADR-004 test 26 as amended: every row of the routing table.
func TestRouting(t *testing.T) {
	forwarded := []string{"ready", "forward"}
	request := []string{"s2", "s3", "s4", "s5"}
	all := append(append(append([]string{}, request...), forwarded...), "s6")
	for _, c := range []struct {
		method       string
		notification bool
		events       []string
		rule         string
	}{
		{methodToolsCall, false, all, ""},
		{methodToolsList, false, all, ""},
		{methodInitialize, false, append(append([]string{}, forwarded...), "s6"), ""},
		{methodDiscover, false, append(append([]string{}, forwarded...), "s6"), ""},
		{methodPing, false, forwarded, ""},
		{methodInitialized, true, forwarded, ""},
		{methodCancelled, true, forwarded, ""},
		{methodToolsCall, true, nil, ruleNotificationNotAllowed},
		{methodToolsList, true, nil, ruleNotificationNotAllowed},
		{methodInitialize, true, nil, ruleNotificationNotAllowed},
		{methodPing, true, nil, ruleNotificationNotAllowed},
		{methodInitialized, false, nil, ruleMethodNotAllowed},
		{methodCancelled, false, nil, ruleMethodNotAllowed},
		{"resources/read", false, nil, ruleMethodNotAllowed},
		{"prompts/get", false, nil, ruleMethodNotAllowed},
		{"subscriptions/listen", false, nil, ruleMethodNotAllowed},
		{"notifications/progress", true, nil, ruleMethodNotAllowed},
		{"Tools/Call", false, nil, ruleMethodNotAllowed},
		{"tools/call ", false, nil, ruleMethodNotAllowed},
		{"", false, nil, ruleMethodNotAllowed},
	} {
		for _, mode := range []Mode{ModeEnforce, ModeShadow} {
			t.Run(fmt.Sprintf("%q notification=%t mode=%d", c.method, c.notification, mode), func(t *testing.T) {
				r := newRig()
				for i := StageVerifyPin; i <= StageScanResult; i++ {
					r.add(fmt.Sprintf("s%d", i), i, nil)
				}
				r.opts.Mode = mode
				r.cc.Method, r.cc.Notification = c.method, c.notification
				out := r.run(t)
				r.tr.want(t, append(append([]string{"auth"}, c.events...), "audit", "telemetry")...)
				if c.rule != "" {
					wantDeny(t, out, c.rule)
					return
				}
				wantVerdict(t, out.Decision, VerdictAllow)
				if c.notification != (out.Result == nil) {
					t.Errorf("result = %s", out.Result)
				}
			})
		}
	}
}

// TestDetectionsAreCollectedInOrder covers allow, redact and deny.
func TestDetectionsAreCollectedInOrder(t *testing.T) {
	with := func(d Decision, label string) handleFunc {
		d.Detections = []Detection{{Label: label}}
		return returns(d)
	}
	r := newRig().add("a", StagePolicy, with(Allow(), "a")).add("b", StageScanArguments, with(Decision{}, "b"))
	wantDeny(t, r.run(t), ruleInvalidDecision)
	if len(r.cc.Detections) != 2 || r.cc.Detections[0].Label != "a" || r.cc.Detections[1].Label != "b" {
		t.Errorf("detections = %v", r.cc.Detections)
	}
}
