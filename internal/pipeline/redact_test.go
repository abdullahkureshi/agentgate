// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
)

const maskedParams = `{"name":"read_file","arguments":{"path":"[REDACTED:pii]"},"_meta":{"x":1}}`

// TestRunRedactRequest is ADR-004 test 5.
func TestRunRedactRequest(t *testing.T) {
	check := func(where string, cc *CallContext) {
		t.Helper()
		if string(cc.Params) != maskedParams || string(cc.Arguments) != `{"path":"[REDACTED:pii]"}` || string(cc.Payload()) != maskedParams {
			t.Errorf("%s sees %s / %s", where, cc.Params, cc.Arguments)
		}
	}
	for s := StageVerifyPin; s <= StageScanArguments; s++ {
		r := newRig().add("mask", s, returns(Redact(json.RawMessage(maskedParams), "pii", "masked"))).
			add("next", StageForward, func(_ context.Context, cc *CallContext) (Decision, error) {
				check("next stage", cc)
				if cc.Verdict() != VerdictRedact {
					t.Errorf("verdict = %v", cc.Verdict())
				}
				return Allow(), nil
			})
		r.forward = func(_ context.Context, cc *CallContext) (json.RawMessage, error) {
			check("forwarder", cc)
			return json.RawMessage(callResult), nil
		}
		out := r.run(t)
		wantVerdict(t, out.Decision, VerdictRedact)
		if out.Decision.RuleID != "pii" || out.Decision.Content != nil || out.Evaluated.Content != nil {
			t.Errorf("decision = %v, content %s", out.Decision, out.Decision.Content)
		}
	}
	t.Run("arguments removed", func(t *testing.T) {
		r := newRig().add("mask", StageScanArguments, returns(Redact(json.RawMessage(`{"name":"read_file"}`), "pii", "masked")))
		r.run(t)
		if r.cc.Arguments != nil {
			t.Errorf("arguments = %s", r.cc.Arguments)
		}
	})
	t.Run("tools/list", func(t *testing.T) {
		r := newRig().add("mask", StageScanArguments, returns(Redact(json.RawMessage(`{"cursor":"x"}`), "pii", "masked")))
		r.cc.Method, r.cc.Tool, r.cc.Arguments = methodToolsList, "", nil
		wantVerdict(t, r.run(t).Decision, VerdictRedact)
		if string(r.cc.Params) != `{"cursor":"x"}` || r.cc.Arguments != nil {
			t.Errorf("params = %s, arguments = %s", r.cc.Params, r.cc.Arguments)
		}
	})
}

// TestRunRedactResponse is ADR-004 test 6.
func TestRunRedactResponse(t *testing.T) {
	const masked = `{"content":[{"type":"text","text":"[REDACTED:pii]"}]}`
	r := newRig().
		add("mask", StageScanResult, returns(Redact(json.RawMessage(masked), "pii", "masked"))).
		add("next", StageScanResult, func(_ context.Context, cc *CallContext) (Decision, error) {
			if string(cc.Payload()) != masked {
				t.Errorf("next stage sees %s", cc.Payload())
			}
			return Allow(), nil
		})
	out := r.run(t)
	wantVerdict(t, out.Decision, VerdictRedact)
	if string(out.Result) != masked || string(r.cc.Params) != callParams {
		t.Errorf("result = %s, params = %s", out.Result, r.cc.Params)
	}
}

// TestRunInvalidRedactDenies is ADR-004 test 7.
func TestRunInvalidRedactDenies(t *testing.T) {
	bad := map[string]json.RawMessage{
		"empty": {}, "text": json.RawMessage(`x`), "null": json.RawMessage(`null`), "array": json.RawMessage(`[]`),
		"string": json.RawMessage(`"{}"`), "truncated": json.RawMessage(`{"name":"read_file"`),
		"trailing": json.RawMessage(`{"name":"read_file"} {}`), "invalid UTF-8": json.RawMessage("{\"name\":\"read_file\",\"x\":\"\xff\"}"),
	}
	for s := StageAuthenticate; s <= StageScanResult; s++ {
		for _, shadow := range []bool{false, true} {
			if shadow && s == StageAuthenticate {
				continue // any redact is a deny there, see TestShadowEnforcesAuthentication
			}
			check := func(name string, content json.RawMessage) {
				t.Helper()
				r := newRig().add("mask", s, returns(Redact(content, "pii", "masked")))
				if shadow {
					r.shadow()
				}
				out := r.run(t)
				if out.Evaluated.RuleID != ruleInvalidRedact || out.Evaluated.Verdict != VerdictDeny {
					t.Errorf("stage %d, %s: evaluated = %v", s, name, out.Evaluated)
				}
				if !shadow {
					wantDeny(t, out, ruleInvalidRedact)
					wantForwarded(t, r, s == StageScanResult)
				}
			}
			for name, content := range bad {
				check(name, content)
			}
			if s != StagePolicy {
				check("missing", nil)
			}
		}
	}
}

// TestRedactCannotRenameTool: a redaction must not turn one call into another.
func TestRedactCannotRenameTool(t *testing.T) {
	for _, content := range []string{
		`{"name":"delete_file","arguments":{}}`, `{"arguments":{}}`, `{"Name":"read_file"}`, `{"name":null}`, `{"name":1}`,
		`{"name":"read_file","name":"delete_file"}`, `{"name":["read_file"]}`, `[]`,
		`{"name":"read_file","arguments":[]}`, `{"name":"read_file","arguments":null}`,
	} {
		r := newRig().add("mask", StageScanArguments, returns(Redact(json.RawMessage(content), "pii", "masked")))
		out := r.run(t)
		wantDeny(t, out, ruleInvalidRedact)
		wantForwarded(t, r, false)
		if string(r.cc.Params) != callParams {
			t.Errorf("params changed to %s", r.cc.Params)
		}
	}
	// An empty tool name must not match a missing one.
	r := newRig().add("mask", StageScanArguments, returns(Redact(json.RawMessage(`{"name":null}`), "pii", "masked")))
	r.cc.Tool = ""
	wantDeny(t, r.run(t), ruleInvalidRedact)
}

func TestRedactContentIsCopied(t *testing.T) {
	const masked = `{"content":[{"text":"[REDACTED:x]"}]}`
	request, response := []byte(maskedParams), []byte(masked)
	spoil := func(b []byte) handleFunc {
		return func(context.Context, *CallContext) (Decision, error) {
			for i := range b {
				b[i] = 'x'
			}
			return Allow(), nil
		}
	}
	r := newRig().
		add("mask", StagePolicy, returns(Redact(request, "pii", "masked"))).
		add("spoil", StageScanArguments, spoil(request)).
		add("mask6", StageScanResult, returns(Redact(response, "pii", "masked"))).
		add("spoil6", StageScanResult, spoil(response))
	r.forward = func(_ context.Context, cc *CallContext) (json.RawMessage, error) {
		if string(cc.Params) != maskedParams {
			t.Errorf("forwarded %s", cc.Params)
		}
		return json.RawMessage(callResult), nil
	}
	if out := r.run(t); string(out.Result) != masked {
		t.Errorf("result = %s", out.Result)
	}
}

// scanner is a stand-in for the detectors of T-11: it finds one secret, whose
// configured action it applies, raised to redact by the obligation.
func scanner(action Verdict, seen *[]bool) handleFunc {
	return func(_ context.Context, cc *CallContext) (Decision, error) {
		*seen = append(*seen, cc.RedactFindings())
		if action == VerdictDeny {
			return Deny("secrets.key", "secret found"), nil
		}
		if cc.RedactFindings() {
			masked := maskedParams
			if cc.Direction == DirectionResponse {
				masked = `{"content":[]}`
			}
			return Redact(json.RawMessage(masked), "secrets.key", "masked"), nil
		}
		return Allow(), nil
	}
}

// TestPolicyRedactIsObligation is ADR-004 test 21.
func TestPolicyRedactIsObligation(t *testing.T) {
	policy := returns(RedactFindings("policy.mask", "mask findings"))
	t.Run("logged finding is redacted", func(t *testing.T) {
		var seen []bool
		r := newRig().add("policy", StagePolicy, policy).
			add("policy2", StagePolicy, func(_ context.Context, cc *CallContext) (Decision, error) {
				if string(cc.Params) != callParams {
					t.Errorf("payload changed at stage 3: %s", cc.Params)
				}
				return Allow(), nil
			}).
			add("args", StageScanArguments, scanner(VerdictAllow, &seen)).
			add("result", StageScanResult, scanner(VerdictAllow, &seen))
		r.forward = func(_ context.Context, cc *CallContext) (json.RawMessage, error) {
			if string(cc.Params) != maskedParams {
				t.Errorf("forwarded %s", cc.Params)
			}
			return json.RawMessage(callResult), nil
		}
		out := r.run(t)
		wantVerdict(t, out.Decision, VerdictRedact)
		if out.Decision.RuleID != "policy.mask" || string(out.Result) != `{"content":[]}` || fmt.Sprint(seen) != "[true true]" {
			t.Errorf("decision = %v, result = %s, obligation = %v", out.Decision, out.Result, seen)
		}
	})
	t.Run("deny still denies", func(t *testing.T) {
		var seen []bool
		r := newRig().add("policy", StagePolicy, policy).add("args", StageScanArguments, scanner(VerdictDeny, &seen))
		wantDeny(t, r.run(t), "secrets.key")
	})
	t.Run("no finding", func(t *testing.T) {
		r := newRig().add("policy", StagePolicy, policy)
		out := r.run(t)
		wantVerdict(t, out.Decision, VerdictRedact)
		if string(out.Result) != callResult || string(r.cc.Params) != callParams {
			t.Error("payload changed")
		}
	})
	t.Run("shadow sets no obligation", func(t *testing.T) {
		var seen []bool
		r := newRig().shadow().add("policy", StagePolicy, policy).add("args", StageScanArguments, scanner(VerdictAllow, &seen))
		out := r.run(t)
		wantVerdict(t, out.Decision, VerdictAllow)
		wantVerdict(t, out.Evaluated, VerdictRedact)
		if seen[0] || !out.Shadow {
			t.Errorf("obligation = %v, shadow = %t", seen, out.Shadow)
		}
	})
}
