// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"encoding/json"
	"testing"
)

func TestVerdict(t *testing.T) {
	order := []Verdict{VerdictAllow, VerdictRedact, VerdictRequireApproval, VerdictDeny}
	names := []string{"allow", "redact", "require_approval", "deny"}
	for i, v := range order {
		if v.String() != names[i] {
			t.Errorf("String = %q, want %q", v, names[i])
		}
		if i > 0 && v.severity() <= order[i-1].severity() {
			t.Errorf("%v is not more severe than %v", v, order[i-1])
		}
	}
	for _, v := range []Verdict{VerdictUnspecified, 5, 255} {
		if v.String() != "unspecified" || v.severity() != VerdictDeny.severity() {
			t.Errorf("verdict %d = %v, severity %d", uint8(v), v, v.severity())
		}
	}
	var d Decision
	if d.Verdict != VerdictUnspecified {
		t.Error("the zero decision has a verdict")
	}
}

func TestConstructors(t *testing.T) {
	content := json.RawMessage(`{}`)
	if d := Redact(content, "r", "why", Detection{Label: "a"}, Detection{Label: "b"}); d.Verdict != VerdictRedact ||
		string(d.Content) != "{}" || d.RuleID != "r" || d.Reason != "why" || len(d.Detections) != 2 {
		t.Errorf("Redact = %v", d)
	}
	if d := RedactFindings("r", "why"); d.Verdict != VerdictRedact || d.Content != nil {
		t.Errorf("RedactFindings = %v", d)
	}
	if d := RequireApproval("r", "why"); d.Verdict != VerdictRequireApproval || d.RuleID != "r" {
		t.Errorf("RequireApproval = %v", d)
	}
}

// TestOutcomeAllowed is ADR-004 test 28.
func TestOutcomeAllowed(t *testing.T) {
	for v, want := range map[Verdict]bool{
		VerdictUnspecified: false, VerdictAllow: true, VerdictRedact: true,
		VerdictRequireApproval: false, VerdictDeny: false, Verdict(99): false,
	} {
		if got := (Outcome{Decision: Decision{Verdict: v}}).Allowed(); got != want {
			t.Errorf("Allowed with %v = %t", v, got)
		}
	}
	if (Outcome{}).Allowed() {
		t.Error("the zero outcome is allowed")
	}
	if (Outcome{Evaluated: Allow()}).Allowed() {
		t.Error("Evaluated counts")
	}
}

func TestMergeKeepsFirstOfEqualSeverity(t *testing.T) {
	m := merged{best: Allow()}
	m.add(Decision{Verdict: VerdictRedact, RuleID: "first"})
	m.add(Decision{Verdict: VerdictRedact, RuleID: "second"})
	m.add(RequireApproval("a1", ""))
	m.add(RequireApproval("a2", ""))
	if m.decision().RuleID != "a1" || m.best.RuleID != "first" {
		t.Errorf("merged = %v / %v", m.decision(), m.best)
	}
	m.add(Deny("d1", ""))
	m.add(Deny("d2", ""))
	if m.decision().RuleID != "d1" {
		t.Errorf("merged = %v", m.decision())
	}
}
