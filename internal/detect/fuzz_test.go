// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// FuzzScanner gives any payload to both scanners, for every method and action.
func FuzzScanner(f *testing.F) {
	for _, doc := range documents {
		payload, _ := fill(doc, attack, 1)
		f.Add([]byte(payload), uint8(0), uint8(1))
	}
	for i, s := range []string{
		textResult(attack), textResult(attack[:32], attack[33:]), textResult(farApart...), textResult(nested(attack, 2)), textResult(percent(attack, 2)),
		textResult("x" + tags(attack)), `{"content":[{"data":"QUJD","type":"image"}]}`, `{"a":"\ud83d\ude00\u0000\n"}`, `[]`, `"x"`, ``,
	} {
		f.Add([]byte(s), uint8(i), uint8(i))
	}
	methods := []string{mcp.MethodToolsCall, mcp.MethodToolsList, mcp.MethodInitialize, mcp.MethodServerDiscover, "other"}
	byAction := map[config.Action][]pipeline.Interceptor{}
	for _, action := range []config.Action{"allow", "redact", "deny"} {
		byAction[action] = scanners(f, action, 0.6)
	}
	f.Fuzz(func(t *testing.T, payload []byte, method, stage uint8) {
		before := bytes.Clone(payload)
		verdicts := map[config.Action]pipeline.Decision{}
		for action, stages := range byAction {
			cc := &pipeline.CallContext{Method: methods[int(method)%len(methods)], Params: payload, Direction: pipeline.DirectionRequest}
			if stage%2 == 1 {
				cc.Params, cc.Result, cc.Direction = nil, payload, pipeline.DirectionResponse
			}
			d, err := stages[stage%2].Handle(context.Background(), cc)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(payload, before) {
				t.Fatal("the payload was changed")
			}
			if len(d.Detections) > maxDetections {
				t.Errorf("%d detections", len(d.Detections))
			}
			for _, found := range d.Detections {
				if p := found.Span.Pointer; found.Span.End > len(payload) || (p != "" && p[0] != '/') || strings.ContainsAny(p, " \n\"") {
					t.Errorf("span = %+v", found.Span)
				}
			}
			switch d.Verdict {
			case pipeline.VerdictAllow, pipeline.VerdictDeny:
			case pipeline.VerdictRedact:
				if jsonrpc.Valid(d.Content, 0) != nil || !bytes.Contains(d.Content, []byte("[REDACTED:")) {
					t.Errorf("content = %s", d.Content)
				}
				again := *cc
				if stage%2 == 1 {
					again.Result = d.Content
				} else {
					again.Params = d.Content
				}
				if second, err := stages[stage%2].Handle(context.Background(), &again); err != nil || second.Verdict != pipeline.VerdictAllow {
					t.Errorf("the masked payload gets %v (%v): %s", second, err, d.Content)
				}
			default:
				t.Errorf("decision = %v", d)
			}
			verdicts[action] = d
		}
		// The action does not decide what is found.
		found, failed := verdicts["deny"], strings.HasPrefix(verdicts["deny"].RuleID, "detect.")
		if allow := verdicts["allow"]; len(allow.Detections) != len(found.Detections) || (allow.Verdict == pipeline.VerdictDeny) != failed {
			t.Errorf("allow %v, deny %v", allow, found)
		}
		if (verdicts["redact"].Verdict == pipeline.VerdictAllow) != (found.Verdict == pipeline.VerdictAllow) {
			t.Errorf("redact %v, deny %v", verdicts["redact"], found)
		}
		if valid := json.Valid(payload); !valid && len(payload) > 0 && !failed {
			t.Errorf("invalid JSON passed: %v", found)
		}
	})
}
