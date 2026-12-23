// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// TestEveryEndIsRecorded ends a call in each way that TestEveryCallIsRecorded
// does not cover: cancellation at each point, refusals of the pipeline itself,
// the response chain, and calls without a context, a forwarder or a call.
func TestEveryEndIsRecorded(t *testing.T) {
	var cancel context.CancelFunc // of the call that runs
	stages := append(testStages(),
		stage{"late", pipeline.StagePolicy, func(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
			switch cc.Tool {
			case "cancel_policy":
				cancel()
				return pipeline.Decision{}, ctx.Err()
			case "bad_redact":
				return pipeline.Redact(json.RawMessage(`[`+fakeKey), "r", "mask"), nil
			}
			return pipeline.Allow(), nil
		}},
		stage{"scan", pipeline.StageScanResult, func(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
			switch cc.Tool {
			case "result_deny":
				d := pipeline.Deny("result.injection", "the result holds instructions")
				d.Detections = []pipeline.Detection{{Detector: "signature", RuleID: "inj", Label: "prompt_injection", Score: 1, Action: pipeline.VerdictDeny}}
				return d, nil
			case "result_redact":
				return pipeline.Redact(json.RawMessage(`{"content":[]}`), "result.secret", "mask"), nil
			case "result_panic":
				panic(fakeKey)
			}
			return pipeline.Allow(), nil
		}})
	fwd := pipeline.ForwarderFunc(func(ctx context.Context, cc *pipeline.CallContext) (json.RawMessage, error) {
		switch cc.Tool {
		case "cancel_forward":
			cancel()
			return nil, ctx.Err()
		case "invalid_result":
			return json.RawMessage(`"` + fakeKey), nil
		}
		return json.RawMessage(`{"content":[{"type":"text","text":"` + fakeKey + `"}]}`), nil
	})
	call := func(tool string, change func(cc *pipeline.CallContext)) func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
		return func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
			cc := testCall(tool)
			cc.Credentials = pipeline.Credentials{APIKey: fakeKey, BearerToken: fakeKey}
			cc.Params = json.RawMessage(`{"name":"` + tool + `","arguments":{"k":"` + fakeKey + `"}}`)
			if change != nil {
				change(cc)
			}
			var ctx context.Context
			ctx, cancel = context.WithCancel(context.Background())
			return ctx, cc, fwd
		}
	}
	for _, tt := range []struct {
		name string
		call func() (context.Context, *pipeline.CallContext, pipeline.Forwarder)
		want string // outcome, decision and rule
	}{
		{"cancelled in a stage", call("cancel_policy", nil), "deny deny gateway.cancelled"},
		{"cancelled while forwarding", call("cancel_forward", nil), "deny deny gateway.cancelled"},
		{"cancelled before", func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
			ctx, cc, f := call("read", nil)()
			cancel()
			return ctx, cc, f
		}, "deny deny gateway.cancelled"},
		{"timed out", func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
			_, cc, f := call("read", nil)()
			cancel()
			var ctx context.Context
			ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			return ctx, cc, f
		}, "deny deny gateway.cancelled"},
		{"invalid redaction", call("bad_redact", nil), "deny deny gateway.invalid_redact"},
		{"invalid result", call("invalid_result", nil), "upstream_error deny upstream.invalid_result"},
		{"result denied", call("result_deny", nil), "deny deny result.injection"},
		{"result redacted", call("result_redact", nil), "allow redact result.secret"},
		{"panic after forwarding", call("result_panic", nil), "deny deny gateway.internal_error"},
		{"session of another", call("read", func(cc *pipeline.CallContext) { cc.BoundSession = "s-other" }), "deny deny gateway.session_mismatch"},
		{"unknown method", call("", func(cc *pipeline.CallContext) { cc.Method = "evil/method" }), "deny deny gateway.method_not_allowed"},
		{"list", call("", func(cc *pipeline.CallContext) { cc.Method = "tools/list" }), "allow allow "},
		{"notification", call("", func(cc *pipeline.CallContext) {
			cc.Method, cc.Notification, cc.RequestID = "notifications/cancelled", true, ""
		}), "allow allow "},
		{"no forwarder", func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
			ctx, cc, _ := call("read", nil)()
			return ctx, cc, nil
		}, "deny deny gateway.internal_error"},
		{"no context", func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
			_, cc, f := call("read", nil)()
			return nil, cc, f
		}, "deny deny gateway.internal_error"},
		{"no call", func() (context.Context, *pipeline.CallContext, pipeline.Forwarder) {
			ctx, _, f := call("read", nil)()
			return ctx, nil, f
		}, "deny deny gateway.internal_error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var log, gatewayLog bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&gatewayLog, nil))
			rec, err := NewStdout(&log, Options{Logger: logger})
			if err != nil {
				t.Fatal(err)
			}
			p, err := pipeline.New(pipeline.Options{Logger: logger}, stages, []pipeline.Recorder{rec})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cc, f := tt.call()
			p.Run(ctx, cc, f)
			cancel()
			wantCalls(t, log.String(), 1, 1)
			m := decode(t, callLines(log.String())[0])
			if got := fmt.Sprintf("%s %s %s", m["outcome"], m["decision"], m["rule"]); got != tt.want {
				t.Errorf("event = %s, want %s", got, tt.want)
			}
			if strings.Contains(log.String()+gatewayLog.String(), fakeKey) {
				t.Errorf("a secret is in the log:\n%s%s", log.String(), gatewayLog.String())
			}
		})
	}
}

// TestShadowDenyThatFails: in shadow mode a call that enforce mode would have
// denied keeps that decision in its event, also when the MCP server fails or the
// client gives up. Both decisions are then a deny.
func TestShadowDenyThatFails(t *testing.T) {
	for name, want := range map[string]string{"error": "upstream.error", "down": "upstream.unavailable", "cancel": "gateway.cancelled"} {
		for _, mode := range []pipeline.Mode{pipeline.ModeShadow, pipeline.ModeEnforce} {
			ctx, cancel := context.WithCancel(context.Background())
			fwd := pipeline.ForwarderFunc(func(ctx context.Context, _ *pipeline.CallContext) (json.RawMessage, error) {
				switch name {
				case "error":
					return nil, &pipeline.UpstreamError{Code: -32602}
				case "cancel":
					cancel()
					return nil, ctx.Err()
				}
				return nil, errors.New("connection refused")
			})
			var buf bytes.Buffer
			newTestPipeline(t, pipeline.Options{Mode: mode}, newTestRecorder(t, &buf)).Run(ctx, testCall("deny"), fwd)
			cancel()
			wantCalls(t, buf.String(), 1, 1)
			m := decode(t, callLines(buf.String())[0])
			if mode == pipeline.ModeEnforce {
				if m["rule"] != "tools.deny" || m["evaluated"] != nil {
					t.Errorf("%s, enforce: rule %v, evaluated %v", name, m["rule"], m["evaluated"])
				}
				continue
			}
			evaluated, _ := m["evaluated"].(map[string]any)
			if m["rule"] != want || evaluated["decision"] != "deny" || evaluated["rule"] != "tools.deny" {
				t.Errorf("%s, shadow: rule %v, evaluated %v", name, m["rule"], evaluated)
			}
		}
	}
}

// TestHostileCall sends strings of a hostile client through a real pipeline.
// Each call has one event, on one ASCII line, that belongs to it.
func TestHostileCall(t *testing.T) {
	forged := testLog(t, 1)[0]
	hostile := []string{
		"\n" + forged + "\n", "\r" + forged + "\r", "\x00", "\xff\xfe\xed\xa0\x80", "\ufeff", "\u2028\u2029\u0085\v\f", "\x1b]0;x\x07",
		`"},"decision":"allow","x":{"a":"`, `\`, `\"`, strings.Repeat("A", 1<<20), strings.Repeat("\n", 1<<20), strings.Repeat("\xf0\x9f\x98\x80", 1<<18),
	}
	auth := stage{"auth", pipeline.StageAuthenticate, func(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
		cc.Identity = pipeline.Identity{User: cc.Tool, Agent: cc.Tool}
		return pipeline.Allow(), nil
	}}
	policy := stage{"policy", pipeline.StagePolicy, func(_ context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
		return pipeline.Deny(cc.Tool, cc.Tool), nil
	}}
	var buf bytes.Buffer
	p, err := pipeline.New(pipeline.Options{Logger: quiet()}, []pipeline.Interceptor{auth, policy}, []pipeline.Recorder{newTestRecorder(t, &buf)})
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range hostile {
		cc := testCall(s)
		cc.TraceID, cc.RequestID, cc.ProtocolVersion = fmt.Sprint(i), s, s
		p.Run(context.Background(), cc, testForwarder)
	}
	wantCalls(t, buf.String(), uint64(len(hostile)), 1)
	for i, line := range callLines(buf.String()) {
		if n := strings.IndexFunc(line, func(r rune) bool { return r < 0x20 || r > 0x7e }); n >= 0 {
			t.Errorf("line %d has the byte %#x", i+1, line[n])
		}
		if len(line) > 20_000 {
			t.Errorf("line %d has %d bytes", i+1, len(line))
		}
		m := decode(t, line)
		if m["trace_id"] != fmt.Sprint(i) || m["decision"] != "deny" || m["target"].(map[string]any)["server"] != "github" {
			t.Errorf("line %d = %v", i+1, m)
		}
		tool := m["target"].(map[string]any)["tool"].(string)
		if want := strings.ToValidUTF8(hostile[i], "\ufffd"); len(hostile[i]) <= 128 && i != 3 && tool != want {
			t.Errorf("tool = %q, want %q", tool, want)
		}
	}
}

// slowSink takes the bytes of an event in small steps, so that two writes at
// the same time would mix.
type slowSink struct{ buf bytes.Buffer }

func (s *slowSink) Write(p []byte) (int, error) {
	for i := range p {
		s.buf.WriteByte(p[i])
		if i%200 == 0 {
			time.Sleep(time.Microsecond)
		}
	}
	return len(p), nil
}

// TestOrder: the calls of one client are in the log in the order in which they
// were made, without a gap, while other clients call at the same time.
func TestOrder(t *testing.T) {
	const clients, calls = 16, 50
	sink := &slowSink{}
	p := newTestPipeline(t, pipeline.Options{RecordTimeout: time.Minute}, newTestRecorder(t, sink))
	var wg sync.WaitGroup
	for c := range clients {
		wg.Go(func() {
			for i := range calls {
				cc := testCall("read")
				cc.TraceID, cc.RequestID = fmt.Sprint(c), fmt.Sprint(i)
				if out := p.Run(context.Background(), cc, testForwarder); !out.Allowed() {
					t.Errorf("client %d, call %d: %v", c, i, out.Decision)
				}
			}
		})
	}
	wg.Wait()
	wantCalls(t, sink.buf.String(), clients*calls, 1)
	next := make(map[any]int)
	for i, line := range callLines(sink.buf.String()) {
		m := decode(t, line)
		if m["seq"] != float64(i+2) || m["request_id"] != fmt.Sprint(next[m["trace_id"]]) {
			t.Fatalf("line %d: seq %v, client %v, request %v, want request %d", i+2, m["seq"], m["trace_id"], m["request_id"], next[m["trace_id"]])
		}
		next[m["trace_id"]]++
	}
}

// TestTwoSinks: with two primary sinks each has every call in its own chain,
// and a failure of one denies the call.
func TestTwoSinks(t *testing.T) {
	first, second := &fakeSink{}, &fakeSink{}
	a, b := newTestRecorder(t, first), newTestRecorder(t, second)
	b.name = "audit.file"
	p, err := pipeline.New(pipeline.Options{Logger: quiet()}, testStages(), []pipeline.Recorder{a, b})
	if err != nil {
		t.Fatal(err)
	}
	run := func() bool { return p.Run(context.Background(), testCall("read"), testForwarder).Allowed() }
	if !run() {
		t.Fatal("denied")
	}
	second.fail(0, errors.New("disk full"))
	for range 2 {
		if run() {
			t.Error("allowed without an event in the second sink")
		}
	}
	second.fail(-1, nil)
	if run() {
		t.Error("allowed before the second sink had an event")
	}
	if !run() {
		t.Error("no recovery after one written event")
	}
	wantCalls(t, first.String(), 5, 1)
	wantCalls(t, second.String(), 3, 1)
}
