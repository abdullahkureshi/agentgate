// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// act is what a stage does in a random call.
type act string

const (
	actAllow       act = "allow"
	actDeny        act = "deny"
	actZero        act = "zero"
	actUnknown     act = "unknown verdict"
	actApproval    act = "require approval"
	actRedact      act = "redact"
	actBadRedact   act = "invalid redact"
	actObligation  act = "redact findings"
	actError       act = "error"
	actUnavailable act = "unavailable"
	actJoined      act = "joined error"
	actPanic       act = "panic"
	actCancel      act = "cancel, then allow"
	actCancelError act = "cancel, then unavailable"
)

var stageActs = []act{
	actAllow, actDeny, actZero, actUnknown, actApproval, actRedact, actBadRedact, actObligation,
	actError, actUnavailable, actJoined, actPanic, actCancel, actCancelError,
	// More often, because they let a call go on.
	actApproval, actRedact, actRedact, actObligation, actUnavailable, actUnavailable, actUnavailable,
}

var stepActs = []act{actError, actUnavailable, actPanic, actCancel}

// randomStages are the interceptors of every random pipeline, in run order.
var randomStages = []struct {
	name string
	at   Stage
}{
	{"auth1", 1}, {"auth2", 1}, {"pin1", 2}, {"pin2", 2}, {"policy1", 3}, {"policy2", 3},
	{"args1", 4}, {"args2", 4}, {"hold1", 5}, {"hold2", 5}, {"result1", 6}, {"result2", 6},
}

// scenario is one random call: what everything around the pipeline does, and
// what happened. It travels in the context, so many calls share a pipeline.
type scenario struct {
	seed         int64
	method       string
	notification bool
	otherSession bool
	acts         map[string]act  // by stage name, and "ready", "forward", "audit", "telemetry"
	approver     map[string]bool // stages that write ApprovedBy
	spoils       map[string]bool // stages that write every field

	cancel context.CancelFunc
	events []string
	faults []string
	sent   string
}

type scenarioKey struct{}

func scenarioOf(ctx context.Context) *scenario { return ctx.Value(scenarioKey{}).(*scenario) }

func (s *scenario) fault(format string, args ...any) {
	s.faults = append(s.faults, fmt.Sprintf(format, args...))
}

var aliceID = Identity{User: "alice@example.com", Agent: "claude-code"}

func contentBy(name string) string {
	return `{"name":"read_file","arguments":{"by":"` + name + `"}}`
}

func newScenario(seed int64) *scenario {
	rng := rand.New(rand.NewSource(seed))
	s := &scenario{seed: seed, method: methodToolsCall, acts: map[string]act{}, approver: map[string]bool{}, spoils: map[string]bool{}}
	for _, st := range randomStages {
		s.acts[st.name] = actAllow
		s.approver[st.name] = rng.Intn(3) == 0
		s.spoils[st.name] = rng.Intn(3) == 0
	}
	for range rng.Intn(4) {
		s.acts[randomStages[rng.Intn(len(randomStages))].name] = stageActs[rng.Intn(len(stageActs))]
	}
	for _, name := range []string{"ready", "forward", "audit", "telemetry"} {
		s.acts[name] = actAllow
		s.spoils[name] = rng.Intn(3) == 0
		if rng.Intn(20) == 0 {
			s.acts[name] = stepActs[rng.Intn(len(stepActs))]
		}
	}
	if rng.Intn(4) == 0 {
		methods := []string{methodToolsList, methodInitialize, methodDiscover, methodPing, methodInitialized, methodCancelled, methodToolsCall, "resources/read", ""}
		s.method = methods[rng.Intn(len(methods))]
		s.notification = rng.Intn(2) == 0
	}
	s.otherSession = rng.Intn(20) == 0
	return s
}

// randomStage does what the scenario of the call says.
type randomStage struct {
	t    *testing.T
	name string
	at   Stage
}

func (r randomStage) Name() string { return r.name }
func (r randomStage) Stage() Stage { return r.at }
func (r randomStage) Handle(ctx context.Context, cc *CallContext) (Decision, error) {
	s := scenarioOf(ctx)
	s.events = append(s.events, r.name)
	if r.at != StageAuthenticate {
		s.look(r.name, cc)
	}
	if s.spoils[r.name] {
		spoil(r.t, cc)
	}
	if r.at == StageAuthenticate {
		cc.Identity = aliceID
	}
	cc.ApprovedBy = ""
	if s.approver[r.name] {
		cc.ApprovedBy = r.name
	}
	switch s.acts[r.name] {
	case actDeny:
		return Deny("rule."+r.name, "no"), nil
	case actZero:
		return Decision{}, nil
	case actUnknown:
		return Decision{Verdict: 200}, nil
	case actApproval:
		return RequireApproval("rule."+r.name, "ask"), nil
	case actRedact:
		return Redact(json.RawMessage(contentBy(r.name)), "rule."+r.name, "masked"), nil
	case actBadRedact:
		return Redact(json.RawMessage(`["x"]`), "rule."+r.name, "masked"), nil
	case actObligation:
		return RedactFindings("rule."+r.name, "mask"), nil
	case actError:
		return Allow(), errors.New("x")
	case actUnavailable:
		return Allow(), Unavailable(errors.New("x"))
	case actJoined:
		return Allow(), Unavailable(errors.Join(errors.New("x"), ErrUnavailable))
	case actPanic:
		panic("x")
	case actCancel:
		s.cancel()
	case actCancelError:
		s.cancel()
		return Decision{}, Unavailable(ctx.Err())
	}
	return Allow(), nil
}

// look checks what must hold wherever foreign code gets the context.
func (s *scenario) look(where string, cc *CallContext) {
	if !cc.Credentials.Empty() {
		s.fault("%s sees credentials", where)
	}
	if cc.Identity.User != aliceID.User || cc.Identity.Agent != aliceID.Agent {
		s.fault("%s sees identity %q", where, cc.Identity.User)
	}
	if cc.Method != s.method || cc.Notification != s.notification || cc.Tool != "read_file" {
		s.fault("%s sees another call: %v", where, cc)
	}
}

// step runs Ready, Forward or Record.
func (s *scenario) step(t *testing.T, name string, cc *CallContext) error {
	s.events = append(s.events, name)
	if s.spoils[name] && cc != nil {
		spoil(t, cc)
	}
	switch s.acts[name] {
	case actError:
		return errors.New("x")
	case actUnavailable:
		return ErrUnavailable
	case actPanic:
		panic("x")
	case actCancel:
		s.cancel()
	}
	return nil
}

type randomRecorder struct {
	t    *testing.T
	name string
}

func (r randomRecorder) Name() string { return r.name }
func (r randomRecorder) Record(ctx context.Context, cc *CallContext, out Outcome) error {
	s := scenarioOf(ctx)
	if !cc.Credentials.Empty() {
		s.fault("%s sees credentials", r.name)
	}
	if ctx.Err() != nil {
		s.fault("%s gets a context that is over", r.name)
	}
	if out.Result != nil && !out.Allowed() {
		s.fault("%s sees a blocked result", r.name)
	}
	if cc.Verdict() != out.Decision.Verdict {
		s.fault("%s sees verdict %v, outcome %v", r.name, cc.Verdict(), out)
	}
	return s.step(r.t, r.name, cc)
}

type randomAudit struct{ randomRecorder }

func (r randomAudit) Ready(ctx context.Context) error { return scenarioOf(ctx).step(r.t, "ready", nil) }

// expected is what the rules of ADR-004 give for a scenario.
type expected struct {
	events            []string
	forwarded         bool
	allowed, failOpen bool
	params, result    string
	approver          string
	verdict           Verdict // of the enforced decision
	evaluated         Verdict
}

// predict follows ADR-004 without looking at the code of Run: it walks the
// configured stages and applies "Semantics of Run", steps 1 to 15.
func predict(s *scenario, mode Mode, open bool) expected {
	e := expected{params: callParams, result: callResult, verdict: VerdictAllow, evaluated: VerdictAllow}
	denied, pending := false, false
	raise := func(to Verdict) {
		if to.severity() > e.evaluated.severity() {
			e.evaluated = to
		}
	}
	deny := func() { denied = true; raise(VerdictDeny) }

	run := func(from, to Stage) {
		for _, st := range randomStages {
			if st.at < from || st.at > to || denied {
				continue
			}
			e.events = append(e.events, st.name)
			enforced := mode == ModeEnforce || st.at == StageAuthenticate
			a := s.acts[st.name]
			if a == actCancel || a == actCancelError {
				deny()
				continue
			}
			if mode == ModeShadow && st.at == StageAuthenticate && a != actAllow {
				a = actDeny
			}
			if a == actApproval && st.at == StageScanResult || a == actObligation && st.at != StagePolicy {
				a = actDeny
			}
			switch a {
			case actAllow:
				if st.at == StageForward && enforced && pending && s.approver[st.name] {
					pending, e.approver = false, st.name
				}
			case actRedact, actObligation:
				if enforced {
					e.verdict = VerdictRedact
					if a == actRedact && st.at == StageScanResult {
						e.result = contentBy(st.name)
					} else if a == actRedact {
						e.params = contentBy(st.name)
					}
				}
				raise(VerdictRedact)
			case actApproval:
				if enforced {
					pending, e.approver = true, ""
				} else {
					raise(VerdictRequireApproval)
				}
			case actUnavailable:
				if enforced && open && st.at != StageAuthenticate && st.at != StageForward {
					e.failOpen = true
					raise(VerdictDeny)
					continue
				}
				fallthrough
			default:
				raise(VerdictDeny)
				denied = denied || enforced
			}
		}
	}

	finish := func() expected {
		e.events = append(e.events, "audit", "telemetry")
		for _, name := range []string{"audit", "telemetry"} {
			if a := s.acts[name]; a == actError || a == actUnavailable || a == actPanic {
				denied, e.evaluated = true, VerdictDeny
			}
		}
		e.allowed = !denied
		if denied {
			e.verdict = VerdictDeny
		}
		if denied || s.notification {
			e.result = ""
		}
		return e
	}

	run(StageAuthenticate, StageAuthenticate)
	if denied {
		return finish()
	}
	kinds := map[string]string{ // ADR-005, rule 8
		methodToolsCall: "all", methodToolsList: "all", methodInitialize: "result", methodDiscover: "result", methodPing: "none",
	}
	if s.notification {
		kinds = map[string]string{methodInitialized: "none", methodCancelled: "none"}
	}
	kind := kinds[s.method]
	if s.otherSession || kind == "" {
		deny()
		return finish()
	}
	if kind == "all" {
		run(StageVerifyPin, StageForward)
	}
	if pending && !denied {
		deny()
	}
	if denied {
		return finish()
	}
	e.events = append(e.events, "ready")
	if s.acts["ready"] != actAllow {
		deny()
		return finish()
	}
	e.events, e.forwarded = append(e.events, "forward"), true
	if s.acts["forward"] != actAllow {
		deny()
		return finish()
	}
	if kind != "none" {
		run(StageScanResult, StageScanResult)
	}
	return finish()
}

// TestRandomCalls runs random calls concurrently on shared pipelines and
// compares each with predict. Run it with -race.
func TestRandomCalls(t *testing.T) {
	calls := 12_000
	if testing.Short() {
		calls = 3_000
	}
	type variant struct {
		mode Mode
		fo   FailOpen
		open bool
		p    *Pipeline
	}
	var variants []variant
	for _, mode := range []Mode{ModeEnforce, ModeShadow} {
		for _, v := range []variant{
			{}, {fo: FailOpen{Enabled: true, Reason: "x", Until: testStart.Add(time.Hour)}, open: true},
			{fo: FailOpen{Enabled: true, Reason: "x", Until: testStart}},
		} {
			var ics []Interceptor
			for _, st := range randomStages {
				ics = append(ics, randomStage{t, st.name, st.at})
			}
			// New must sort them; the order within a stage is kept.
			slices.SortStableFunc(ics, func(a, b Interceptor) int { return int(b.Stage()) - int(a.Stage()) })
			p, err := New(Options{
				Mode: mode, FailOpen: v.fo, RecordTimeout: time.Minute,
				Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return testStart },
			}, ics, []Recorder{randomRecorder{t, "telemetry"}, randomAudit{randomRecorder{t, "audit"}}})
			if err != nil {
				t.Fatal(err)
			}
			variants = append(variants, variant{mode, v.fo, v.open, p})
		}
	}

	var mu sync.Mutex
	seen := map[string]int{}
	seeds := make(chan int64)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for seed := range seeds {
				v := variants[int(seed)%len(variants)]
				got := checkRandomCall(t, newScenario(seed), v.p, v.mode, v.open)
				mu.Lock()
				for _, k := range got {
					seen[k]++
				}
				mu.Unlock()
			}
		})
	}
	for seed := range int64(calls) {
		seeds <- seed
		if t.Failed() {
			break
		}
	}
	close(seeds)
	wg.Wait()
	// The test proves little when one kind of call is rare.
	for _, k := range []string{"allow", "redact", "deny", "deny after forwarding", "fail-open", "approved", "shadow"} {
		if seen[k] < calls/200 && !t.Failed() {
			t.Errorf("only %d calls of kind %q: %v", seen[k], k, seen)
		}
	}
	t.Logf("calls by kind: %v", seen)
}

func checkRandomCall(t *testing.T, s *scenario, p *Pipeline, mode Mode, open bool) (kinds []string) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), scenarioKey{}, s))
	defer cancel()
	s.cancel = cancel
	cc := newCall()
	cc.Method, cc.Notification = s.method, s.notification
	cc.BoundSession = SessionKey(aliceID, cc.Connection)
	if s.otherSession {
		cc.BoundSession = SessionKey(Identity{User: "bob@example.com", Agent: "claude-code"}, cc.Connection)
	}
	out := p.Run(ctx, cc, ForwarderFunc(func(_ context.Context, cc *CallContext) (json.RawMessage, error) {
		s.look("forwarder", cc)
		s.sent = string(cc.Params)
		var view struct{ Arguments json.RawMessage }
		if err := json.Unmarshal(cc.Params, &view); s.method == methodToolsCall && (err != nil || string(view.Arguments) != string(cc.Arguments)) {
			s.fault("arguments %s are not those of %s", cc.Arguments, cc.Params)
		}
		if err := s.step(t, "forward", cc); err != nil {
			return json.RawMessage(callResult), err
		}
		return json.RawMessage(callResult), nil
	}))

	want := predict(s, mode, open)
	if out == nil {
		t.Errorf("seed %d: nil outcome", s.seed)
		return nil
	}
	if !cc.Credentials.Empty() {
		s.fault("credentials left after Run")
	}
	if !slices.Equal(s.events, want.events) {
		s.fault("events\n     %v\nwant %v", s.events, want.events)
	}
	if out.Allowed() != want.allowed || out.Decision.Verdict != want.verdict {
		s.fault("decision %v, want %v", out.Decision, want.verdict)
	}
	if out.Evaluated.Verdict != want.evaluated {
		s.fault("evaluated %v, want %v", out.Evaluated, want.evaluated)
	}
	if out.FailOpen != want.failOpen {
		s.fault("FailOpen = %t", out.FailOpen)
	}
	if string(out.Result) != want.result || (out.Result != nil) != (want.result != "") {
		s.fault("result %s, want %s", out.Result, want.result)
	}
	if want.forwarded && s.sent != want.params {
		s.fault("sent %s, want %s", s.sent, want.params)
	}
	if cc.ApprovedBy != want.approver {
		s.fault("approver %q, want %q", cc.ApprovedBy, want.approver)
	}
	if out.Decision.Verdict == VerdictDeny && (out.Decision.RuleID == "" || out.Decision.Reason == "") {
		s.fault("deny without a rule or a reason: %v", out.Decision)
	}
	if len(s.faults) > 0 {
		t.Errorf("seed %d, mode %d, fail-open %t, %s notification=%t, acts %v, approvers %v:\n%s",
			s.seed, mode, open, s.method, s.notification, s.acts, s.approver, strings.Join(s.faults, "\n"))
	}

	kinds = append(kinds, out.Decision.Verdict.String())
	if !want.allowed && want.forwarded {
		kinds = append(kinds, "deny after forwarding")
	}
	if out.FailOpen {
		kinds = append(kinds, "fail-open")
	}
	if cc.ApprovedBy != "" {
		kinds = append(kinds, "approved")
	}
	if out.Shadow {
		kinds = append(kinds, "shadow")
	}
	return kinds
}
