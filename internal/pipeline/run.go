// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
	"unicode/utf8"
)

// kept holds the pipeline's own copy of the CallContext fields that no stage
// may change. They are listed one by one on purpose: Credentials must never be
// in here, because writing them back would undo clearing them after stage 1.
type kept struct {
	traceID, requestID       string
	received                 time.Time
	method                   string
	notification             bool
	protocolVersion          string
	connection, boundSession string
	server, tool             string
	params, arguments        json.RawMessage
	result                   json.RawMessage
	direction                Direction
	detections               []Detection
	timings                  []StageTiming
	upstream                 time.Duration
	session                  string
	identity                 Identity // valid after stage 1
	redactFindings           bool
}

// run is the state of one call.
type run struct {
	p    *Pipeline
	ctx  context.Context // never nil
	cc   *CallContext
	keep kept

	authDone  bool // stage 1 is over: credentials are gone, the identity is fixed
	enforced  merged
	evaluated merged // without shadow mode and without fail-open
	approver  string // who approved; empty until stage 5 resolved an approval

	upstreamErr *UpstreamError
	forwarded   bool // the Forwarder was called
	failOpen    bool // fail-open let an error through
	broken      bool // the clock panicked
}

func internalError() Decision { return Deny(ruleInternalError, "internal error") }

// Run processes one call end to end: request chain, forward, response chain,
// recorders. It never panics, also with a nil context, a panicking clock or a
// panicking log handler: the outcome is a deny before anything runs. It runs
// the recorders exactly once. Only a Pipeline that New did not build has none;
// it denies every call.
func (p *Pipeline) Run(ctx context.Context, cc *CallContext, fwd Forwarder) (out *Outcome) {
	out = &Outcome{
		Decision:  Decision{Verdict: VerdictDeny, RuleID: ruleInternalError, Reason: "internal error"},
		Evaluated: Decision{Verdict: VerdictDeny, RuleID: ruleInternalError, Reason: "internal error"},
	}
	valid := ctx != nil && cc != nil
	if cc == nil {
		cc = &CallContext{}
	}
	if p == nil || !p.built {
		cc.Credentials.Clear()
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}

	r := newRun(p, ctx, cc)
	if !valid {
		r.override(internalError())
	} else if c := guarded(func() { r.decide(fwd) }); c.hit {
		r.override(internalError())
		r.logPanic("pipeline", c)
	}
	r.endAuth() // also when decide ended before or in stage 1
	r.restore()

	if c := guarded(r.record); c.hit {
		r.logPanic("pipeline", c)
		return out
	}
	*out = r.outcome()
	return out
}

// newRun resets every field that belongs to a stage or to the pipeline, so a
// prefilled Identity or ApprovedBy never survives, and keeps a copy of the rest.
func newRun(p *Pipeline, ctx context.Context, cc *CallContext) *run {
	cc.Identity = Identity{}
	cc.ToolHash = ""
	cc.Rate = RateInfo{}
	cc.SessionFlags = nil
	cc.Risk = nil
	r := &run{
		p: p, ctx: ctx, cc: cc,
		enforced:  merged{best: Allow()},
		evaluated: merged{best: Allow()},
		keep: kept{
			traceID:         cc.TraceID,
			requestID:       cc.RequestID,
			received:        cc.Received,
			method:          cc.Method,
			notification:    cc.Notification,
			protocolVersion: cc.ProtocolVersion,
			connection:      cc.Connection,
			boundSession:    cc.BoundSession,
			server:          cc.Server,
			tool:            cc.Tool,
			params:          cc.Params,
			arguments:       cc.Arguments,
			direction:       DirectionRequest,
			timings:         make([]StageTiming, 0, len(p.auth)+len(p.request)+len(p.response)+len(p.recorders)),
		},
	}
	r.restore()
	return r
}

// restore writes the kept fields back. It runs after every call into code that
// had the CallContext.
func (r *run) restore() {
	cc, k := r.cc, &r.keep
	cc.TraceID = k.traceID
	cc.RequestID = k.requestID
	cc.Received = k.received
	cc.Method = k.method
	cc.Notification = k.notification
	cc.ProtocolVersion = k.protocolVersion
	cc.Connection = k.connection
	cc.BoundSession = k.boundSession
	cc.Server = k.server
	cc.Tool = k.tool
	cc.Params = k.params
	cc.Arguments = k.arguments
	cc.Result = k.result
	cc.Direction = k.direction
	// Without spare capacity, an append by a stage cannot write into our array.
	cc.Detections = slices.Clip(k.detections)
	cc.Timings = slices.Clip(k.timings)
	cc.Upstream = k.upstream
	cc.Session = k.session
	cc.ApprovedBy = r.approver
	// A stage can overwrite the whole struct, unexported fields included.
	cc.redactFindings = k.redactFindings
	cc.verdict = r.enforced.decision().Verdict
	if r.authDone {
		cc.Identity = k.identity
		cc.Credentials.Clear()
	}
}

// endAuth fixes the identity and removes the credentials. No copy of them
// exists.
func (r *run) endAuth() {
	if r.authDone {
		return
	}
	r.authDone = true
	r.keep.identity = r.cc.Identity
	r.cc.Credentials.Clear()
}

// deny merges a decision of the pipeline itself. It is enforced in every mode.
func (r *run) deny(ruleID, reason string) {
	d := Deny(ruleID, reason)
	r.enforced.add(d)
	r.evaluated.add(d)
}

// override replaces both decisions.
func (r *run) override(d Decision) {
	r.enforced = merged{best: d}
	r.evaluated = merged{best: d}
}

// enforces reports whether decisions of the stage are enforced. Shadow mode
// never covers authentication.
func (r *run) enforces(s Stage) bool {
	return r.p.opts.Mode != ModeShadow || s == StageAuthenticate
}

// result merges the decision of a stage.
func (r *run) result(s Stage, d Decision) {
	r.evaluated.add(d)
	if r.enforces(s) {
		r.enforced.add(d)
	}
}

// stopped reports whether the call is over.
func (r *run) stopped() bool { return r.broken || r.enforced.denied() }

// cancelled denies the call when its context is over. This is checked before
// anything a stage returned, so a cancelled stage is never a stage error and
// never reaches fail-open.
func (r *run) cancelled() bool {
	err := r.ctx.Err()
	if err == nil {
		return false
	}
	reason := "request cancelled"
	if errors.Is(err, context.DeadlineExceeded) {
		reason = "request timed out"
	}
	r.deny(ruleCancelled, reason)
	return true
}

// decide runs everything up to the final decision.
func (r *run) decide(fwd Forwarder) {
	if isNil(fwd) {
		r.override(internalError())
		return
	}
	r.failOpenActive() // logs the end of fail-open even when no stage fails
	if r.cancelled() {
		return
	}

	r.chain(r.p.auth)
	r.endAuth()
	if r.stopped() {
		return
	}
	if r.keep.identity.Agent == "" {
		r.deny(ruleNoIdentity, "no authenticated agent")
		return
	}
	r.keep.session = SessionKey(r.keep.identity, r.keep.connection)
	r.restore()
	if r.keep.boundSession != "" && r.keep.boundSession != r.keep.session {
		r.deny(ruleSessionMismatch, "the session belongs to another identity")
		return
	}
	rt, refusal, ok := findRoute(r.keep.method, r.keep.notification)
	if !ok {
		r.deny(refusal.RuleID, refusal.Reason)
		return
	}

	if rt.request {
		r.chain(r.p.request)
	}
	if r.stopped() {
		return
	}
	if r.enforced.pending {
		r.deny(ruleApprovalUnavailable, "this call needs an approval and none was given")
		return
	}

	r.forward(fwd)
	if rt.response {
		r.chain(r.p.response)
	}
}

// chain runs interceptors until the call is over.
func (r *run) chain(entries []interceptorEntry) {
	for i := range entries {
		if r.stopped() {
			return
		}
		r.intercept(&entries[i])
	}
}

// intercept runs one interceptor. The first match of the switch wins.
func (r *run) intercept(e *interceptorEntry) {
	start := r.now()
	if r.broken {
		return
	}
	if e.stage == StageForward {
		r.cc.ApprovedBy = "" // only this Handle can name an approver
	}
	var d Decision
	var err error
	c := guarded(func() { d, err = e.impl.Handle(r.ctx, r.cc) })
	approver := r.cc.ApprovedBy
	took := r.since(start)
	r.restore()
	r.keep.detections = append(r.keep.detections, d.Detections...)

	if c.hit {
		r.logPanic(e.name, c)
	}
	letThrough := false
	switch {
	case r.cancelled():
	case c.hit:
		r.result(e.stage, stagePanic(e))
	case err != nil:
		letThrough = r.stageError(e, err)
	default:
		r.decision(e, d, approver)
	}
	r.keep.timings = append(r.keep.timings, StageTiming{Name: e.name, Stage: e.stage, Duration: took, FailOpen: letThrough})
	r.restore()
}

func stagePanic(e *interceptorEntry) Decision {
	return Deny(ruleInternalError, "internal error in "+e.name)
}

// stageError handles an error of a stage and reports whether fail-open let it
// through. Only the text of a marked error is logged: any other error can hold
// call content.
func (r *run) stageError(e *interceptorEntry, err error) bool {
	marked := false
	if c := guarded(func() { marked = eligible(err) }); c.hit {
		r.logPanic(e.name, c)
		r.result(e.stage, stagePanic(e))
		return false
	}
	if !marked {
		r.log(slog.LevelError, "stage failed", func() []slog.Attr {
			return []slog.Attr{slog.Int("stage", int(e.stage)), slog.String("name", e.name), slog.String("error_type", fmt.Sprintf("%T", err))}
		})
		r.result(e.stage, Deny(ruleStageError, e.name+" failed"))
		return false
	}

	// Shadow mode forwards anyway, so there fail-open lets nothing through.
	open := e.stage != StageAuthenticate && e.stage != StageForward && r.enforces(e.stage) && r.failOpenActive()
	level, msg := slog.LevelError, "stage unavailable"
	if open {
		level, msg = slog.LevelWarn, "stage unavailable, the call continues because fail-open is enabled"
	}
	r.log(level, msg, func() []slog.Attr {
		return []slog.Attr{slog.Int("stage", int(e.stage)), slog.String("name", e.name), slog.String("error", cut(err.Error(), maxLoggedErrorBytes))}
	})
	d := Deny(ruleStageError, e.name+" unavailable")
	if open {
		r.failOpen = true
		r.evaluated.add(d)
		return true
	}
	r.result(e.stage, d)
	return false
}

// decision checks a stage's decision and merges it. approver is what the stage
// left in ApprovedBy.
func (r *run) decision(e *interceptorEntry, d Decision, approver string) {
	enforced := r.enforces(e.stage)
	// Authentication is enforced in shadow mode, but nothing else is: a verdict
	// that asks for a later action is then a deny.
	strictAuth := e.stage == StageAuthenticate && r.p.opts.Mode == ModeShadow
	d.Detections = slices.Clone(d.Detections)

	switch d.Verdict {
	case VerdictAllow, VerdictDeny:
	case VerdictRequireApproval:
		if e.stage == StageScanResult || strictAuth { // a result cannot be held
			d.Verdict = VerdictDeny
		}
	case VerdictRedact:
		switch {
		case strictAuth:
			d.Verdict = VerdictDeny
		case e.stage == StagePolicy && d.Content == nil:
			if enforced {
				r.keep.redactFindings = true
			}
		case !r.redact(e.stage, d.Content, enforced):
			d = Decision{Verdict: VerdictDeny, RuleID: ruleInvalidRedact, Reason: "invalid redaction by " + e.name, Detections: d.Detections}
		}
	default:
		d = Decision{Verdict: VerdictDeny, RuleID: ruleInvalidDecision, Reason: "invalid decision by " + e.name, Detections: d.Detections}
	}
	d.Content = nil
	if d.Verdict == VerdictDeny {
		if d.RuleID == "" {
			d.RuleID = e.name
		}
		if d.Reason == "" {
			d.Reason = "denied by " + e.name
		}
	}

	if e.stage == StageForward && enforced {
		switch {
		case d.Verdict == VerdictAllow && approver != "" && r.enforced.pending:
			r.enforced.pending, r.evaluated.pending = false, false
			r.approver = approver
		case d.Verdict == VerdictRequireApproval:
			r.approver = ""
		}
	}
	r.result(e.stage, d)
}

// redact checks a replacement payload and, when apply is true, installs a copy
// of it. It reports whether the payload is valid: a JSON object that, for
// tools/call, names the same tool.
func (r *run) redact(s Stage, content json.RawMessage, apply bool) bool {
	if !validObject(content) {
		return false
	}
	// The stage could change its slice after it returned.
	content = bytes.Clone(content)
	if s.Direction() == DirectionResponse {
		if apply {
			r.keep.result = content
		}
		return true
	}
	var arguments json.RawMessage
	if r.keep.method == methodToolsCall {
		var members map[string]json.RawMessage
		var name *string
		if json.Unmarshal(content, &members) != nil || json.Unmarshal(members["name"], &name) != nil || name == nil || *name != r.keep.tool {
			return false
		}
		if a, ok := members["arguments"]; ok {
			if !validObject(a) {
				return false
			}
			arguments = a
		}
	}
	if apply {
		r.keep.params, r.keep.arguments = content, arguments
	}
	return true
}

// validObject reports whether b is a JSON object in valid UTF-8. It is weaker
// than the check in internal/proxy/jsonrpc, which this package cannot import:
// duplicate keys and unpaired surrogates are caught when the message is encoded.
func validObject(b []byte) bool {
	t := bytes.TrimLeft(b, " \t\r\n")
	return len(t) > 0 && t[0] == '{' && utf8.Valid(b) && json.Valid(b)
}

// forward checks that the call can be audited and then sends it. The two stay
// in one function, so that a later change cannot separate them.
func (r *run) forward(fwd Forwarder) {
	for i := range r.p.recorders {
		e := &r.p.recorders[i]
		if e.primary == nil {
			break // primary recorders come first
		}
		var err error
		c := guarded(func() { err = e.primary.Ready(r.ctx) })
		r.restore()
		if c.hit || err != nil {
			r.recorderFailed(e, c, err)
			r.deny(ruleAuditUnavailable, "audit log unavailable")
			return
		}
	}
	if r.cancelled() {
		return
	}
	start := r.now()
	if r.broken {
		return
	}

	r.forwarded = true
	var raw json.RawMessage
	var err error
	c := guarded(func() { raw, err = fwd.Forward(r.ctx, r.cc) })
	r.keep.upstream = r.since(start)
	r.keep.direction = DirectionResponse
	r.restore()

	if c.hit {
		r.logPanic("forwarder", c)
	}
	switch {
	case r.cancelled():
	case c.hit:
		r.deny(ruleInternalError, "internal error in forwarder")
	case err != nil:
		r.upstreamFailed(err)
	case r.keep.notification:
		// No result, whatever the Forwarder returned.
	case !validObject(raw):
		r.upstreamFailed(&UpstreamError{Err: ErrInvalidResult})
	default:
		r.keep.result = raw
	}
	r.restore()
}

// upstreamFailed denies the call with a fixed reason. The server's text is
// neither logged nor returned.
func (r *run) upstreamFailed(err error) {
	ue := UpstreamError{Err: err}
	var found *UpstreamError
	if errors.As(err, &found) && found != nil {
		ue = *found
	}
	r.upstreamErr = &ue

	ruleID, reason := ruleUpstreamError, "the MCP server returned an error"
	switch {
	case errors.Is(ue.Err, ErrInvalidResult):
		ruleID, reason = ruleUpstreamInvalidResult, "the MCP server returned an invalid result"
	case errors.Is(ue.Err, ErrEraMismatch):
		ruleID, reason = ruleUpstreamEraMismatch, "the MCP server uses another protocol era"
	case errors.Is(ue.Err, ErrEraUnknown):
		ruleID, reason = ruleUpstreamEraUnknown, "the MCP server has not answered the version check yet"
	case ue.Code == 0:
		ruleID, reason = ruleUpstreamUnavailable, "MCP server unavailable"
	}
	r.deny(ruleID, reason)
	r.log(slog.LevelWarn, "upstream error", func() []slog.Attr {
		return []slog.Attr{slog.String("server", r.keep.server), slog.String("rule", ruleID), slog.Int("code", ue.Code), slog.Int("message_bytes", len(ue.Message))}
	})
}

// record runs every recorder once. Run calls it in one place, after decide has
// ended.
func (r *run) record() {
	ctx, cancel := r.recordContext()
	defer cancel()
	for i := range r.p.recorders {
		e := &r.p.recorders[i]
		start := r.now()
		r.restore() // the clock can have changed the verdict
		out := r.outcome()
		var err error
		c := guarded(func() { err = e.impl.Record(ctx, r.cc, out) })
		took := r.since(start)
		if err == nil {
			err = ctx.Err() // it did not finish in time
		}
		r.restore()
		if c.hit || err != nil {
			r.recorderFailed(e, c, err)
			r.override(Deny(ruleAuditUnavailable, "audit log unavailable"))
		}
		r.keep.timings = append(r.keep.timings, StageTiming{Name: e.name, Stage: StageRecord, Duration: took})
		r.restore()
	}
}

// recordContext returns the context of the recorders. The end of the call does
// not cancel an audit write.
func (r *run) recordContext() (ctx context.Context, cancel context.CancelFunc) {
	timeout := r.p.opts.RecordTimeout
	if c := guarded(func() { ctx, cancel = context.WithTimeout(context.WithoutCancel(r.ctx), timeout) }); c.hit {
		r.logPanic("record context", c)
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
	}
	return ctx, cancel
}

// recorderFailed logs a failed Ready or Record. When the call was already
// forwarded, this line is what remains of it.
func (r *run) recorderFailed(e *recorderEntry, c crash, err error) {
	if c.hit {
		r.logPanic(e.name, c)
	}
	r.log(slog.LevelError, "recorder failed, call denied", func() []slog.Attr {
		return []slog.Attr{slog.String("recorder", e.name), slog.String("error_type", fmt.Sprintf("%T", err)), slog.Bool("forwarded", r.forwarded)}
	})
}

// outcome returns the decision as it stands. The upstream error is copied, so a
// recorder cannot change the answer to the client through the pointer.
func (r *run) outcome() Outcome {
	o := Outcome{
		Decision:  r.enforced.decision(),
		Evaluated: r.evaluated.decision(),
		FailOpen:  r.failOpen,
	}
	if r.broken {
		o.Decision, o.Evaluated = internalError(), internalError()
	}
	o.Shadow = r.p.opts.Mode == ModeShadow && o.Decision.Verdict != o.Evaluated.Verdict
	if o.Allowed() {
		o.Result = r.keep.result
	}
	if r.upstreamErr != nil {
		ue := *r.upstreamErr
		if ue.Reply != nil {
			reply := *ue.Reply
			ue.Reply = &reply
		}
		o.UpstreamErr = &ue
	}
	return o
}
