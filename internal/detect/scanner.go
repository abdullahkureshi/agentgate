// SPDX-License-Identifier: Apache-2.0

package detect

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/config"
	"github.com/abdullahkureshi/agentgate/internal/detect/normalise"
	"github.com/abdullahkureshi/agentgate/internal/detect/signature"
	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Limits for one payload. normalise and signature have their own.
const (
	maxPayloadBytes = jsonrpc.DefaultMaxMessageBytes
	maxStrings      = 200_000 // values and member names
	maxDetections   = 100     // recorded, not scanned
)

// Rule IDs of calls that are denied because they cannot be checked or masked.
const (
	ruleTimeout       = "detect.timeout"
	ruleTooLarge      = "detect.too_large"
	ruleUnprocessable = "detect.unprocessable"
	ruleProtected     = "detect.protected_member"
)

const (
	argumentScanner = "detect.arguments"
	detectorName    = "signature"
	labelPrefix     = "prompt_injection."
	riskLabel       = "injection_score"
)

var errTooLarge = errors.New("detect: limit exceeded")

// NewScanners returns the interceptors detect.arguments and detect.result for the
// embedded rule pack, or none when the detector is off, which it logs as a
// warning. An error means that the gateway must not start. It is not an outage,
// so fail-open does not cover it.
func NewScanners(cfg config.InjectionDetector, logger *slog.Logger) ([]pipeline.Interceptor, error) {
	return newScanners(signature.Embedded, cfg, logger)
}

func newScanners(load func() (*signature.Pack, error), cfg config.InjectionDetector, logger *slog.Logger) ([]pipeline.Interceptor, error) {
	if !cfg.Enabled {
		logger.Warn("prompt injection detection is off, no call is checked for it")
		return nil, nil
	}
	if !(cfg.Threshold >= 0 && cfg.Threshold <= 1) { // also not a number
		return nil, errors.New("detectors.injection.threshold must be from 0 to 1")
	}
	action, ok := map[config.Action]pipeline.Verdict{
		config.ActionAllow:  pipeline.VerdictAllow,
		config.ActionRedact: pipeline.VerdictRedact,
		config.ActionDeny:   pipeline.VerdictDeny,
	}[cfg.Action]
	if !ok {
		return nil, errors.New("detectors.injection.action must be allow, redact or deny")
	}
	if t := cfg.Timeout(); t < config.MinInjectionTimeout || t > config.MaxInjectionTimeout {
		return nil, fmt.Errorf("detectors.injection.timeout_ms must be from %d to %d", config.MinInjectionTimeout.Milliseconds(), config.MaxInjectionTimeout.Milliseconds())
	}
	pack, err := load()
	if err != nil {
		return nil, fmt.Errorf("prompt injection rules: %w", err)
	}
	e := &engine{
		pack:   pack,
		action: action,
		// Rounded up to whole hundredths, without the error of the
		// multiplication: 0.55*100 is a little more than 55.
		threshold: int(math.Ceil(cfg.Threshold*100 - 1e-6)),
		maxBytes:  maxPayloadBytes,
		strings:   maxStrings,
		timeout:   cfg.Timeout(),
		gate:      newGate(parallelScans()),
	}
	e.pool.New = func() any { return &scan{engine: e, matcher: pack.NewScanner()} }
	logger.Info("prompt injection detection is on", "pack", pack.Name(), "pack_version", pack.Version(),
		"threshold", cfg.Threshold, "action", string(cfg.Action),
		"timeout", cfg.Timeout().String(), "parallel_scans", cap(e.gate.all))
	return []pipeline.Interceptor{
		&scanner{engine: e, name: argumentScanner, stage: pipeline.StageScanArguments},
		&scanner{engine: e, name: "detect.result", stage: pipeline.StageScanResult},
	}, nil
}

// engine is what the two scanners share. It does not change.
type engine struct {
	pack      *signature.Pack
	action    pipeline.Verdict
	threshold int // hundredths
	maxBytes  int // maxPayloadBytes and maxStrings outside tests
	strings   int
	timeout   time.Duration // for all scans of one call, with the time they wait
	gate      gate
	pool      sync.Pool // of *scan
}

// scanner is the interceptor for one direction.
type scanner struct {
	engine *engine
	name   string
	stage  pipeline.Stage
}

// Name implements pipeline.Interceptor.
func (s *scanner) Name() string { return s.name }

// Stage implements pipeline.Interceptor.
func (s *scanner) Stage() pipeline.Stage { return s.stage }

// subject says what kind of payload is scanned.
type subject struct {
	scope   signature.Scope
	text    string // for reasons
	result  bool
	method  string
	decode  func([]byte) error
	content bool // the payload has content blocks
}

func (s *scanner) subject(method string) subject {
	if s.stage == pipeline.StageScanArguments {
		sub := subject{scope: signature.Arguments, text: "the tool arguments", method: method}
		switch method {
		case mcp.MethodToolsCall:
			sub.decode = decoder(mcp.DecodeCallToolParams)
		case mcp.MethodToolsList:
			sub.decode = decoder(mcp.DecodeListToolsParams)
		}
		return sub
	}
	// A method without a case of its own gets the scope with every rule and
	// without a quotation discount.
	sub := subject{scope: signature.Instructions, text: "the server instructions", result: true, method: method}
	switch method {
	case mcp.MethodToolsCall:
		sub.scope, sub.text, sub.content, sub.decode = signature.Result, "the tool result", true, decoder(mcp.DecodeCallToolResult)
	case mcp.MethodToolsList:
		sub.scope, sub.text, sub.decode = signature.Tools, "the tool definitions", decoder(mcp.DecodeListToolsResult)
	case mcp.MethodInitialize:
		sub.decode = decoder(mcp.DecodeInitializeResult)
	case mcp.MethodServerDiscover:
		sub.decode = decoder(mcp.DecodeDiscoverResult)
	}
	return sub
}

func decoder[T any](decode func([]byte) (T, error)) func([]byte) error {
	return func(b []byte) error {
		_, err := decode(b)
		return err
	}
}

// Handle implements pipeline.Interceptor. It returns an error only when ctx is
// over. A scan that takes too long is a deny and no error, so fail-open does not
// cover it: whoever writes the payload could cause it.
func (s *scanner) Handle(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	payload, sub := []byte(cc.Payload()), s.subject(cc.Method)
	if len(payload) == 0 && !sub.result { // tools/list without params
		cc.AddRisk(riskLabel, 0)
		return pipeline.Allow(), nil
	}
	limited, cancel := context.WithTimeout(ctx, s.engine.timeout-s.used(cc))
	defer cancel()
	leave, err := s.engine.gate.enter(limited, len(payload))
	if err == nil {
		defer leave() // also after a panic, which the pipeline catches
		var d pipeline.Decision
		if d, err = s.check(limited, cc, payload, sub); err == nil {
			return d, nil
		}
	}
	if ctx.Err() != nil {
		return pipeline.Decision{}, ctx.Err()
	}
	return pipeline.Deny(ruleTimeout, sub.text+" could not be scanned in time"), nil
}

// used returns how long the scan of the arguments of this call took, with the time
// it waited. The scan of the result gets what is left.
func (s *scanner) used(cc *pipeline.CallContext) time.Duration {
	var d time.Duration
	if s.stage == pipeline.StageScanResult {
		for _, t := range cc.Timings {
			if t.Stage == pipeline.StageScanArguments && t.Name == argumentScanner {
				d += t.Duration
			}
		}
	}
	return d
}

// check scans the payload. It returns an error only when ctx is over.
func (s *scanner) check(ctx context.Context, cc *pipeline.CallContext, payload []byte, sub subject) (pipeline.Decision, error) {
	run := s.engine.get()
	err := run.payload(ctx, payload, sub)
	cc.AddRisk(riskLabel, float64(run.score)/100)
	var d pipeline.Decision
	if err == nil {
		d, err = run.decide(ctx, cc.RedactFindings())
	}
	s.engine.put(run)
	if err == nil {
		return d, nil
	}
	if ctx.Err() != nil {
		return pipeline.Decision{}, ctx.Err()
	}
	rule, problem := failure(err), "not valid text or base64"
	switch {
	case len(payload) > s.engine.maxBytes:
		problem = fmt.Sprintf("larger than the limit of %d MiB for scans", maxPayloadBytes>>20)
	case rule == ruleTooLarge:
		problem = "too much text in it or encoded too often"
	}
	return pipeline.Deny(rule, sub.text+" cannot be scanned: "+problem), nil
}

func (e *engine) get() *scan { return e.pool.Get().(*scan) }

// put keeps s for the next call. It is not deferred: a scan that ended in a panic,
// which the pipeline catches, can be in any state and is dropped.
func (e *engine) put(s *scan) {
	s.release()
	e.pool.Put(s)
}

// failure returns the rule for a payload that could not be scanned.
func failure(err error) string {
	if errors.Is(err, errTooLarge) || errors.Is(err, normalise.ErrTooLarge) || errors.Is(err, signature.ErrTooLarge) {
		return ruleTooLarge
	}
	return ruleUnprocessable
}

// attack reports whether the payload reached the threshold.
func (s *scan) attack() bool { return len(s.findings) > 0 && s.score >= s.engine.threshold }

// decide turns the findings into a decision. It returns an error only when ctx is
// over.
func (s *scan) decide(ctx context.Context, redactFindings bool) (pipeline.Decision, error) {
	if !s.attack() {
		return pipeline.Decision{Verdict: pipeline.VerdictAllow, Detections: s.detections(pipeline.VerdictAllow)}, nil
	}
	action := s.engine.action
	if action == pipeline.VerdictAllow && redactFindings {
		action = pipeline.VerdictRedact
	}
	rule := s.strongest().rule.ID
	reason := "prompt injection pattern in " + s.sub.text + " (rule " + rule + ")"
	switch action {
	case pipeline.VerdictAllow:
		return pipeline.Decision{Verdict: pipeline.VerdictAllow, Detections: s.detections(pipeline.VerdictAllow)}, nil
	case pipeline.VerdictRedact:
		content, more, ruleID, err := s.masked(ctx)
		if err != nil {
			return pipeline.Decision{}, err
		}
		if ruleID == "" {
			return pipeline.Redact(content, rule, reason, join(s.detections(pipeline.VerdictRedact), more)...), nil
		}
		rule, reason = ruleID, reason+" that cannot be masked"
	}
	d := pipeline.Deny(rule, reason)
	d.Detections = s.detections(pipeline.VerdictDeny)
	return d, nil
}

// masked returns the payload with its findings masked. A mask can be much shorter
// than the text it replaces and so bring two weak signals together. The result is
// therefore scanned again, and what is found then is masked as well, once. more
// holds those detections. ruleID is not empty when the payload has to be denied.
// An error means that ctx is over.
func (s *scan) masked(ctx context.Context) (content []byte, more []pipeline.Detection, ruleID string, err error) {
	content, ruleID = s.redacted()
	for last := false; ruleID == ""; last = true {
		again := s.engine.get()
		err := again.payload(ctx, content, s.sub)
		switch {
		case ctx.Err() != nil:
			return nil, nil, "", ctx.Err()
		case err != nil:
			ruleID = failure(err)
		case !again.attack():
			s.engine.put(again)
			return content, more, "", nil
		case last:
			ruleID = again.strongest().rule.ID
		default:
			more = again.detections(pipeline.VerdictRedact)
			content, ruleID = again.redacted()
		}
		s.engine.put(again)
	}
	return nil, nil, ruleID, nil
}

// join adds the masked findings of the second scan to those of the first, up to the
// limit. A finding that both have was below the threshold only in the first.
func join(list, more []pipeline.Detection) []pipeline.Detection {
	for _, d := range more {
		i := slices.IndexFunc(list, func(old pipeline.Detection) bool {
			return old.RuleID == d.RuleID && old.Span.Pointer == d.Span.Pointer
		})
		switch {
		case i >= 0 && d.Action != pipeline.VerdictAllow:
			list[i].Action = d.Action
		case i < 0 && len(list) < maxDetections:
			list = append(list, d)
		}
	}
	return list
}

// strongest returns the finding that names the decision.
func (s *scan) strongest() finding {
	return slices.MinFunc(s.findings, func(a, b finding) int {
		return cmp.Or(
			cmp.Compare(b.score, a.score),
			cmp.Compare(b.rule.Score, a.rule.Score),
			cmp.Compare(s.places[a.place].start, s.places[b.place].start),
			cmp.Compare(a.rule.ID, b.rule.ID))
	})
}

// detections returns the record of the findings: the highest scores first when
// there are too many, and otherwise in the order of the payload. action is what
// happened to those that reached the threshold.
func (s *scan) detections(action pipeline.Verdict) []pipeline.Detection {
	fs := s.findings
	if len(fs) > maxDetections {
		slices.SortStableFunc(fs, func(a, b finding) int { return cmp.Compare(b.score, a.score) })
		fs = fs[:maxDetections]
	}
	slices.SortStableFunc(fs, func(a, b finding) int {
		return cmp.Or(cmp.Compare(s.places[a.place].start, s.places[b.place].start), cmp.Compare(a.rule.ID, b.rule.ID))
	})
	out := make([]pipeline.Detection, 0, len(fs))
	for _, f := range fs {
		p := &s.places[f.place]
		d := pipeline.Detection{
			Detector: detectorName,
			RuleID:   f.rule.ID,
			Label:    labelPrefix + string(f.rule.Category),
			Score:    float64(f.value) / 100,
			Span:     pipeline.Span{Pointer: p.pointer, End: p.size},
			Action:   pipeline.VerdictAllow,
		}
		if f.acting {
			d.Action = action
		}
		out = append(out, d)
	}
	return out
}
