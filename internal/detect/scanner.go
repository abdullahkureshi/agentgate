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
	ruleTooLarge      = "detect.too_large"
	ruleUnprocessable = "detect.unprocessable"
	ruleProtected     = "detect.protected_member"
)

const (
	detectorName = "signature"
	labelPrefix  = "prompt_injection."
	riskLabel    = "injection_score"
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
	}
	e.pool.New = func() any { return &scan{engine: e, matcher: pack.NewScanner()} }
	logger.Info("prompt injection detection is on", "pack", pack.Name(), "pack_version", pack.Version(),
		"threshold", cfg.Threshold, "action", string(cfg.Action))
	return []pipeline.Interceptor{
		&scanner{engine: e, name: "detect.arguments", stage: pipeline.StageScanArguments},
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
// over.
func (s *scanner) Handle(ctx context.Context, cc *pipeline.CallContext) (pipeline.Decision, error) {
	payload, sub := []byte(cc.Payload()), s.subject(cc.Method)
	if len(payload) == 0 && !sub.result { // tools/list without params
		cc.AddRisk(riskLabel, 0)
		return pipeline.Allow(), nil
	}
	run := s.engine.pool.Get().(*scan)
	defer func() {
		run.release()
		s.engine.pool.Put(run)
	}()
	err := run.payload(ctx, payload, sub)
	cc.AddRisk(riskLabel, float64(run.score)/100)
	switch {
	case err == nil:
		return run.decide(cc.RedactFindings()), nil
	case ctx.Err() != nil:
		return pipeline.Decision{}, ctx.Err()
	case errors.Is(err, errTooLarge), errors.Is(err, normalise.ErrTooLarge), errors.Is(err, signature.ErrTooLarge):
		return pipeline.Deny(ruleTooLarge, sub.text+" cannot be scanned: too large or encoded too often"), nil
	default:
		return pipeline.Deny(ruleUnprocessable, sub.text+" cannot be scanned: not valid text or base64"), nil
	}
}

// decide turns the findings into a decision.
func (s *scan) decide(redactFindings bool) pipeline.Decision {
	if len(s.findings) == 0 || s.score < s.engine.threshold {
		return pipeline.Decision{Verdict: pipeline.VerdictAllow, Detections: s.detections(pipeline.VerdictAllow)}
	}
	action := s.engine.action
	if action == pipeline.VerdictAllow && redactFindings {
		action = pipeline.VerdictRedact
	}
	rule := s.strongest().rule.ID
	reason := "prompt injection pattern in " + s.sub.text + " (rule " + rule + ")"
	switch action {
	case pipeline.VerdictAllow:
		return pipeline.Decision{Verdict: pipeline.VerdictAllow, Detections: s.detections(pipeline.VerdictAllow)}
	case pipeline.VerdictRedact:
		content, ruleID, problem := s.redacted()
		if ruleID == "" {
			return pipeline.Redact(content, rule, reason, s.detections(pipeline.VerdictRedact)...)
		}
		rule, reason = ruleID, reason+" "+problem
	}
	d := pipeline.Deny(rule, reason)
	d.Detections = s.detections(pipeline.VerdictDeny)
	return d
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
