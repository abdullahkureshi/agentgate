// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"errors"
)

// Direction is the half of the call a stage runs in.
type Direction uint8

// Directions.
const (
	DirectionRequest  Direction = iota + 1 // agent -> gateway -> MCP server (stages 1-5)
	DirectionResponse                      // MCP server -> gateway -> agent (stages 6-7)
)

// Stage is a position in the spec's evaluation order.
type Stage uint8

// Stages.
const (
	StageAuthenticate  Stage = 1 // request
	StageVerifyPin     Stage = 2 // request
	StagePolicy        Stage = 3 // request
	StageScanArguments Stage = 4 // request
	StageForward       Stage = 5 // request: approval hold; forwarding itself is done by the Forwarder
	StageScanResult    Stage = 6 // response
	StageRecord        Stage = 7 // response; Recorders only
)

// Direction reports which chain the stage belongs to.
func (s Stage) Direction() Direction {
	if s >= StageScanResult {
		return DirectionResponse
	}
	return DirectionRequest
}

// ErrUnavailable says that a dependency is unavailable. Fail-open covers an
// error only when Handle returns ErrUnavailable itself or a value made by
// Unavailable. A wrapper around either of them (fmt.Errorf("x: %w", ...)) does
// not count, and neither does an error that combines several errors anywhere
// (errors.Join, or fmt.Errorf with more than one %w), because one of them could
// be about the call's content. Put context inside:
//
//	return pipeline.Decision{}, pipeline.Unavailable(fmt.Errorf("pii sidecar: %w", err))
var ErrUnavailable = errors.New("dependency unavailable")

// Unavailable marks err as an unavailable dependency. The result has a single
// Unwrap() error, which returns err, and matches ErrUnavailable with
// errors.Is. A nil err returns ErrUnavailable. Use it only for an outage, never
// for an error about the call's content. The text of err is logged, so it must
// not hold credentials (a URL with user info, a token).
func Unavailable(err error) error {
	if err == nil {
		return ErrUnavailable
	}
	return &unavailableError{err: err}
}

type unavailableError struct{ err error }

func (e *unavailableError) Error() string        { return "dependency unavailable: " + e.err.Error() }
func (e *unavailableError) Unwrap() error        { return e.err }
func (e *unavailableError) Is(target error) bool { return target == ErrUnavailable }

// Interceptor is one check in stages 1 to 6. Implementations must be safe for
// concurrent use by many calls and must respect ctx cancellation. The package
// comment says how to write one.
//
// Handle returns a non-nil error only when a dependency it needs is
// unavailable: a sidecar, Redis or the approval channel is unreachable or
// timed out, or the policy bundle, rule pack or pin file is not loaded. Such
// errors are made with Unavailable. Anything caused by the call's own content or
// by policy logic is a Decision, never an error: a Rego evaluation or conflict
// error, an undefined or unknown policy decision, a payload the normaliser or a
// detector cannot process, a schema mismatch and an oversized value are
// returned as Deny with a rule ID (for example "policy.eval_error",
// "detect.unprocessable").
type Interceptor interface {
	Name() string // stable, used in metrics, audit and error messages
	Stage() Stage // 1-6
	Handle(ctx context.Context, cc *CallContext) (Decision, error)
}

// Recorder is a stage-7 observer. Recorders run exactly once per call, after
// the decision is final, including for denied, panicked and upstream-failed
// calls. They receive the Outcome by value and cannot change it, except that
// an error, a panic or a timeout of a recorder turns the call into a deny.
// Asynchronous exporters must buffer and never return an error for a full
// or failed export.
type Recorder interface {
	Name() string
	Record(ctx context.Context, cc *CallContext, out Outcome) error
}

// PrimaryRecorder is a Recorder whose write is required for every call: the
// primary audit sink (ADR-003). Primary recorders run before all other
// recorders, and the pipeline calls Ready before forwarding. Ready runs for
// every call: it reports the sink's last known health and must not write or do
// anything that can block for long. Looking up the path of a local file is
// allowed.
type PrimaryRecorder interface {
	Recorder
	Ready(ctx context.Context) error
}
