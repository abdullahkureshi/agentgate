// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Rule IDs of the pipeline's own decisions.
const (
	ruleInternalError          = "gateway.internal_error"
	ruleStageError             = "gateway.stage_error"
	ruleInvalidDecision        = "gateway.invalid_decision"
	ruleInvalidRedact          = "gateway.invalid_redact"
	ruleCancelled              = "gateway.cancelled"
	ruleNoIdentity             = "gateway.no_identity"
	ruleSessionMismatch        = "gateway.session_mismatch"
	ruleMethodNotAllowed       = "gateway.method_not_allowed"
	ruleNotificationNotAllowed = "gateway.notification_not_allowed"
	ruleApprovalUnavailable    = "approval.unavailable"
	ruleAuditUnavailable       = "audit.unavailable"
	ruleUpstreamUnavailable    = "upstream.unavailable"
	ruleUpstreamError          = "upstream.error"
	ruleUpstreamInvalidResult  = "upstream.invalid_result"
	ruleUpstreamEraMismatch    = "upstream.era_mismatch"
	ruleUpstreamEraUnknown     = "upstream.era_unknown"
)

// Mode is the enforcement mode from gateway.yaml. The zero value is enforce.
type Mode uint8

// Modes.
const (
	ModeEnforce Mode = iota
	ModeShadow
)

// FailOpen is the ADR-003 emergency switch; the zero value is off.
type FailOpen struct {
	Enabled bool
	Reason  string
	Until   time.Time
}

// defaultRecordTimeout is the limit for all recorders of one call together.
const defaultRecordTimeout = 2 * time.Second

// Options configures a Pipeline. The zero value is valid: fail-closed and
// enforcing.
type Options struct {
	Mode          Mode
	FailOpen      FailOpen
	RecordTimeout time.Duration    // per-call limit for all recorders together; 0 means 2 s, negative is an error
	Logger        *slog.Logger     // nil means slog.Default()
	Now           func() time.Time // nil means time.Now; tests inject a fake clock
}

// Pipeline is immutable after New and safe for concurrent use. The zero value
// denies every call.
type Pipeline struct {
	built     bool
	opts      Options
	auth      []interceptorEntry // stage 1
	request   []interceptorEntry // stages 2-5, sorted by stage, stable within a stage
	response  []interceptorEntry // stage 6
	recorders []recorderEntry    // stage 7: primary recorders first, each group in registration order

	expiryLogged atomic.Bool // the end of fail-open was logged
}

// interceptorEntry holds the name and stage as they were in New, so that a
// stage cannot move later.
type interceptorEntry struct {
	impl  Interceptor
	name  string
	stage Stage
}

type recorderEntry struct {
	impl    Recorder
	name    string
	primary PrimaryRecorder // nil for other recorders
}

// validName is the form of a component name. Names go into error messages and
// metrics.
var validName = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)

// New sorts interceptors by stage (registration order within a stage), puts
// primary recorders first, and rejects invalid wiring: a nil entry, a malformed
// or duplicate name, a stage outside 1-6, no stage-1 interceptor, no
// PrimaryRecorder, or invalid options. The error holds every problem.
func New(opts Options, interceptors []Interceptor, recorders []Recorder) (*Pipeline, error) {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf("pipeline: "+format, args...)) }

	if opts.Mode != ModeEnforce && opts.Mode != ModeShadow {
		fail("unknown mode %d", opts.Mode)
	}
	if opts.RecordTimeout < 0 {
		fail("record timeout must not be negative")
	}
	if opts.FailOpen.Enabled {
		if strings.TrimSpace(opts.FailOpen.Reason) == "" {
			fail("fail-open needs a reason")
		}
		if opts.FailOpen.Until.IsZero() {
			fail("fail-open needs an end time")
		}
	}
	if opts.RecordTimeout == 0 {
		opts.RecordTimeout = defaultRecordTimeout
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	seen := make(map[string]bool)
	checkName := func(kind, name string) {
		switch {
		case !validName.MatchString(name):
			fail("%s has an invalid name %q", kind, name)
		case seen[name]:
			fail("duplicate name %q", name)
		}
		seen[name] = true
	}

	p := &Pipeline{built: true, opts: opts}
	for i, ic := range interceptors {
		if isNil(ic) {
			fail("interceptor %d is nil", i)
			continue
		}
		e := interceptorEntry{impl: ic, name: ic.Name(), stage: ic.Stage()}
		checkName("interceptor", e.name)
		switch {
		case e.stage == StageAuthenticate:
			p.auth = append(p.auth, e)
		case e.stage >= StageVerifyPin && e.stage <= StageForward:
			p.request = append(p.request, e)
		case e.stage == StageScanResult:
			p.response = append(p.response, e)
		default:
			fail("interceptor %q has stage %d, want 1 to 6", e.name, e.stage)
		}
	}
	slices.SortStableFunc(p.request, func(a, b interceptorEntry) int { return cmp.Compare(a.stage, b.stage) })
	if len(p.auth) == 0 {
		fail("no stage-1 interceptor: every call must be authenticated")
	}

	var others []recorderEntry
	for i, rec := range recorders {
		if isNil(rec) {
			fail("recorder %d is nil", i)
			continue
		}
		e := recorderEntry{impl: rec, name: rec.Name()}
		checkName("recorder", e.name)
		if pr, ok := rec.(PrimaryRecorder); ok {
			e.primary = pr
			p.recorders = append(p.recorders, e)
		} else {
			others = append(others, e)
		}
	}
	if len(p.recorders) == 0 {
		fail("no primary recorder: every call must be audited")
	}
	p.recorders = append(p.recorders, others...)

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if opts.FailOpen.Enabled {
		safely(func() {
			opts.Logger.LogAttrs(context.Background(), slog.LevelWarn, "fail-open is enabled: calls continue when a dependency is unavailable",
				slog.String("reason", opts.FailOpen.Reason), slog.Time("until", opts.FailOpen.Until))
		})
	}
	return p, nil
}

// isNil reports whether v is nil or an interface that holds a nil value.
func isNil(v any) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Pointer, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return rv.IsNil()
	default:
		return false
	}
}
