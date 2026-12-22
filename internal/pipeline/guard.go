// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"fmt"
	"log/slog"
	"runtime"
	"runtime/debug"
	"time"
)

// crash is a recovered panic.
type crash struct {
	hit   bool
	value any
	stack []byte
}

// guarded runs f and returns the panic that ended it, if any. The deferred
// function only recovers and stores. A log or clock call in there could panic
// again, outside of any guard, and take the process down.
//
// Only a normal return of f counts as success. The value of recover does not
// tell: with GODEBUG=panicnil=1 it is nil after panic(nil).
func guarded(f func()) (c crash) {
	c.hit = true
	defer func() {
		if v := recover(); c.hit {
			c.value, c.stack = v, debug.Stack()
		}
	}()
	f()
	c.hit = false
	return c
}

// safely runs a logging function and drops a panic. A failed log line never
// changes a decision, because the audit event is the record.
func safely(f func()) { _ = guarded(f) }

// maxUnwrap bounds the walk over an error chain.
const maxUnwrap = 32

// eligible reports whether fail-open may cover err: err itself is
// ErrUnavailable or was made by Unavailable, and nothing below it combines
// several errors. It must not use errors.Is or errors.As: both follow joined
// errors, and a foreign Is method can match anything. It calls foreign Unwrap
// methods, so the caller guards it.
func eligible(err error) bool {
	if _, marked := err.(*unavailableError); !marked && err != ErrUnavailable {
		return false
	}
	for range maxUnwrap {
		if _, many := err.(interface{ Unwrap() []error }); many {
			return false
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return true
		}
		if err = u.Unwrap(); err == nil {
			return true
		}
	}
	return false
}

// now reads the clock. When the clock panics, the run is broken: its decision
// is gateway.internal_error and the clock is not called again.
func (r *run) now() time.Time {
	if r.broken {
		return time.Time{}
	}
	var t time.Time
	if c := guarded(func() { t = r.p.opts.Now() }); c.hit {
		r.broken = true
		r.override(internalError())
		r.logPanic("clock", c)
		return time.Time{}
	}
	return t
}

// since returns the time from start to now, 0 when the clock is broken or went
// backwards.
func (r *run) since(start time.Time) time.Duration {
	end := r.now()
	if r.broken {
		return 0
	}
	return max(end.Sub(start), 0)
}

// failOpenActive reports whether fail-open is enabled and has not expired. The
// first call after the end logs that the gateway is fail-closed again.
func (r *run) failOpenActive() bool {
	fo := &r.p.opts.FailOpen
	if !fo.Enabled {
		return false
	}
	now := r.now()
	if r.broken {
		return false
	}
	if now.Before(fo.Until) {
		return true
	}
	if r.p.expiryLogged.CompareAndSwap(false, true) {
		r.log(slog.LevelWarn, "fail-open has expired, the gateway is fail-closed again", func() []slog.Attr {
			return []slog.Attr{slog.Time("until", fo.Until)}
		})
	}
	return false
}

// maxLoggedErrorBytes bounds the text of a marked error in the log.
const maxLoggedErrorBytes = 512

// log writes one line with the call's curated fields. attrs runs inside the
// guard, because it reads foreign errors.
func (r *run) log(level slog.Level, msg string, attrs func() []slog.Attr) {
	safely(func() {
		// The value is taken now: a handler that works later must not read cc.
		all := append([]slog.Attr{{Key: "call", Value: r.cc.LogValue()}}, attrs()...)
		r.p.opts.Logger.LogAttrs(context.WithoutCancel(r.ctx), level, msg, all...)
	})
}

// logPanic logs the type of a panic value and the stack. The value itself can
// hold call content, so its text is logged only for errors of the runtime.
func (r *run) logPanic(name string, c crash) {
	r.log(slog.LevelError, "recovered from a panic", func() []slog.Attr {
		attrs := []slog.Attr{
			slog.String("name", name),
			slog.String("panic_type", fmt.Sprintf("%T", c.value)),
			slog.String("stack", string(c.stack)),
		}
		if re, ok := c.value.(runtime.Error); ok {
			attrs = append(attrs, slog.String("error", cut(re.Error(), maxLoggedErrorBytes)))
		}
		return attrs
	})
}
