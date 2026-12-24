// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
)

// Options configures a Recorder. The zero value is valid.
type Options struct {
	Mode    pipeline.Mode    // the mode of the pipeline, for the event
	Version string           // the version of the gateway, for the first event; empty means "unknown"
	Logger  *slog.Logger     // told when the log fails and recovers; nil means slog.Default(). It must not write to the audit sink
	Now     func() time.Time // nil means time.Now
}

// startTimeout is the limit for the first event. It is as long as the
// pipeline's default for the events of a call.
const startTimeout = 2 * time.Second

var errClosed = errors.New("the log is closed")

// Recorder appends events to one sink. It is safe for concurrent use.
type Recorder struct {
	name  string
	w     io.Writer
	check func() error // whether w still is the log; nil means always
	close func() error
	mode  string
	log   *slog.Logger
	now   func() time.Time

	// writing holds one token while a write runs. The write guards chain and
	// torn with it. It is not a mutex, because waiting for it ends with ctx.
	writing chan struct{}
	chain   chain
	torn    bool // the sink ends in a line without its line feed

	closed  atomic.Bool           // set by Close, never reset
	failure atomic.Pointer[error] // last known health; nil means healthy
	lost    atomic.Uint64         // events not written since the last written one
}

var _ pipeline.PrimaryRecorder = (*Recorder)(nil)

// NewStdout returns the recorder "audit.stdout", which writes to w. The caller
// passes the writer, because on the stdio transport the standard output of the
// process carries MCP messages and must not be used. It writes the first event
// of the chain and returns an error when that fails or takes too long.
func NewStdout(w io.Writer, opts Options) (*Recorder, error) {
	if w == nil {
		return nil, errors.New("audit: no writer")
	}
	r, err := newRecorder("audit.stdout", opts)
	if err != nil {
		return nil, err
	}
	r.w = w
	if err := r.start(opts.Version); err != nil {
		return nil, err
	}
	return r, nil
}

// newRecorder returns a recorder without a sink.
func newRecorder(name string, opts Options) (*Recorder, error) {
	r := &Recorder{
		name:    name,
		close:   func() error { return nil },
		log:     opts.Logger,
		now:     opts.Now,
		writing: make(chan struct{}, 1),
		chain:   newChain(),
	}
	switch opts.Mode {
	case pipeline.ModeEnforce:
		r.mode = "enforce"
	case pipeline.ModeShadow:
		r.mode = "shadow"
	default:
		return nil, fmt.Errorf("audit: unknown mode %d", opts.Mode)
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if r.now == nil {
		r.now = time.Now
	}
	return r, nil
}

// start writes the first event of the chain. A sink that is broken from the
// start is found here, before a call can be forwarded.
func (r *Recorder) start(version string) error {
	body, err := encode(newChainStart(r.now(), r.mode, version))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	return r.write(ctx, body)
}

// Name implements pipeline.Recorder.
func (r *Recorder) Name() string { return r.name }

// Ready implements pipeline.PrimaryRecorder. It returns the error of the last
// write, or nil when that one succeeded. After Close it always returns an error.
// For a file it also checks, on Unix, that the path still names it; that does
// not end with ctx when the file system hangs. It writes nothing.
func (r *Recorder) Ready(context.Context) error {
	if err := r.checkSink(); err != nil {
		r.setHealth(err)
		return err
	}
	if err := r.failure.Load(); err != nil {
		return *err
	}
	return nil
}

// checkSink reports an error when the sink is closed or no longer is the log.
func (r *Recorder) checkSink() error {
	if r.closed.Load() {
		return fmt.Errorf("audit: %s: %w", r.name, errClosed)
	}
	if r.check == nil {
		return nil
	}
	if err := r.check(); err != nil {
		return fmt.Errorf("audit: %s: %w", r.name, err)
	}
	return nil
}

// Close closes the sink for good: from then on Ready and Record fail. The
// writer of NewStdout stays open, but gets no more events. Let the running calls
// end before Close, or they are denied without an event.
func (r *Recorder) Close() error {
	r.closed.Store(true) // first, so that no call is forwarded while the sink closes
	return r.close()
}

// Record implements pipeline.Recorder. It returns nil only when the whole
// event was handed to the sink. A write that takes longer than ctx allows goes
// on in the background, and the ones after it wait: events are never reordered.
func (r *Recorder) Record(ctx context.Context, cc *pipeline.CallContext, out pipeline.Outcome) error {
	body, err := encode(newEvent(r.now(), r.mode, cc, &out))
	if err != nil {
		return r.dropped(err)
	}
	return r.write(ctx, body)
}

// write appends one event, unless ctx ends first.
func (r *Recorder) write(ctx context.Context, body []byte) error {
	select {
	case r.writing <- struct{}{}:
	case <-ctx.Done():
		return r.dropped(fmt.Errorf("audit: %s: waiting for an earlier write: %w", r.name, ctx.Err()))
	}
	var (
		mu       sync.Mutex // keeps a timeout from hiding the result of a write that has ended
		finished bool
	)
	done := make(chan error, 1)
	go func() {
		defer func() { <-r.writing }()
		err := r.append(body)
		mu.Lock()
		defer mu.Unlock()
		finished = true
		r.setHealth(err)
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	mu.Lock()
	defer mu.Unlock()
	if finished {
		return <-done
	}
	err := fmt.Errorf("audit: %s: write: %w", r.name, ctx.Err())
	r.setHealth(err)
	return err
}

// dropped notes an event that never reached the sink.
func (r *Recorder) dropped(err error) error {
	r.lost.Add(1)
	r.setHealth(err)
	return err
}

// append writes one event. The chain moves on only when the event is complete
// in the sink, so the next event links to what is really there.
func (r *Recorder) append(body []byte) error {
	if err := r.checkSink(); err != nil {
		r.lost.Add(1)
		return err
	}
	lost := r.lost.Load()
	line, next := r.chain.line(body, lost)
	data := line
	if r.torn {
		data = append([]byte{'\n'}, line...)
	}
	n, err := writeTo(r.w, data)
	if r.torn && n > 0 {
		r.torn = false
		n--
	}
	switch {
	case n >= len(line)-1: // without its line feed an event is still complete
		r.chain = next
		r.lost.Add(-lost)
		r.torn = n < len(line)
	case n > 0:
		r.torn = true
		r.lost.Add(1)
	default:
		r.lost.Add(1)
	}
	if err != nil {
		return fmt.Errorf("audit: %s: write: %w", r.name, err)
	}
	return nil
}

// writeTo calls w.Write and turns a panic or a wrong count into an error. It runs
// in its own goroutine, where a panic would end the process.
func writeTo(w io.Writer, data []byte) (n int, err error) {
	defer func() {
		if p := recover(); p != nil {
			// How much was written is unknown. Two bytes are more than the line
			// feed of append and less than an event: the sink ends in a cut-off line.
			n, err = min(2, len(data)), fmt.Errorf("the writer panicked (%T)", p)
		}
	}()
	n, err = w.Write(data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return min(max(n, 0), len(data)), err
}

// setHealth stores the result of a write and logs when it changes between
// working and failing.
func (r *Recorder) setHealth(err error) {
	if err == nil {
		if r.failure.Swap(nil) != nil {
			r.report(slog.LevelInfo, "audit log works again")
		}
		return
	}
	if r.failure.Swap(&err) == nil {
		r.report(slog.LevelError, "audit log failed, calls are denied until a write succeeds", slog.String("error", err.Error()))
	}
}

func (r *Recorder) report(level slog.Level, msg string, attrs ...slog.Attr) {
	defer func() { _ = recover() }() // a broken log handler must not end the process
	r.log.LogAttrs(context.Background(), level, msg, append(attrs, slog.String("recorder", r.name))...)
}
