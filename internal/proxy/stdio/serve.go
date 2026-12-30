// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/internal/proxy/relay"
)

const (
	clientQueue = 16 // messages that wait for a client that reads slowly
	clientAhead = 32 // messages of the client that wait behind a notification
)

// ErrServerEnded is what Serve returns when the MCP server is gone.
var ErrServerEnded = errors.New("stdio: the MCP server ended")

var errClientGone = errors.New("stdio: the client does not take messages any more")

// ServeOptions configures Serve. In, Out, Session and Ended are required.
type ServeOptions struct {
	In          io.Reader
	Out         io.Writer // gets MCP messages and nothing else; stays open
	Session     *relay.Session
	Credentials pipeline.Credentials
	Limits      jsonrpc.Limits  // for messages of the client
	Ended       <-chan struct{} // closed when the MCP server is gone
	Logger      *slog.Logger    // nil: slog.Default()

	times serveTimes // zero: defaultServeTimes
}

// serveTimes says how long the end of Serve may take.
type serveTimes struct {
	drain  time.Duration // for running calls, before they are cancelled
	finish time.Duration // for cancelled calls, to write their audit events
	write  time.Duration // for the client to take the last answers
}

// finish is longer than the 2 s that the pipeline gives an audit event.
var defaultServeTimes = serveTimes{drain: 100 * time.Millisecond, finish: 2500 * time.Millisecond, write: time.Second}

// client is the connection to the client while Serve runs.
type client struct {
	o   ServeOptions
	log *slog.Logger
	w   *writer

	runs    sync.WaitGroup // messages in the pipeline
	sends   sync.WaitGroup // the same, until the answer was handed over
	running atomic.Int64   // as many as runs

	// Used only by receive and what it calls.
	in     <-chan received // nil after the end of the input
	ahead  []received      // read, but not handled yet
	closed time.Time       // when the end of the input was read
}

// Serve relays messages until the client closes In, Out fails, ctx ends or Ended is
// closed. Then it lets the running calls end, cancels what still runs, and writes
// the last answers, all within a fixed time. It returns ErrServerEnded when the
// server was the reason, and otherwise nil.
//
// A Read of In cannot be interrupted, so it can go on after Serve has returned.
// What it reads is dropped.
func Serve(ctx context.Context, o ServeOptions) error {
	if o.In == nil || o.Out == nil || o.Session == nil || o.Ended == nil {
		return errors.New("stdio: Serve needs an input, an output, a session and a channel for the end of the server")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Limits.MaxMessageBytes <= 0 {
		o.Limits.MaxMessageBytes = jsonrpc.DefaultMaxMessageBytes
	}
	if o.times == (serveTimes{}) {
		o.times = defaultServeTimes
	}
	c := &client{o: o, log: o.Logger, w: newWriter(struct{ io.Writer }{o.Out}, clientQueue, 0)} // hides Close

	// open ends when no more messages are taken; its cause says why.
	open, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	go func() {
		select {
		case <-o.Ended:
			stop(ErrServerEnded)
		case <-c.w.done:
			stop(errClientGone)
		case <-open.Done():
		}
	}()
	// calls ends when the running calls have to.
	calls, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()

	c.in = c.read(open)
	c.receive(open, calls)
	var cause error // nil: the client closed its side
	if c.closed.IsZero() {
		cause = context.Cause(open)
	}
	c.log.Info("the connection ends", "reason", reason(cause), "running_calls", c.running.Load(), "dropped_messages", len(c.ahead))
	c.finish(ctx, cancel)
	if errors.Is(cause, ErrServerEnded) {
		return ErrServerEnded
	}
	return nil
}

func reason(cause error) string {
	switch {
	case cause == nil:
		return "the client closed the input"
	case errors.Is(cause, ErrServerEnded), errors.Is(cause, errClientGone):
		return cause.Error()
	default:
		return "the gateway was told to stop"
	}
}

// received is one line of the client. The one with an error is the last.
type received struct {
	line    []byte
	tooLong bool
	err     error
}

// read returns the lines of the client. It stops after an error, or when open ends.
func (c *client) read(open context.Context) <-chan received {
	in := make(chan received)
	go func() {
		lines := newLineReader(c.o.In, c.o.Limits.MaxMessageBytes)
		for {
			b, tooLong, err := lines.next()
			r := received{line: bytes.Clone(b), tooLong: tooLong, err: err}
			select {
			case in <- r:
			case <-open.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

// receive handles the messages of the client in their order until open ends, or
// until the input has ended and every message before that was handled. For the
// messages there is only the time to drain.
func (c *client) receive(open, calls context.Context) {
	open, stop := context.WithCancel(open)
	defer stop()
	for open.Err() == nil {
		switch {
		case len(c.ahead) > 0:
			r := c.ahead[0]
			c.ahead = slices.Delete(c.ahead, 0, 1)
			c.message(open, calls, r, stop)
		case c.in == nil:
			return
		default:
			select {
			case r := <-c.in:
				c.take(r, stop)
			case <-open.Done():
			}
		}
	}
}

// take keeps a line for message. When there is no room, it refuses the line. It
// never waits, so that the end of the input is always noticed.
func (c *client) take(r received, stop func()) {
	switch {
	case r.err != nil: // text without a line feed is no message
		if !errors.Is(r.err, io.EOF) {
			c.log.Warn("cannot read from the client", "error", r.err)
		}
		c.in, c.closed = nil, time.Now()
		time.AfterFunc(c.o.times.drain, stop)
	case len(c.ahead) < clientAhead:
		c.ahead = append(c.ahead, r)
	default:
		m, refusal := c.parse(r)
		if m != nil {
			refusal = c.o.Session.Refuse(m)
		}
		if refusal == nil {
			return
		}
		if b, err := line(refusal); err != nil || !offer(c.w.queue, b) {
			c.log.Warn("a refusal was dropped, because the client does not read")
		}
	}
}

// parse returns the message in a line, or the refusal, or neither for a blank line.
func (c *client) parse(r received) (jsonrpc.Message, *jsonrpc.Response) {
	if !r.tooLong && blank(r.line) {
		return nil, nil
	}
	refusal := jsonrpc.RejectSize(c.o.Limits.MaxMessageBytes)
	if !r.tooLong {
		parsed, err := jsonrpc.Parse(r.line, c.o.Limits)
		var rej *jsonrpc.Rejection
		switch {
		case errors.As(err, &rej):
			refusal = rej.Response()
		case err != nil: // cannot happen
			refusal = (&jsonrpc.Rejection{Err: jsonrpc.InternalError()}).Response()
		case parsed.IsBatch():
			refusal = jsonrpc.RejectBatch()
		default:
			return parsed.Message, nil
		}
	}
	c.log.Info("refused a line of the client that is no MCP message", "code", refusal.Error.Code)
	return nil, refusal
}

// message handles one line. It waits only for the client to take a refusal, and
// for a notification to reach the server. During the second wait it reads on.
func (c *client) message(open, calls context.Context, r received, stop func()) {
	m, refusal := c.parse(r)
	var call *relay.Call
	if m != nil {
		call, refusal = c.o.Session.Begin(m, c.o.Credentials, c.progress)
	}
	if refusal != nil {
		c.send(open, refusal)
	}
	if call == nil {
		return
	}
	done := c.start(calls, call)
	if !call.Inline() {
		return
	}
	for {
		select {
		case <-done:
			return
		case <-open.Done(): // finish waits for it
			return
		case r := <-c.in:
			c.take(r, stop)
		}
	}
}

// start runs a call. The channel is closed when it has ended.
func (c *client) start(calls context.Context, call *relay.Call) <-chan struct{} {
	done := make(chan struct{})
	c.running.Add(1)
	c.runs.Add(1)
	c.sends.Add(1)
	go func() {
		defer c.sends.Done()
		resp := call.Run(calls)
		c.running.Add(-1)
		c.runs.Done()
		close(done)
		if resp != nil {
			// Without a limit: a client that does not read uses up its slots. The
			// end of the writer ends this too.
			c.send(context.Background(), resp)
		}
		call.End()
	}()
	return done
}

func (c *client) send(ctx context.Context, resp *jsonrpc.Response) {
	b, err := line(resp)
	if err != nil { // the relay has checked every part of it
		c.log.Error("cannot encode a response")
		return
	}
	_ = c.w.send(ctx, b) // an error means that the connection ends
}

// progress uses the queue of the answers, so that it stays before the answer.
func (c *client) progress(n *jsonrpc.Notification) {
	if b, err := line(n); err == nil {
		offer(c.w.queue, b)
	}
}

// finish waits for the running calls and for their answers to be written, both
// with a limit. When ctx has ended, it cancels the calls at once. The time to drain
// began with the end of the input.
func (c *client) finish(ctx context.Context, cancel func()) {
	ended := make(chan struct{})
	go func() {
		c.runs.Wait()
		close(ended)
	}()
	drain := c.o.times.drain
	if !c.closed.IsZero() {
		drain -= time.Since(c.closed)
	}
	if !within(drain, ended, ctx.Done()) {
		cancel()
		if !within(c.o.times.finish, ended, nil) {
			c.log.Error("calls do not end; the audit log can miss their events", "calls", c.running.Load())
		}
	}
	go func() {
		c.sends.Wait()
		c.w.close()
	}()
	if !within(c.o.times.write, c.w.done, nil) {
		c.log.Warn("the client does not take the last answers")
	}
}

// within reports whether done is closed in time and before stop.
func within(limit time.Duration, done, stop <-chan struct{}) bool {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
	case <-stop:
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}
