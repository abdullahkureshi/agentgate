// SPDX-License-Identifier: Apache-2.0

package stdio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
	"github.com/abdullahkureshi/agentgate/internal/proxy/relay"
)

const (
	controlQueue = 64  // cancellations and answers to the server
	maxBadLines  = 100 // then the server counts as broken

	// defaultStall is how long the server may leave a message in the pipe.
	defaultStall = 90 * time.Second
	// lastOutput is how long a server that takes no more messages may still send.
	lastOutput = time.Second
)

var (
	errEnded    = errors.New("stdio: the MCP server ended")
	errBadReply = fmt.Errorf("%w: the answer is not a valid message", pipeline.ErrInvalidResult)
	errRepeated = errors.New("stdio: a request with this ID is already waiting")
)

// conn is the connection to an MCP server. It implements relay.Link.
type conn struct {
	limits jsonrpc.Limits
	answer func(*jsonrpc.Request) *jsonrpc.Response
	log    *slog.Logger
	w      *writer
	eof    chan struct{} // closed when nothing more is read from the server
	done   chan struct{} // closed when the connection cannot be used any more

	mu      sync.Mutex
	ended   bool
	waiting map[string]*waiter // by the Key of the request ID
	tokens  map[string]*waiter // by the Key of the progress token
	lastID  int64              // highest ID sent
	stats   connStats
}

// connStats counts what was dropped.
type connStats struct {
	badLines, late, notifications, progress, requests int
}

func (s connStats) LogValue() slog.Value {
	return slog.GroupValue(slog.Int("bad_lines", s.badLines), slog.Int("late_answers", s.late),
		slog.Int("notifications", s.notifications), slog.Int("progress", s.progress), slog.Int("requests", s.requests))
}

// waiter is one call that waits for its answer.
type waiter struct {
	request relay.Request
	reply   chan reply // has room for the one reply
}

type reply struct {
	resp *jsonrpc.Response
	err  error
}

// newConn starts to read from r and closes w when it ends. The connection ends with
// r, and when the server closes w or takes nothing from it for the time stall (0:
// defaultStall).
func newConn(w io.WriteCloser, r io.Reader, limits jsonrpc.Limits, stall time.Duration, answer func(*jsonrpc.Request) *jsonrpc.Response, log *slog.Logger) *conn {
	if limits.MaxMessageBytes <= 0 {
		limits.MaxMessageBytes = jsonrpc.DefaultMaxMessageBytes
	}
	if stall <= 0 {
		stall = defaultStall
	}
	c := &conn{
		limits: limits, answer: answer, log: log, eof: make(chan struct{}), done: make(chan struct{}),
		waiting: make(map[string]*waiter), tokens: make(map[string]*waiter),
	}
	c.w = newWriter(&stallWriter{WriteCloser: w, limit: stall, stalled: func() { c.end("it does not read") }}, 0, controlQueue)
	go c.read(r)
	go c.watchWriter()
	return c
}

// watchWriter ends the connection when writing failed. A server that crashed can
// have written answers just before, and the reader may not have them yet.
func (c *conn) watchWriter() {
	<-c.w.done
	if c.w.err == nil { // closed by the gateway
		return
	}
	select {
	case <-c.eof:
	case <-time.After(lastOutput):
		c.end("it closed its input")
	}
}

// line encodes a message with its line feed.
func line(m jsonrpc.Message) ([]byte, error) {
	b, err := jsonrpc.Encode(m)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// Call implements relay.Link.
func (c *conn) Call(ctx context.Context, r relay.Request) (*jsonrpc.Response, error) {
	b, err := line(r.Message)
	if err != nil {
		return nil, err
	}
	var cancel []byte
	if r.Cancel != nil {
		if cancel, err = line(r.Cancel); err != nil {
			return nil, err
		}
	}
	w := &waiter{request: r, reply: make(chan reply, 1)}
	if err := c.add(w); err != nil {
		return nil, err
	}
	if err := c.w.send(ctx, b); err != nil {
		c.remove(w)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errEnded
	}
	select {
	case got := <-w.reply:
		return got.resp, got.err
	case <-ctx.Done():
		// The writer has the request, so the cancellation goes out after it.
		if c.remove(w) && cancel != nil {
			offer(c.w.extra, cancel)
		}
		return nil, ctx.Err()
	}
}

// Notify implements relay.Link.
func (c *conn) Notify(ctx context.Context, n *jsonrpc.Notification) error {
	b, err := line(n)
	if err != nil {
		return err
	}
	return c.w.send(ctx, b)
}

func (c *conn) add(w *waiter) error {
	id, token := w.request.Message.ID, w.request.ProgressToken
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.ended:
		return errEnded
	case c.waiting[id.Key()] != nil:
		return errRepeated
	}
	c.waiting[id.Key()] = w
	if token != "" && w.request.Progress != nil && c.tokens[token] == nil {
		c.tokens[token] = w
	}
	if n, ok := intID(id); ok && n > c.lastID {
		c.lastID = n
	}
	return nil
}

// remove forgets a call and reports whether it was still waiting.
func (c *conn) remove(w *waiter) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.forget(w)
}

// forget is remove for a caller that holds the lock.
func (c *conn) forget(w *waiter) bool {
	key := w.request.Message.ID.Key()
	if c.waiting[key] != w {
		return false
	}
	delete(c.waiting, key)
	if t := w.request.ProgressToken; c.tokens[t] == w {
		delete(c.tokens, t)
	}
	return true
}

// finish gives a waiting call its reply. The caller holds the lock.
func (c *conn) finish(w *waiter, r reply) {
	if c.forget(w) {
		w.reply <- r // has room, and forget is true only once
	}
}

func intID(id jsonrpc.ID) (int64, bool) {
	n, err := strconv.ParseInt(string(id.Raw()), 10, 64)
	return n, err == nil
}

// read handles what the server writes until its output ends or is unusable. It
// waits for nothing else.
func (c *conn) read(r io.Reader) {
	defer close(c.eof)
	lines := newLineReader(r, c.limits.MaxMessageBytes)
	for {
		b, tooLong, err := lines.next()
		if err != nil { // text without a line feed is no message
			break
		}
		if !c.line(b, tooLong) {
			c.log.Error("the MCP server writes too many lines that are not MCP messages", "bad_lines", maxBadLines)
			break
		}
	}
	c.end("")
}

// end fails the calls that wait and closes done. unusable says what is wrong with a
// server that still lives; empty when it ended the connection itself.
func (c *conn) end(unusable string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ended {
		return
	}
	if unusable != "" { // before done, because the gateway can exit after it
		c.log.Error("the MCP server takes no more messages, so the connection ends", "reason", unusable)
	}
	c.ended = true
	for _, w := range c.waiting {
		c.finish(w, reply{err: errEnded})
	}
	c.w.close() // also frees those that wait for a stuck writer
	close(c.done)
}

// line handles one line, and returns false when the server counts as broken.
func (c *conn) line(b []byte, tooLong bool) bool {
	if tooLong {
		return c.bad(jsonrpc.NullID(), "too long", len(b))
	}
	if blank(b) {
		return true
	}
	parsed, err := jsonrpc.Parse(b, c.limits)
	if err != nil {
		id, why := jsonrpc.NullID(), "invalid"
		var rej *jsonrpc.Rejection
		if errors.As(err, &rej) {
			id, why = rej.ID, "code "+strconv.Itoa(rej.Err.Code)
		}
		return c.bad(id, why, len(b))
	}
	switch m := parsed.Message.(type) {
	case *jsonrpc.Response:
		return c.response(m, len(b))
	case *jsonrpc.Notification:
		c.notification(m)
	case *jsonrpc.Request:
		c.request(m)
	default:
		return c.bad(jsonrpc.NullID(), "batch", len(b))
	}
	return true
}

func (c *conn) response(m *jsonrpc.Response, size int) bool {
	c.mu.Lock()
	if w := c.waiting[m.ID.Key()]; w != nil {
		c.finish(w, reply{resp: m})
		c.mu.Unlock()
		return true
	}
	n, isInt := intID(m.ID)
	late := isInt && n > 0 && n <= c.lastID
	if late { // or a second answer
		c.stats.late++
	}
	c.mu.Unlock()
	return late || c.bad(jsonrpc.NullID(), "unknown ID", size)
}

// bad counts a line that is no usable message. The call that it was meant for
// fails: the one with the ID, or without an ID the only one that waits.
func (c *conn) bad(id jsonrpc.ID, why string, size int) bool {
	c.mu.Lock()
	c.stats.badLines++
	n := c.stats.badLines
	w := c.waiting[id.Key()]
	if w == nil && why == "too long" && len(c.waiting) == 1 {
		for _, w = range c.waiting {
		}
	}
	if w != nil {
		c.finish(w, reply{err: errBadReply})
	}
	c.mu.Unlock()
	if n <= 3 || n%10 == 0 { // never the text
		c.log.Warn("dropped a line of the MCP server that is not a usable MCP message", "reason", why, "bytes", size, "bad_lines", n)
	}
	return n < maxBadLines
}

func (c *conn) notification(n *jsonrpc.Notification) {
	token, p, ok := relay.ReadProgress(n)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !ok {
		c.stats.notifications++
		if c.stats.notifications == 1 {
			c.log.Info("notifications of the MCP server are not passed on, except progress")
		}
		return
	}
	if w := c.tokens[token]; w != nil {
		// Under the lock, so that it cannot come after the answer.
		w.request.Progress(p)
		return
	}
	c.stats.progress++
}

func (c *conn) request(r *jsonrpc.Request) {
	c.mu.Lock()
	c.stats.requests++
	first := c.stats.requests == 1
	c.mu.Unlock()
	if first {
		c.log.Info("requests of the MCP server are not passed on to the client")
	}
	if c.answer == nil {
		return
	}
	if resp := c.answer(r); resp != nil {
		if b, err := line(resp); err == nil {
			offer(c.w.extra, b)
		}
	}
}

func (c *conn) statistics() connStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}
