// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Options configures a Relay. Pipeline, Server, Timeout and MaxCalls are
// required.
type Options struct {
	Pipeline       *pipeline.Pipeline
	Server         *Server
	Timeout        time.Duration // per message, counted from Begin
	MaxCalls       int           // requests that run at once, over all sessions
	GatewayVersion string
	Logger         *slog.Logger     // nil: slog.Default()
	Now            func() time.Time // nil: time.Now
}

// Relay runs the messages of clients against one MCP server. It is safe for
// concurrent use.
type Relay struct {
	opts  Options
	slots chan struct{} // holds one token per running request
}

// New checks the options and returns a Relay.
func New(o Options) (*Relay, error) {
	if o.Pipeline == nil || o.Server == nil || o.Timeout <= 0 || o.MaxCalls <= 0 {
		return nil, errors.New("relay: needs a pipeline, a server, a timeout and a limit for calls")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Relay{opts: o, slots: make(chan struct{}, o.MaxCalls)}, nil
}

// NewConnectionID returns 128 random bits in hex. The client must not be able to
// choose it (ADR-005, rule 5).
func NewConnectionID() string { return randomID() }

// randomID returns 32 lower case hex digits, the form of a W3C trace ID.
func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails, see crypto/rand
	return hex.EncodeToString(b[:])
}

// Session is the state of one client connection. Begin must be called by one
// goroutine at a time; everything else is safe for concurrent use.
type Session struct {
	relay      *Relay
	connection string

	mu      sync.Mutex
	era     mcp.Era // EraAmbiguous: not fixed yet
	pending bool    // an initialize runs
	version string
	bound   string           // CallContext.Session of the initialize
	running map[string]*Call // requests by the Key of the client's ID
}

// Session returns the state for a new connection. connection comes from
// NewConnectionID. For modern HTTP it is empty, and every request has a Session of
// its own.
func (r *Relay) Session(connection string) *Session {
	return &Session{relay: r, connection: connection, running: make(map[string]*Call)}
}

// Begin takes the next message of the client. It must run in the order in which
// the messages arrived, and it never blocks. It returns a Call to run, or a
// refusal to send, or neither: then the message is dropped. progress gets the
// progress messages of the call and must not block; nil means none.
func (s *Session) Begin(m jsonrpc.Message, creds pipeline.Credentials, progress func(*jsonrpc.Notification)) (*Call, *jsonrpc.Response) {
	r := s.relay
	c := &Call{
		session:  s,
		msg:      m,
		creds:    creds,
		progress: progress,
		traceID:  randomID(),
		received: r.opts.Now(),
		deadline: time.Now().Add(r.opts.Timeout),
		stop:     make(chan struct{}),
	}
	switch m := m.(type) {
	case *jsonrpc.Request:
		c.method, c.params, c.id = m.Method, m.Params, m.ID
	case *jsonrpc.Notification:
		c.method, c.params = m.Method, m.Params
		s.mu.Lock()
		c.conn = s.snapshot()
		s.adoptTarget(c)
		s.mu.Unlock()
		return c, nil
	default: // a response: the gateway never asks the client anything
		r.opts.Logger.Info("dropped a response of the client")
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[c.id.Key()] != nil {
		return nil, c.refuseDuplicate()
	}
	select {
	case r.slots <- struct{}{}:
	default:
		c.logRefusal(proxy.CodeBlocked, "too many calls are running")
		return nil, &jsonrpc.Response{ID: c.id, Error: proxy.Busy(c.traceID)}
	}
	s.running[c.id.Key()] = c
	c.conn = s.snapshot()
	if c.method == mcp.MethodInitialize && s.era == mcp.EraAmbiguous && !s.pending {
		s.pending, c.opens = true, true
	}
	return c, nil
}

// Reasons for Refuse.
const (
	WhyNoRoom = "too many messages are waiting"
	WhyEnd    = "the connection ends"
)

// Refuse takes a message in place of Begin when the transport cannot keep it until
// its turn. A request gets the answer for "no free slot"; everything else is
// dropped, and the result is nil. Like the refusals of Begin, this is in the log and
// not in the audit trail. The caller has checked with Running that the ID is free.
func (s *Session) Refuse(m jsonrpc.Message, why string) *jsonrpc.Response {
	c := &Call{session: s, traceID: randomID()}
	switch m := m.(type) {
	case *jsonrpc.Request:
		c.id, c.method = m.ID, m.Method
	case *jsonrpc.Notification:
		c.method = m.Method
	}
	c.logRefusal(proxy.CodeBlocked, why)
	if c.id.IsAbsent() {
		return nil
	}
	return &jsonrpc.Response{ID: c.id, Error: proxy.Busy(c.traceID)}
}

// RefuseDuplicate takes a request in place of Begin when the transport still keeps
// another one with the same ID. The answer is the one that Begin gives while the
// first request runs.
func (s *Session) RefuseDuplicate(m *jsonrpc.Request) *jsonrpc.Response {
	return (&Call{session: s, id: m.ID, traceID: randomID()}).refuseDuplicate()
}

// Running reports whether a request with this ID runs. An answer to anything else
// must not have the ID until then.
func (s *Session) Running(id jsonrpc.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[id.Key()] != nil
}

// snapshot returns the connection as it is now, without the MCP server. The caller
// holds the lock.
func (s *Session) snapshot() proxy.Conn {
	return proxy.Conn{
		ID: s.connection, Era: s.era, Pending: s.pending, Version: s.version, BoundSession: s.bound,
		GatewayVersion: s.relay.opts.GatewayVersion,
	}
}

// adoptTarget gives a cancellation the era of the request that it names, while the
// connection has none. A modern client can cancel its first request while that
// still waits for the probe, and a cancellation has no version of its own. The
// caller holds the lock.
func (s *Session) adoptTarget(c *Call) {
	if c.method != mcp.NotificationCancelled || c.conn.Era != mcp.EraAmbiguous || c.conn.Pending {
		return
	}
	target := s.target(c.params)
	if target == nil {
		return
	}
	if v, era, err := mcp.ResolveProtocolVersion(target.method, target.params, ""); err == nil && era == mcp.EraModern && mcp.AcceptsVersion(v, era) {
		c.conn.Era, c.conn.Version = era, v
	}
}

// target returns the running request that the params of a cancellation name, or
// nil. The caller holds the lock.
func (s *Session) target(params []byte) *Call {
	obj, err := mcp.ParseObject(params)
	if err != nil {
		return nil
	}
	tok, _ := obj.Get("requestId")
	id, ok := jsonrpc.IDFromToken(tok)
	if !ok {
		return nil
	}
	return s.running[id.Key()]
}

// cancel ends the running request that the params of a cancellation name. No match
// is normal: the request can have ended by now.
func (s *Session) cancel(params []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.target(params); c != nil && !c.cancelled && c.method != mcp.MethodInitialize {
		c.cancelled = true
		close(c.stop)
	}
}

// fixModern makes the connection modern, or reports that something else was
// first.
func (s *Session) fixModern(version string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.era == mcp.EraAmbiguous && !s.pending {
		s.era, s.version = mcp.EraModern, version
	}
	return s.era == mcp.EraModern
}

// fixLegacy makes the connection legacy after a successful initialize.
func (s *Session) fixLegacy(version, bound string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.era, s.version, s.bound = mcp.EraLegacy, version, bound
}

// finish forgets a request, so that the client can use the ID again, and reports
// whether the client cancelled it.
func (s *Session) finish(c *Call) (cancelled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key := c.id.Key(); s.running[key] == c {
		delete(s.running, key)
	}
	if c.opens {
		s.pending, c.opens = false, false
	}
	return c.cancelled
}
