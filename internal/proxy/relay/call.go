// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// inlineTimeout is the limit for a notification, because the next message waits
// for it.
const inlineTimeout = 10 * time.Second

// Call is one message of a client that Begin accepted.
type Call struct {
	session  *Session
	msg      jsonrpc.Message
	method   string
	params   json.RawMessage
	id       jsonrpc.ID // absent for a notification
	creds    pipeline.Credentials
	progress func(*jsonrpc.Notification)
	traceID  string
	received time.Time
	deadline time.Time
	conn     proxy.Conn // as it was when the message arrived

	end sync.Once

	// Guarded by the lock of the session.
	stop      chan struct{} // closed when the client cancels the request
	cancelled bool
	opens     bool // this initialize made the connection pending
}

// Inline reports whether the call is a notification. Run it before reading the
// next message, or a request could overtake notifications/initialized.
func (c *Call) Inline() bool { return c.id.IsAbsent() }

// End frees the slot of the call. Call it after the response was handed over, so
// that a client that reads slowly uses up its slots and not the memory.
func (c *Call) End() {
	c.end.Do(func() {
		c.session.finish(c)
		if !c.Inline() {
			<-c.session.relay.slots
		}
	})
}

// Run sends the message through the pipeline and returns the response, or nil when
// there is nothing to send: for a notification and for a request that the client
// cancelled. It ends at the latest at the deadline of the call, or when ctx ends,
// plus the time to write the audit event.
func (c *Call) Run(ctx context.Context) *jsonrpc.Response {
	deadline := c.deadline
	if c.Inline() {
		if d := time.Now().Add(inlineTimeout); d.Before(deadline) {
			deadline = d
		}
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-c.stop:
			cancel()
		case <-stopped:
		}
	}()

	resp := c.run(ctx)
	if cancelled := c.session.finish(c); cancelled || c.Inline() {
		return nil
	}
	return resp
}

func (c *Call) run(ctx context.Context) *jsonrpc.Response {
	r := c.session.relay
	conn := c.conn
	// Only a request that would be forwarded is worth a probe, and NewCall needs
	// the era for its answers.
	modern := !c.Inline() && conn.Era != mcp.EraLegacy && !conn.Pending && mcp.Classify(c.method, c.params) == mcp.EraModern
	if modern {
		conn.Upstream = r.opts.Server.askEra(ctx)
	} else {
		conn.Upstream = r.opts.Server.upstream()
	}
	cc, refusal := proxy.NewCall(c.msg, conn, c.creds, c.traceID, c.received)
	if refusal != nil {
		return c.refuse(refusal)
	}

	// The first modern call fixes the era, but only when the server is known to be
	// modern. Otherwise the client could not fall back to initialize.
	if modern && conn.Upstream.Era == mcp.EraModern && (c.method == mcp.MethodToolsList || c.method == mcp.MethodToolsCall) &&
		!c.session.fixModern(cc.ProtocolVersion) {
		// An initialize came in between. NewCall knows the answer for that.
		up := conn.Upstream
		c.session.mu.Lock()
		conn = c.session.snapshot()
		c.session.mu.Unlock()
		conn.Upstream = up
		if cc, refusal = proxy.NewCall(c.msg, conn, c.creds, c.traceID, c.received); refusal != nil {
			return c.refuse(refusal)
		}
	}

	out := r.opts.Pipeline.Run(ctx, cc, proxy.NewForwarder(func(ctx context.Context, cc *pipeline.CallContext) (*jsonrpc.Response, error) {
		if cc.Method == mcp.NotificationCancelled {
			c.session.cancel(cc.Params)
			return nil, nil
		}
		return r.opts.Server.send(ctx, cc, conn.Upstream.Era, c.progress)
	}))
	if c.Inline() {
		return nil
	}
	if c.method == mcp.MethodInitialize && out.Allowed() && !c.opened(cc, out) {
		return &jsonrpc.Response{ID: c.id, Error: jsonrpc.InternalError()}
	}
	resp, err := proxy.Response(c.id, c.traceID, out)
	if err != nil {
		r.opts.Logger.Error("cannot build the response", "trace_id", c.traceID, "error", err)
	}
	return resp
}

// opened fixes the legacy era with the version that the client is about to read.
func (c *Call) opened(cc *pipeline.CallContext, out *pipeline.Outcome) bool {
	result, err := mcp.DecodeInitializeResult(out.Result)
	if err != nil || !mcp.AcceptsVersion(result.ProtocolVersion(), mcp.EraLegacy) || cc.Session == "" {
		// The Forwarder has checked the server's result, so a stage broke it.
		c.session.relay.opts.Logger.Error("the initialize result cannot be used", "trace_id", c.traceID)
		return false
	}
	c.session.relay.opts.Server.opts.Era.shookHands()
	c.session.fixLegacy(result.ProtocolVersion(), cc.Session)
	return true
}

// refuse answers a message that is no call. It is in the log and not in the audit
// trail (ADR-005, rule 8).
func (c *Call) refuse(e *jsonrpc.Error) *jsonrpc.Response {
	c.logRefusal(e.Code, e.Message)
	return &jsonrpc.Response{ID: c.id, Error: e}
}

// refuseDuplicate answers a request whose ID is in use. The ID in the answer is null,
// or the client would take it for the answer to the first request.
func (c *Call) refuseDuplicate() *jsonrpc.Response {
	c.logRefusal(jsonrpc.CodeInvalidRequest, "duplicate request ID")
	return &jsonrpc.Response{ID: jsonrpc.NullID(), Error: proxy.DuplicateID()}
}

// logRefusal logs why a message was refused. why has fixed text. A lost cancellation
// is marked, because the request that it names goes on.
func (c *Call) logRefusal(code int, why string) {
	c.session.relay.opts.Logger.Info("refused a message of the client", "trace_id", c.traceID, "notification", c.Inline(), "cancellation", c.method == mcp.NotificationCancelled, "code", code, "reason", why)
}
