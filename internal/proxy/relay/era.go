// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/proxy"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// ADR-005, rule 3.
const (
	legacyFor    = 5 * time.Minute // then the server is asked again
	firstBackoff = time.Second
	maxBackoff   = time.Minute
)

// Era is what an MCP server has said about itself. It is safe for concurrent use.
type Era struct {
	now func() time.Time

	mu        sync.Mutex
	era       mcp.Era // EraAmbiguous: unknown
	versions  []string
	learnt    time.Time // when the server answered the probe
	handshake bool      // it accepted an initialize

	probing  chan struct{} // closed when the running probe ends; nil: none runs
	started  time.Time     // of the running probe
	backoff  time.Duration
	notUntil time.Time // no probe before
}

// NewEra returns an Era that is unknown. A nil now means time.Now.
func NewEra(now func() time.Time) *Era {
	if now == nil {
		now = time.Now
	}
	return &Era{now: now}
}

// Answer returns the reply to a request of the MCP server, which never reaches the
// client. It is nil for a modern server, which must not send requests or read
// responses. A dual-era server that accepted an initialize follows the legacy
// rules and gets its replies.
func (e *Era) Answer(req *jsonrpc.Request) *jsonrpc.Response {
	e.mu.Lock()
	silent := e.era == mcp.EraModern && !e.handshake
	e.mu.Unlock()
	if silent {
		return nil
	}
	return proxy.AnswerServer(req)
}

// shookHands notes that the server accepted an initialize.
func (e *Era) shookHands() {
	e.mu.Lock()
	e.handshake = true
	e.mu.Unlock()
}

// known returns what is known now.
func (e *Era) known() (mcp.Era, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.era, slices.Clone(e.versions)
}

// ask makes sure that the server is asked for its era when that is needed, and
// waits for the answer: at most wait from the start of the probe, and until ctx
// ends. The probe goes on after that, and its answer counts whenever it comes.
// Only one probe runs at a time.
func (e *Era) ask(ctx context.Context, wait time.Duration, probe func() *jsonrpc.Response) {
	e.mu.Lock()
	now := e.now()
	fresh := e.era == mcp.EraModern || e.era == mcp.EraLegacy && now.Sub(e.learnt) < legacyFor
	if fresh || e.probing == nil && now.Before(e.notUntil) {
		e.mu.Unlock()
		return
	}
	if e.probing == nil {
		e.probing, e.started = make(chan struct{}), now
		go e.run(e.probing, probe)
	}
	probing, left := e.probing, wait-now.Sub(e.started)
	e.mu.Unlock()

	if left <= 0 {
		return
	}
	timer := time.NewTimer(left)
	defer timer.Stop()
	select {
	case <-probing:
	case <-timer.C:
	case <-ctx.Done():
	}
}

// run sends one probe. Without a readable answer the old knowledge stays, and the
// next probe has to wait longer.
func (e *Era) run(done chan struct{}, probe func() *jsonrpc.Response) {
	era, versions := proxy.ProbeResult(probe())
	e.mu.Lock()
	defer e.mu.Unlock()
	defer close(done)
	e.probing = nil
	if era == mcp.EraAmbiguous {
		e.backoff = min(max(2*e.backoff, firstBackoff), maxBackoff)
		e.notUntil = e.now().Add(e.backoff)
		return
	}
	e.era, e.versions, e.learnt, e.backoff = era, versions, e.now(), 0
}
