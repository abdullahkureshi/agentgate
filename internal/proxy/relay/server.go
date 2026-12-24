// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// defaultProbeWait leaves a client that gives a server 30 s to start enough time
// to fall back to initialize.
const defaultProbeWait = 10 * time.Second

// ServerOptions configures a Server. Name and Link are required.
type ServerOptions struct {
	Name           string // from gateway.yaml
	GatewayVersion string
	Link           Link
	Era            *Era          // nil: a new one
	ProbeWait      time.Duration // how long a call waits for the probe; 0: 10 s
	Logger         *slog.Logger  // nil: slog.Default()
}

// Server is one MCP server behind the gateway. It is safe for concurrent use.
type Server struct {
	opts   ServerOptions
	lastID atomic.Int64
}

// NewServer checks the options and returns a Server. It sends nothing.
func NewServer(o ServerOptions) (*Server, error) {
	if o.Name == "" || o.Link == nil {
		return nil, errors.New("relay: a server needs a name and a link")
	}
	if o.ProbeWait < 0 {
		return nil, errors.New("relay: the wait for the probe must not be negative")
	}
	if o.ProbeWait == 0 {
		o.ProbeWait = defaultProbeWait
	}
	if o.Era == nil {
		o.Era = NewEra(nil)
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Server{opts: o}, nil
}

// nextID returns an ID that this gateway process never used before.
func (s *Server) nextID() jsonrpc.ID { return jsonrpc.IntID(s.lastID.Add(1)) }

// upstream returns what is known about the server. It never waits.
func (s *Server) upstream() proxy.Upstream {
	era, versions := s.opts.Era.known()
	return proxy.Upstream{Name: s.opts.Name, Era: era, Versions: versions}
}

// askEra probes the server when its era is not known.
func (s *Server) askEra(ctx context.Context) proxy.Upstream {
	s.opts.Era.ask(ctx, s.opts.ProbeWait, s.probe)
	return s.upstream()
}

// probe sends one server/discover of the gateway. No context ends it, because on
// a pipe nothing gets lost and asking twice brings nothing: it ends with the
// answer or with the Link.
func (s *Server) probe() *jsonrpc.Response {
	req, err := proxy.NewProbe(s.nextID(), s.opts.GatewayVersion)
	if err != nil {
		s.opts.Logger.Error("cannot build the version check for the MCP server", "server", s.opts.Name)
		return nil
	}
	resp, err := s.opts.Link.Call(context.Background(), Request{Message: req})
	if err != nil {
		s.opts.Logger.Warn("the MCP server did not answer the version check", "server", s.opts.Name, "unreadable", errors.Is(err, pipeline.ErrInvalidResult))
		return nil
	}
	era, versions := proxy.ProbeResult(resp)
	s.opts.Logger.Info("the MCP server answered the version check", "server", s.opts.Name, "era", era.String(), "versions", versions)
	return resp
}

// send passes a call that the pipeline allowed to the MCP server.
func (s *Server) send(ctx context.Context, cc *pipeline.CallContext, era mcp.Era, progress func(*jsonrpc.Notification)) (*jsonrpc.Response, error) {
	if mcp.EraOf(cc.ProtocolVersion) == mcp.EraModern && era != mcp.EraModern {
		return nil, proxy.EraError(era)
	}
	if cc.Notification {
		msg, err := proxy.UpstreamRequest(jsonrpc.ID{}, cc)
		if err != nil {
			return nil, err
		}
		return nil, s.opts.Link.Notify(ctx, msg.(*jsonrpc.Notification))
	}
	id := s.nextID()
	msg, err := proxy.UpstreamRequest(id, cc)
	if err != nil {
		return nil, err
	}
	r := Request{Message: msg.(*jsonrpc.Request)}
	if cc.Method != mcp.MethodInitialize { // MCP forbids to cancel it
		if r.Cancel, err = proxy.UpstreamCancel(id); err != nil {
			return nil, err
		}
	}
	if progress != nil {
		// From cc, because a stage can have changed the params.
		if meta, err := mcp.DecodeRequestMeta(cc.Params); err == nil {
			if tok, ok := meta.ProgressToken(); ok {
				token, _ := jsonrpc.IDFromToken(tok)
				r.ProgressToken = token.Key()
				r.Progress = func(p mcp.ProgressParams) {
					p.Token = tok // as the client wrote it
					if n, err := proxy.Progress(p); err == nil {
						progress(n)
					}
				}
			}
		}
	}
	return s.opts.Link.Call(ctx, r)
}
