// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Link carries messages to one MCP server. It must be safe for concurrent use.
type Link interface {
	// Call sends r and waits for the answer. When ctx ends first, it sends
	// r.Cancel, unless the server never got the request, and returns ctx.Err().
	// An answer that cannot be read gives an error that wraps
	// pipeline.ErrInvalidResult.
	Call(ctx context.Context, r Request) (*jsonrpc.Response, error)
	// Notify returns when the notification was handed to the server.
	Notify(ctx context.Context, n *jsonrpc.Notification) error
}

// Request is one request for the MCP server.
type Request struct {
	Message *jsonrpc.Request // with an ID of the gateway, never the client's
	// Cancel is sent when nobody waits for the answer any more. It is nil for a
	// request that must not be cancelled.
	Cancel *jsonrpc.Notification
	// ProgressToken is the Key of the token under which the server may report
	// progress; empty when no progress is wanted.
	ProgressToken string
	// Progress gets what ReadProgress returned for that token. It must not block.
	// The Link never calls it after Call has returned.
	Progress func(mcp.ProgressParams)
}

// ReadProgress reads a notification of the MCP server and returns the key of its
// token. ok is false for everything that is not valid progress: that is dropped.
func ReadProgress(n *jsonrpc.Notification) (token string, p mcp.ProgressParams, ok bool) {
	if n.Method != mcp.NotificationProgress {
		return "", p, false
	}
	p, err := mcp.DecodeProgressParams(n.Params)
	if err != nil {
		return "", p, false
	}
	id, ok := jsonrpc.IDFromToken(p.Token)
	return id.Key(), p, ok
}
