// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
)

// Forwarder sends the (possibly redacted) message to the upstream MCP server
// and returns the raw JSON-RPC result, nil for a notification. Any failure is
// returned as an *UpstreamError; other error types are treated as a transport
// failure. internal/proxy implements it.
type Forwarder interface {
	Forward(ctx context.Context, cc *CallContext) (json.RawMessage, error)
}

// ForwarderFunc adapts a function to Forwarder.
type ForwarderFunc func(ctx context.Context, cc *CallContext) (json.RawMessage, error)

// Forward calls f(ctx, cc).
func (f ForwarderFunc) Forward(ctx context.Context, cc *CallContext) (json.RawMessage, error) {
	return f(ctx, cc)
}

// Errors for UpstreamError.Err. The pipeline picks the rule ID from them.
var (
	ErrInvalidResult = errors.New("invalid upstream result")           // upstream.invalid_result
	ErrEraMismatch   = errors.New("upstream uses another MCP era")     // upstream.era_mismatch, nothing was sent
	ErrEraUnknown    = errors.New("upstream MCP era is not known yet") // upstream.era_unknown, nothing was sent
)

// Reply is an answer the gateway wrote itself. Every field comes from a fixed
// template or from values the gateway checked, never from the server's text.
// Only internal/proxy creates one.
type Reply struct {
	Code    int
	Message string
	Data    json.RawMessage // nil: the usual rule and trace_id
}

// UpstreamError is a failure reported by, or on the way to, the MCP server.
type UpstreamError struct {
	// Code is the JSON-RPC error code the server returned, or 0 when there was
	// no JSON-RPC error (unreachable, timeout, open circuit breaker).
	Code int
	// Message is the server's error text. It is untrusted: never logged (only
	// its length is) and never relayed to the agent.
	Message string `json:"-"`
	// Err is the transport error, if any, or one of the errors above.
	Err error `json:"-"`
	// Reply, when set, is exactly what the client gets.
	Reply *Reply
}

// Error returns the code only, never the server's text.
func (e *UpstreamError) Error() string {
	if e == nil || e.Code == 0 {
		return "upstream unavailable"
	}
	return "upstream error " + strconv.Itoa(e.Code)
}

// GoString keeps the server's text out of %#v.
func (e *UpstreamError) GoString() string { return e.Error() }

// Unwrap returns Err.
func (e *UpstreamError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}
