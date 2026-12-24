// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"slices"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Refusals that a transport sends before a message becomes a call.
const (
	msgBusy        = "blocked: too many calls are running; try again when one has ended"
	msgDuplicateID = "invalid request: a request with this ID is still running"
	ruleBusy       = "gateway.too_many_calls"
)

// Busy is the refusal of a request when all slots are taken.
func Busy(traceID string) *jsonrpc.Error {
	return jsonrpc.NewError(CodeBlocked, msgBusy, errorData(ruleBusy, traceID))
}

// DuplicateID is the refusal of a request whose ID is still in use. Send it with a
// null ID: with the real one, the client would take it for the answer to the
// first request.
func DuplicateID() *jsonrpc.Error { return invalidRequest(msgDuplicateID) }

// Progress builds notifications/progress for the client from a token and numbers.
// Nothing else that the MCP server wrote is in it.
func Progress(p mcp.ProgressParams) (*jsonrpc.Notification, error) {
	params := slices.Concat([]byte(`{"progressToken":`), p.Token, []byte(`,"progress":`), p.Progress)
	if p.Total != nil {
		params = slices.Concat(params, []byte(`,"total":`), p.Total)
	}
	return jsonrpc.NewNotification(mcp.NotificationProgress, json.RawMessage(append(params, '}')))
}

// AnswerServer answers a request of a legacy MCP server in place of the client: a
// ping gets {}, everything else is refused (ADR-005, rule 6).
func AnswerServer(req *jsonrpc.Request) *jsonrpc.Response {
	if req.Method == mcp.MethodPing {
		return &jsonrpc.Response{ID: req.ID, Result: json.RawMessage(emptyObject)}
	}
	return &jsonrpc.Response{ID: req.ID, Error: jsonrpc.MethodNotFound()}
}
