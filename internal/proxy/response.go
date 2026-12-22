// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// CodeBlocked is the JSON-RPC code of a call the gateway blocked.
const CodeBlocked = -31001

// Rule IDs of the pipeline that change the answer.
const (
	ruleInternalError    = "gateway.internal_error"
	ruleMethodNotAllowed = "gateway.method_not_allowed"
	ruleSessionMismatch  = "gateway.session_mismatch"
	ruleUpstreamError    = "upstream.error"
	upstreamRules        = "upstream."
)

// maxReasonBytes bounds the reason in an error message.
const maxReasonBytes = 512

var (
	errNoOutcome = errors.New("proxy: no outcome")
	errNoResult  = errors.New("proxy: allowed call without a result")
)

// Response maps an outcome to the response for a request. Do not call it for
// a notification. The response is never nil: when there is no result to send,
// or it cannot be encoded, it is a -32603 error and err says why, for the ERROR
// log. The audit event of that call says allow.
//
// No text of the MCP server is ever in an error.
func Response(id jsonrpc.ID, traceID string, out *pipeline.Outcome) (resp *jsonrpc.Response, err error) {
	switch {
	case out == nil:
		return internalResponse(id, errorData(ruleInternalError, traceID)), errNoOutcome
	case out.Allowed() && out.Result == nil:
		return internalResponse(id, errorData(ruleInternalError, traceID)), errNoResult
	case out.Allowed():
		resp, err = jsonrpc.NewResult(id, out.Result)
	default:
		resp, err = jsonrpc.NewErrorResponse(id, blocked(traceID, out))
	}
	if err != nil {
		return internalResponse(id, nil), err
	}
	return resp, nil
}

// blocked returns the error for a call that was not allowed.
func blocked(traceID string, out *pipeline.Outcome) *jsonrpc.Error {
	rule, ue := out.Decision.RuleID, out.UpstreamErr
	data := errorData(rule, traceID)
	reason := "blocked: " + cut(out.Decision.Reason, maxReasonBytes)

	switch {
	case ue != nil && ue.Reply != nil && strings.HasPrefix(rule, upstreamRules):
		if ue.Reply.Data != nil {
			data = ue.Reply.Data
		}
		return jsonrpc.NewError(ue.Reply.Code, ue.Reply.Message, data)
	case ue != nil && ue.Code != 0 && rule == ruleUpstreamError:
		code := ue.Code
		if reserved(code) { // ServerError sets a Reply for these
			code = CodeBlocked
		}
		return jsonrpc.NewError(code, upstreamErrorText(ue.Code), data)
	case rule == ruleMethodNotAllowed:
		return jsonrpc.NewError(jsonrpc.CodeMethodNotFound, reason, data)
	case rule == ruleSessionMismatch:
		// The same words for an unknown session, and no rule: nobody learns
		// that the session exists.
		return jsonrpc.NewError(CodeBlocked, "session not found", nil)
	default:
		return jsonrpc.NewError(CodeBlocked, reason, data)
	}
}

func internalResponse(id jsonrpc.ID, data json.RawMessage) *jsonrpc.Response {
	e := jsonrpc.InternalError()
	e.Data = data
	if id.IsAbsent() {
		id = jsonrpc.NullID()
	}
	return &jsonrpc.Response{ID: id, Error: e}
}

func errorData(rule, traceID string) json.RawMessage {
	return json.RawMessage(`{"rule":` + quote(rule) + `,"trace_id":` + quote(traceID) + `}`)
}

// cut shortens s to at most n bytes without splitting a UTF-8 sequence.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
