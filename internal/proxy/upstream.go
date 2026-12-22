// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Answers of the gateway to an initialize that failed.
const (
	msgInitRefused   = "the MCP server refused initialize; it may support only MCP 2026-07-28 or later"
	msgVersionChosen = "the MCP server chose a protocol version that AgentGate does not support"
)

var (
	errNoCall       = errors.New("proxy: no call to send")
	errCancelRoute  = errors.New("proxy: notifications/cancelled is built by UpstreamCancel")
	errKindMismatch = errors.New("proxy: a request needs an ID and a notification must not have one")
	errCancelID     = errors.New("proxy: the ID to cancel must be a string or an integer")

	// errVersionChosen is the one invalid result that gets its own answer.
	errVersionChosen = fmt.Errorf("%w: unsupported protocol version", pipeline.ErrInvalidResult)
)

// UpstreamRequest builds the message for the MCP server from cc.Method and
// cc.Params only: the inspected, possibly redacted bytes. id is the gateway's
// own ID; the zero ID gives a notification, and must be used for exactly those.
// It refuses notifications/cancelled; see UpstreamCancel.
func UpstreamRequest(id jsonrpc.ID, cc *pipeline.CallContext) (jsonrpc.Message, error) {
	switch {
	case cc == nil:
		return nil, errNoCall
	case cc.Method == mcp.NotificationCancelled:
		return nil, errCancelRoute
	case cc.Notification != id.IsAbsent():
		return nil, errKindMismatch
	case cc.Notification:
		n, err := jsonrpc.NewNotification(cc.Method, cc.Params)
		if err != nil {
			return nil, err
		}
		return n, nil
	default:
		r, err := jsonrpc.NewRequest(id, cc.Method, cc.Params)
		if err != nil {
			return nil, err
		}
		return r, nil
	}
}

// UpstreamCancel builds notifications/cancelled for a request the gateway
// sent. upstreamID is the gateway's own ID, never the client's.
func UpstreamCancel(upstreamID jsonrpc.ID) (*jsonrpc.Notification, error) {
	if !upstreamID.IsString() && !upstreamID.IsNumber() {
		return nil, errCancelID
	}
	return jsonrpc.NewNotification(mcp.NotificationCancelled, cancelParams(upstreamID.Raw()))
}

// SendFunc sends one call to the MCP server and returns the response as
// parsed. It is the only part of a Forwarder that a transport writes. A nil
// response is correct only for a notification.
type SendFunc func(ctx context.Context, cc *pipeline.CallContext) (*jsonrpc.Response, error)

// NewForwarder is the only way to build a Forwarder: it runs send, then
// ServerError or CheckResult. Every error it returns is an *UpstreamError. A
// nil send gives a nil Forwarder, which the pipeline denies.
func NewForwarder(send SendFunc) pipeline.Forwarder {
	if send == nil {
		return pipeline.ForwarderFunc(nil)
	}
	return pipeline.ForwarderFunc(func(ctx context.Context, cc *pipeline.CallContext) (json.RawMessage, error) {
		resp, err := send(ctx, cc)
		if err != nil {
			var ue *pipeline.UpstreamError
			if errors.As(err, &ue) && ue != nil {
				return nil, ue
			}
			return nil, &pipeline.UpstreamError{Err: err}
		}
		if cc.Notification {
			return nil, nil
		}
		if resp == nil {
			return nil, &pipeline.UpstreamError{Err: pipeline.ErrInvalidResult}
		}
		if resp.Error != nil {
			return nil, ServerError(cc, resp.Error)
		}
		result, err := CheckResult(cc.Method, cc.ProtocolVersion, resp.Result)
		if err != nil {
			ue := &pipeline.UpstreamError{Err: err}
			if errors.Is(err, errVersionChosen) {
				ue.Reply = &pipeline.Reply{Code: CodeBlocked, Message: msgVersionChosen}
			}
			return nil, ue
		}
		return result, nil
	})
}

func invalidResult(why string) error {
	return fmt.Errorf("%w: %s", pipeline.ErrInvalidResult, why)
}

// CheckResult checks an upstream result for the method and version, applies
// the rewrites of ADR-005 rule 8 and returns the bytes to inspect and relay.
// An error wraps pipeline.ErrInvalidResult and has fixed text.
func CheckResult(method, version string, raw json.RawMessage) (json.RawMessage, error) {
	era := mcp.EraOf(version)
	if era == mcp.EraAmbiguous {
		return nil, invalidResult("unknown protocol version")
	}
	switch method {
	case mcp.MethodToolsCall:
		rt, err := mcp.PeekResultType(raw)
		if err != nil {
			return nil, invalidResult("not a result")
		}
		if rt == mcp.ResultInputRequired {
			return nil, invalidResult("input_required is not supported")
		}
		r, err := mcp.DecodeCallToolResult(raw)
		if err != nil {
			return nil, invalidResult("not a tools/call result")
		}
		return r.Raw(), nil
	case mcp.MethodToolsList:
		r, err := mcp.DecodeListToolsResult(raw)
		if err != nil {
			return nil, invalidResult("not a tools/list result")
		}
		if era != mcp.EraModern {
			return r.Raw(), nil
		}
		return rewrite(r.Object(), member{"cacheScope", privateScope})
	case mcp.MethodInitialize:
		r, err := mcp.DecodeInitializeResult(raw)
		if err != nil {
			return nil, invalidResult("not an initialize result")
		}
		if !mcp.AcceptsVersion(r.ProtocolVersion(), mcp.EraLegacy) {
			return nil, errVersionChosen
		}
		return rewrite(r.Object(), member{membCapabilities, relayedCapabilities(r.HasTools())})
	case mcp.MethodServerDiscover:
		r, err := mcp.DecodeDiscoverResult(raw)
		if err != nil {
			return nil, invalidResult("not a server/discover result")
		}
		versions := supportedVersions(r.SupportedVersions())
		if versions == "[]" {
			return nil, invalidResult("no supported protocol version")
		}
		return rewrite(r.Object(),
			member{membCapabilities, relayedCapabilities(r.HasTools())},
			member{"cacheScope", privateScope},
			member{"supportedVersions", versions})
	case mcp.MethodPing:
		if _, err := mcp.ParseObject(raw); err != nil {
			return nil, invalidResult("not an object")
		}
		return json.RawMessage(emptyObject), nil
	default:
		return nil, invalidResult("method has no result")
	}
}

// privateScope: the tool list depends on the identity, so nobody else may
// reuse a cached result.
const privateScope = `"private"`

type member struct{ key, value string }

// rewrite replaces members and leaves all others byte-exact.
func rewrite(obj mcp.Object, members ...member) (json.RawMessage, error) {
	for _, m := range members {
		var err error
		if obj, err = obj.With(m.key, []byte(m.value)); err != nil {
			return nil, invalidResult("cannot be rewritten")
		}
	}
	return obj.Raw(), nil
}

// relayedCapabilities hides what v1 does not relay.
func relayedCapabilities(tools bool) string {
	if tools {
		return `{"tools":{}}`
	}
	return emptyObject
}

// supportedVersions reduces the server's list to revisions AgentGate supports.
func supportedVersions(server []string) string {
	out := []byte{'['}
	for _, v := range server {
		if !mcp.AcceptsVersion(v, mcp.EraOf(v)) {
			continue
		}
		if len(out) > 1 {
			out = append(out, ',')
		}
		out = jsonrpc.AppendQuoted(out, v)
	}
	return string(append(out, ']'))
}

// reserved reports whether MCP gives the code a meaning that changes what a
// client does next. The gateway never relays such a code from a server.
func reserved(code int) bool { return code <= -32020 && code >= -32099 }

func upstreamErrorText(code int) string { return "upstream error " + strconv.Itoa(code) }

// ServerError turns a JSON-RPC error of the MCP server into an UpstreamError.
// Neither the server's message nor its data reaches the client; from a -32022
// only versions that AgentGate supports are taken.
func ServerError(cc *pipeline.CallContext, e *jsonrpc.Error) *pipeline.UpstreamError {
	ue := &pipeline.UpstreamError{Code: e.Code, Message: e.Message}
	if cc.Method == mcp.MethodInitialize {
		code := e.Code
		if code == 0 || reserved(code) {
			code = CodeBlocked
		}
		ue.Reply = &pipeline.Reply{Code: code, Message: msgInitRefused}
		return ue
	}
	if !reserved(e.Code) {
		return ue
	}
	if e.Code == mcp.CodeUnsupportedProtocolVersion && mcp.EraOf(cc.ProtocolVersion) == mcp.EraModern {
		if versions, ok := namedVersions(e.Data); ok {
			v := mcp.UnsupportedProtocolVersionError(cc.ProtocolVersion, versions)
			ue.Reply = &pipeline.Reply{Code: v.Code, Message: v.Message, Data: v.Data}
			return ue
		}
	}
	ue.Reply = &pipeline.Reply{Code: CodeBlocked, Message: upstreamErrorText(e.Code)}
	return ue
}

// namedVersions reads data.supported of a -32022 error. ok is false when it is
// not an array of strings.
func namedVersions(data []byte) (versions []string, ok bool) {
	obj, err := mcp.ParseObject(data)
	if err != nil {
		return nil, false
	}
	list, _ := obj.Get("supported")
	elems, err := jsonrpc.SplitArray(list)
	if err != nil {
		return nil, false
	}
	for _, e := range elems {
		v, ok := jsonrpc.UnquoteString(e)
		if !ok {
			return nil, false
		}
		versions = append(versions, v)
	}
	return versions, true
}

// EraError is what a SendFunc returns, without sending, when a modern request
// meets a server that is legacy or whose era is unknown.
func EraError(era mcp.Era) *pipeline.UpstreamError {
	if era == mcp.EraLegacy {
		return &pipeline.UpstreamError{
			Err:   pipeline.ErrEraMismatch,
			Reply: &pipeline.Reply{Code: jsonrpc.CodeInvalidRequest, Message: msgHandshake},
		}
	}
	return &pipeline.UpstreamError{
		Err:   pipeline.ErrEraUnknown,
		Reply: &pipeline.Reply{Code: CodeBlocked, Message: msgEraUnknown},
	}
}
