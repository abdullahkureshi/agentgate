// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/abdullahkureshi/agentgate/internal/mcp"
	"github.com/abdullahkureshi/agentgate/internal/pipeline"
	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Upstream is what the gateway knows about the MCP server right now.
type Upstream struct {
	Name     string   // from gateway.yaml
	Era      mcp.Era  // EraAmbiguous means unknown. Set only from an answer of the server
	Versions []string // versions the server named in its answer to the probe
}

// Conn is what a transport knows about the client connection.
type Conn struct {
	ID             string  // random and gateway-made; empty for modern HTTP
	Era            mcp.Era // EraAmbiguous until the connection has fixed one (ADR-005, rule 2)
	Pending        bool    // an initialize is in flight
	Version        string  // negotiated (legacy) or first accepted (modern) version
	BoundSession   string  // CallContext.Session of the call that fixed the era; required when Era is legacy
	GatewayVersion string  // sent as clientInfo.version; empty means "dev"
	Upstream       Upstream
}

// unknownSession is not a possible SessionKey, which starts with "s-".
const unknownSession = "unknown"

// UnknownSessionConn is the Conn for a legacy HTTP request whose session ID the
// gateway does not know. Its BoundSession can never match, so the call is
// authenticated, recorded and denied exactly like one with another identity's
// session ID.
func UnknownSessionConn(up Upstream) Conn {
	return Conn{ID: unknownSession, Era: mcp.EraLegacy, Version: newestLegacyVersion(), BoundSession: unknownSession, Upstream: up}
}

// Refusals of NewCall. The texts are fixed.
const (
	msgNotCall       = "invalid request: expected a request or a notification"
	msgPending       = "invalid request: initialize is still in progress"
	msgOtherEra      = "invalid request: the message does not match the protocol era of this connection"
	msgAmbiguous     = "invalid request: no protocol version; send initialize first or name the version in _meta"
	msgCancelOnHTTP  = "invalid request: close the response stream to cancel a request"
	msgHandshake     = "this MCP server needs the initialize handshake"
	msgEraUnknown    = "blocked: the MCP server has not answered the version check yet; try again"
	msgCapabilities  = "invalid params: _meta must hold the client capabilities"
	msgMultiRound    = "invalid params: inputResponses, requestState and task are not supported"
	msgCancelledID   = `invalid params: "requestId" must be a string or an integer`
	ruleEraMismatch  = "upstream.era_mismatch"
	ruleEraUnknown   = "upstream.era_unknown"
	defaultVersion   = "dev"
	gatewayName      = "agentgate"
	emptyObject      = "{}"
	membRequestID    = "requestId"
	membMeta         = "_meta"
	membCapabilities = "capabilities"
)

func invalidRequest(msg string) *jsonrpc.Error {
	return jsonrpc.NewError(jsonrpc.CodeInvalidRequest, msg, nil)
}

// asRPCError returns err as a JSON-RPC error. Any other type is a gateway bug.
func asRPCError(err error) *jsonrpc.Error {
	var e *jsonrpc.Error
	if errors.As(err, &e) && e != nil {
		return e
	}
	return jsonrpc.InternalError()
}

// NewCall checks a parsed request or notification and builds its CallContext.
// The *jsonrpc.Error is the response for a request; for a notification the
// transport drops the message. Either way the transport logs the code. Compare
// the error with nil as it is; never assign it to a variable of type error.
//
// Everything in the CallContext comes from the message body and from conn.
func NewCall(msg jsonrpc.Message, conn Conn, creds pipeline.Credentials, traceID string, received time.Time) (*pipeline.CallContext, *jsonrpc.Error) {
	var method, requestID string
	var params json.RawMessage
	notification := false
	switch m := msg.(type) {
	case *jsonrpc.Request:
		if m == nil {
			return nil, invalidRequest(msgNotCall)
		}
		method, params, requestID = m.Method, m.Params, m.ID.String()
	case *jsonrpc.Notification:
		if m == nil {
			return nil, invalidRequest(msgNotCall)
		}
		method, params, notification = m.Method, m.Params, true
	default:
		return nil, invalidRequest(msgNotCall)
	}

	if conn.Era == mcp.EraLegacy && conn.BoundSession == "" {
		// A bug in the transport. The pipeline compares sessions only when this
		// one is set, so any identity could use the connection.
		return nil, jsonrpc.InternalError()
	}
	version, era, refusal := checkEra(method, params, conn)
	if refusal != nil {
		return nil, refusal
	}
	if refusal := checkVersion(method, version, era, conn, traceID); refusal != nil {
		return nil, refusal
	}
	if era == mcp.EraModern && !notification {
		meta, err := mcp.DecodeRequestMeta(params)
		if err != nil {
			return nil, asRPCError(err)
		}
		if _, ok := meta.ClientCapabilities(); !ok {
			return nil, jsonrpc.InvalidParams(msgCapabilities)
		}
	}
	if method == mcp.MethodInitialize && !mcp.AcceptsVersion(version, mcp.EraLegacy) {
		version = newestLegacyVersion()
	}

	cc := &pipeline.CallContext{
		TraceID:         traceID,
		RequestID:       requestID,
		Received:        received,
		Method:          method,
		Notification:    notification,
		ProtocolVersion: version,
		Connection:      conn.ID,
		BoundSession:    conn.BoundSession,
		Server:          conn.Upstream.Name,
		Credentials:     creds,
	}
	if refusal := setParams(cc, params, conn.GatewayVersion); refusal != nil {
		return nil, refusal
	}
	return cc, nil
}

// checkEra returns the version and era of a message, or the refusal when the
// era is unclear or does not fit the connection (ADR-005, rules 2 and 8).
func checkEra(method string, params []byte, conn Conn) (string, mcp.Era, *jsonrpc.Error) {
	negotiated := ""
	if conn.Era == mcp.EraLegacy {
		negotiated = conn.Version
	}
	version, era, err := mcp.ResolveProtocolVersion(method, params, negotiated)
	if err != nil {
		return "", era, asRPCError(err)
	}
	refuse := func(e *jsonrpc.Error) (string, mcp.Era, *jsonrpc.Error) { return "", era, e }

	if method == mcp.NotificationCancelled {
		if era == mcp.EraAmbiguous && conn.Era == mcp.EraModern {
			version, era = conn.Version, mcp.EraModern // it needs no version of its own
		}
		if era == mcp.EraModern && conn.ID == "" {
			return refuse(invalidRequest(msgCancelOnHTTP))
		}
	}
	if conn.Pending {
		return refuse(invalidRequest(msgPending))
	}
	if method == mcp.MethodInitialize {
		meta, err := mcp.DecodeRequestMeta(params)
		if err != nil {
			return refuse(asRPCError(err))
		}
		if _, both := meta.ProtocolVersion(); both || conn.Era != mcp.EraAmbiguous {
			return refuse(invalidRequest(msgOtherEra))
		}
	}
	switch {
	case era == mcp.EraModern && conn.Era == mcp.EraLegacy:
		return refuse(invalidRequest(msgOtherEra))
	case era == mcp.EraAmbiguous:
		return refuse(invalidRequest(msgAmbiguous))
	case era == mcp.EraModern && (method == mcp.MethodPing || method == mcp.NotificationInitialized),
		era == mcp.EraLegacy && method == mcp.MethodServerDiscover:
		return refuse(jsonrpc.MethodNotFound())
	}
	return version, era, nil
}

// checkVersion refuses a version that AgentGate does not accept in this era.
// What the answer says depends on what the MCP server has said about itself
// (ADR-005, rule 4). An initialize gets a supported version instead.
func checkVersion(method, version string, era mcp.Era, conn Conn, traceID string) *jsonrpc.Error {
	if method == mcp.MethodInitialize || mcp.AcceptsVersion(version, era) {
		return nil
	}
	if era != mcp.EraModern {
		// The transport negotiated this version, so it is a bug. The answers
		// below would tell a legacy client something wrong.
		return jsonrpc.InternalError()
	}
	switch conn.Upstream.Era {
	case mcp.EraModern:
		return mcp.UnsupportedProtocolVersionError(version, conn.Upstream.Versions)
	case mcp.EraLegacy:
		return jsonrpc.NewError(jsonrpc.CodeInvalidRequest, msgHandshake, errorData(ruleEraMismatch, traceID))
	default:
		return jsonrpc.NewError(CodeBlocked, msgEraUnknown, errorData(ruleEraUnknown, traceID))
	}
}

// setParams fills Params, Tool and Arguments. A route that skips the argument
// scan gets params that the gateway writes itself (ADR-005, rule 8).
func setParams(cc *pipeline.CallContext, params json.RawMessage, gatewayVersion string) *jsonrpc.Error {
	switch cc.Method {
	case mcp.MethodToolsCall:
		p, err := mcp.DecodeCallToolParams(params)
		if err != nil {
			return asRPCError(err)
		}
		for _, key := range []string{"inputResponses", "requestState", "task"} {
			if p.Object().Has(key) {
				return jsonrpc.InvalidParams(msgMultiRound)
			}
		}
		cc.Tool, cc.Arguments = p.Name(), p.Arguments()
		return keepParams(cc, params, p.Object(), p.Meta())
	case mcp.MethodToolsList:
		p, err := mcp.DecodeListToolsParams(params)
		if err != nil {
			return asRPCError(err)
		}
		return keepParams(cc, params, p.Object(), p.Meta())
	case mcp.MethodInitialize:
		cc.Params = json.RawMessage(`{"protocolVersion":` + quote(cc.ProtocolVersion) +
			`,"capabilities":{},"clientInfo":` + clientInfo(gatewayVersion) + `}`)
	case mcp.MethodServerDiscover:
		cc.Params = discoverParams(cc.ProtocolVersion, gatewayVersion)
	case mcp.NotificationCancelled:
		obj, err := mcp.ParseObject(params)
		if err != nil {
			return jsonrpc.InvalidParams(msgCancelledID)
		}
		id, _ := obj.Get(membRequestID)
		if !jsonrpc.ValidIDToken(id) {
			return jsonrpc.InvalidParams(msgCancelledID)
		}
		cc.Params = cancelParams(id)
	case mcp.MethodPing, mcp.NotificationInitialized:
		// No params.
	default:
		cc.Params = params // never forwarded
	}
	return nil
}

// discoverParams are the params of every server/discover that the gateway sends.
func discoverParams(version, gatewayVersion string) json.RawMessage {
	return json.RawMessage(`{"_meta":{` + quote(mcp.MetaProtocolVersion) + `:` + quote(version) + `,` +
		quote(mcp.MetaClientCapabilities) + `:{},` + quote(mcp.MetaClientInfo) + `:` + clientInfo(gatewayVersion) + `}}`)
}

// keepParams keeps the client's params as received, except that client
// capabilities become {}: v1 relays nothing that a client can declare there.
func keepParams(cc *pipeline.CallContext, params json.RawMessage, obj mcp.Object, meta mcp.Meta) *jsonrpc.Error {
	cc.Params = params
	if _, ok := meta.ClientCapabilities(); !ok {
		return nil
	}
	inner, err := meta.Object().With(mcp.MetaClientCapabilities, []byte(emptyObject))
	if err != nil {
		return jsonrpc.InternalError()
	}
	if obj, err = obj.With(membMeta, inner.Raw()); err != nil {
		return jsonrpc.InternalError()
	}
	cc.Params = obj.Raw()
	return nil
}

// newestLegacyVersion returns the newest version for initialize.
// mcp.LatestVersion is a modern one.
func newestLegacyVersion() string { return newestVersion(mcp.EraLegacy) }

// newestVersion returns the newest supported version of an era.
func newestVersion(era mcp.Era) string {
	for _, v := range mcp.Versions() {
		if v.Supported && v.Era == era {
			return v.Version
		}
	}
	return ""
}

func clientInfo(version string) string {
	if version == "" {
		version = defaultVersion
	}
	return `{"name":` + quote(gatewayName) + `,"version":` + quote(version) + `}`
}

func cancelParams(id []byte) json.RawMessage {
	return json.RawMessage(`{"requestId":` + string(id) + `}`)
}

func quote(s string) string { return string(jsonrpc.AppendQuoted(nil, s)) }
