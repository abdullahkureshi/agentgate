// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"

	"github.com/abdullahkureshi/agentgate/internal/proxy/jsonrpc"
)

// Method names.
const (
	MethodInitialize          = "initialize"
	MethodPing                = "ping" // legacy only; removed in 2026-07-28
	MethodServerDiscover      = "server/discover"
	MethodSubscriptionsListen = "subscriptions/listen"
	MethodToolsList           = "tools/list"
	MethodToolsCall           = "tools/call"

	NotificationInitialized      = "notifications/initialized" // legacy only
	NotificationCancelled        = "notifications/cancelled"
	NotificationProgress         = "notifications/progress"
	NotificationMessage          = "notifications/message"
	NotificationToolsListChanged = "notifications/tools/list_changed"
)

// MCP error codes. The range -32020 to -32099 is reserved for the MCP
// specification; -32000 to -32019 is implementation-defined.
const (
	CodeHeaderMismatch                  = -32020
	CodeMissingRequiredClientCapability = -32021
	CodeUnsupportedProtocolVersion      = -32022
)

// Reserved _meta keys.
const (
	MetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	MetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	MetaLogLevel           = "io.modelcontextprotocol/logLevel"
	MetaServerInfo         = "io.modelcontextprotocol/serverInfo"
	MetaSubscriptionID     = "io.modelcontextprotocol/subscriptionId"
	MetaProgressToken      = "progressToken"
	MetaTraceparent        = "traceparent"
	MetaTracestate         = "tracestate"
	MetaBaggage            = "baggage"
)

// unsupportedVersionMessage is the fixed message of both unsupported-version
// errors.
const unsupportedVersionMessage = "unsupported protocol version"

// UnsupportedProtocolVersionError returns the modern-era error for a request
// whose protocol version AgentGate does not support: code -32022 with
// data {"supported":[...],"requested":"..."}.
//
// supported lists every supported revision, except when requested is one of
// them and was refused because the message belongs to the other era: then it
// lists the revisions of the message's era only. Clients pick a version from
// the list and retry, so it must never offer the one just refused. Call this
// only for a version that AcceptsVersion refused.
//
// requested comes from the client. It is cut to MaxVersionBytes and
// replaced by "invalid" when it holds anything but printable ASCII, so the
// error never carries arbitrary input.
func UnsupportedProtocolVersionError(requested string) *jsonrpc.Error {
	return jsonrpc.NewError(CodeUnsupportedProtocolVersion, unsupportedVersionMessage, versionData(requested, EraModern))
}

// LegacyUnsupportedProtocolVersionError returns the legacy-era form of the
// same error, used for initialize: code -32602 with the same data.
func LegacyUnsupportedProtocolVersionError(requested string) *jsonrpc.Error {
	return jsonrpc.NewError(jsonrpc.CodeInvalidParams, unsupportedVersionMessage, versionData(requested, EraLegacy))
}

// versionData builds the error data for a message of the given era.
func versionData(requested string, era Era) json.RawMessage {
	refused, _ := lookup(requested)
	out := []byte(`{"supported":[`)
	first := true
	for _, v := range versions {
		if !v.Supported || (refused.Supported && v.Era != era) {
			continue
		}
		if !first {
			out = append(out, ',')
		}
		first = false
		out = jsonrpc.AppendQuoted(out, v.Version)
	}
	out = append(out, `],"requested":`...)
	out = jsonrpc.AppendQuoted(out, sanitizeVersion(requested))
	return append(out, '}')
}

// sanitizeVersion cuts v to MaxVersionBytes and returns "invalid" when it
// has a byte outside printable ASCII.
func sanitizeVersion(v string) string {
	if len(v) > MaxVersionBytes {
		v = v[:MaxVersionBytes]
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7E {
			return "invalid"
		}
	}
	return v
}
