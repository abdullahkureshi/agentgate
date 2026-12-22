// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"encoding/json"
	"slices"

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

// UnsupportedProtocolVersionError returns the modern-era error for a request
// whose protocol version cannot be used with this MCP server: code -32022 with
// data {"supported":[...],"requested":"..."}.
//
// supported holds the versions known to work with this MCP server: those the
// server named itself. The list in the error is reduced to revisions AgentGate
// supports, newest first, and never holds requested, because clients pick a
// version from it and retry. It can be empty. Never send this error for a
// legacy server: a client reads it as proof of a modern one and does not fall
// back to initialize.
//
// Both arguments are untrusted. Only entries of the version table reach the
// list; requested is cut to MaxVersionBytes and replaced by "invalid" when it
// holds anything but printable ASCII.
func UnsupportedProtocolVersionError(requested string, supported []string) *jsonrpc.Error {
	return jsonrpc.NewError(CodeUnsupportedProtocolVersion, "unsupported protocol version", versionData(requested, supported))
}

func versionData(requested string, supported []string) json.RawMessage {
	out := []byte(`{"supported":[`)
	first := true
	for _, v := range versions {
		if !v.Supported || v.Version == requested || !slices.Contains(supported, v.Version) {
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
