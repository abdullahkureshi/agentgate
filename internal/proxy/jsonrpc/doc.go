// SPDX-License-Identifier: Apache-2.0

// Package jsonrpc is AgentGate's strict JSON-RPC 2.0 parser and encoder.
//
// Every message between an agent and an MCP server passes through this
// package, so it is written to be safe against hostile input:
//
//   - The size limit is checked before any byte is decoded. [ReadMessage]
//     reads at most the limit plus one byte, through [io.LimitReader].
//   - The input must be strict JSON: exactly one value, valid UTF-8, no
//     unpaired UTF-16 surrogate escapes, no byte order mark, no duplicate
//     object keys at any depth and no nesting deeper than the depth limit.
//     The standard library's encoding/json accepts all of these silently, and
//     a gateway that inspects different data than the upstream server
//     executes can be bypassed (a parser differential). Each violation is a
//     -32700 parse error.
//   - Envelope members are matched case-sensitively, "jsonrpc" must be the
//     string "2.0", request IDs are strings or integers (never null), and
//     the ID token is kept exactly as received.
//   - params, result and error.data are kept as the exact input bytes and
//     numbers are never converted to float64.
//   - [Encode] writes one line. It copies those bytes unchanged except that a
//     raw CR or LF between tokens becomes a space, so one message can never
//     turn into several on a transport that frames by newline.
//   - Error messages come from a fixed set of templates whose only
//     variables are numbers. They never echo input.
//
// Unknown envelope members are dropped when a message is encoded. JSON-RPC
// 2.0 defines none, and MCP carries its extensions inside params or result.
//
// Batches are parsed completely, element by element. Whether a batch is
// accepted is the caller's decision; for every MCP revision AgentGate
// supports, the answer is no (see [RejectBatch]).
//
// The package imports only the standard library, keeps no global mutable
// state and is safe for concurrent use.
package jsonrpc
