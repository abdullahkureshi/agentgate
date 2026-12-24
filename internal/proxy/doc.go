// SPDX-License-Identifier: Apache-2.0

// Package proxy maps MCP messages to pipeline calls and back.
//
// The functions here have no transport and no state; stdio and Streamable HTTP
// share them. A transport calls them in this order:
//
//   - [NewCall] checks a parsed message (version, era, shape) and builds the
//     [pipeline.CallContext]. A message that it refuses is never forwarded.
//   - [NewForwarder] wraps the transport's [SendFunc], which sends what
//     [UpstreamRequest] or [UpstreamCancel] built. It checks the answer of the
//     MCP server before the pipeline sees it.
//   - [Response] turns the outcome into the JSON-RPC response.
//
// Three messages never pass the pipeline, because no agent sent them: the probe
// ([NewProbe], [ProbeResult]), progress of a running call ([Progress]) and the
// answer to a request of the MCP server ([AnswerServer]). The gateway writes each
// of them itself. internal/proxy/relay has the state and calls all of this.
//
// Payloads are rewritten in two places only: requests in NewCall, before the
// pipeline runs, and results in the Forwarder, before it returns. So the bytes
// that the stages inspect are the bytes that are sent. The rules come from
// ADR-005 in docs/adr.
package proxy
