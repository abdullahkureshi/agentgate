// SPDX-License-Identifier: Apache-2.0

// Package mcp provides read-only typed views of the Model Context Protocol
// messages AgentGate inspects, built on the strict parser in
// internal/proxy/jsonrpc.
//
// # Protocol eras
//
// AgentGate is dual-era. It supports MCP 2026-07-28 ("modern": stateless,
// no initialize handshake, protocol version and client capabilities in every
// request's _meta) and 2025-11-25 and 2025-06-18 ("legacy": initialize
// handshake, version negotiated once per connection). The version table is
// data ([Versions]); [Classify] and [ResolveProtocolVersion] tell the eras
// apart, and [AcceptsVersion] checks a version together with its era. The
// parser stays stateless: the caller passes in the version a legacy connection
// negotiated.
//
// # Views
//
// Each decoder takes the raw params or result of a message and returns a
// view or an error with a fixed message:
//
//   - params decoders ([DecodeInitializeParams], [DecodeDiscoverParams],
//     [DecodeListToolsParams], [DecodeCallToolParams]) return an
//     error that holds a -32602 *jsonrpc.Error (use errors.As), which the
//     caller can send back to the client;
//   - result decoders ([DecodeInitializeResult], [DecodeDiscoverResult],
//     [DecodeListToolsResult], [DecodeCallToolResult],
//     [DecodeInputRequiredResult]) return a *ResultError. Results come from
//     the upstream server, so the caller reports an upstream protocol error
//     and never relays the upstream's text;
//   - [DecodeProgressParams] reads only the token and the numbers of a
//     notifications/progress, which comes from the upstream server too.
//
// Every view sits on an [Object]: the members of a JSON object in input
// order, with their bytes exactly as received. Unknown and future members
// (icons, execution, task, extensions, _meta) are kept, and re-serialising
// an unmodified view writes them back unchanged. [Object.With] returns a
// modified copy for later redaction and filtering stages.
//
// Member names are matched exactly. A member that differs from a name the view
// recognises only in case ("Name" beside or instead of "name") is an error at
// every level the view reads, because a peer that ignores case would act on a
// value AgentGate did not inspect. Free-form values (arguments, JSON Schemas,
// structuredContent, inputResponses, inputRequests and client capabilities)
// are not restricted.
//
// A result has one meaning. Every result decoder rejects a resultType that is
// unknown or not its own, and every member that the supported MCP revisions
// define for another type of result (content in an input_required result, or
// inputRequests beside content). A peer that tells results apart in another way
// would otherwise use a member AgentGate never exposed. The exception are common
// words such as status and description in a complete result, which servers add
// to their own results and which carry no second meaning there.
//
// Views never decode base64 data, resolve URIs or validate JSON Schemas.
// Content that reaches the model, such as instructions, tool descriptions,
// content blocks and input requests, is exposed so detectors can scan it. The
// message and data of an error response from an upstream server are untrusted
// in the same way; see jsonrpc.Error.
//
// The package imports only internal/proxy/jsonrpc and the standard library.
package mcp
