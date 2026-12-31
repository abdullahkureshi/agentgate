// SPDX-License-Identifier: Apache-2.0

// Package stdio carries MCP messages over standard input and output: [Serve]
// talks to the client that started the gateway, and [Start] runs an MCP server as
// a child process. The rules that do not depend on pipes are in
// internal/proxy/relay.
//
// Two rules keep the gateway alive when a client or a server misbehaves. The
// goroutine that reads from the server never waits for anything but the server.
// And nobody holds a lock while waiting.
//
// A process that this package starts, with everything that it starts itself, ends
// with the gateway; see [Process.Stop] for the limits of that.
package stdio
