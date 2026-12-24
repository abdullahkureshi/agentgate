// SPDX-License-Identifier: Apache-2.0

// Package relay holds what every transport needs between a client and an MCP
// server and what does not depend on bytes, pipes or HTTP: the state of a client
// connection, the era of the server and its probe, the limit on running
// requests, request IDs and cancellation. The rules are in ADR-005.
//
// A transport for clients makes one [Session] per connection and hands every
// message to [Session.Begin] in the order of arrival, then runs the [Call] that
// it gets back. A transport for servers implements [Link].
//
// Nothing here waits while it holds a lock.
package relay
