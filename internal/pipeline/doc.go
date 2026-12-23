// SPDX-License-Identifier: Apache-2.0

// Package pipeline runs the gateway's ordered decision stages for each MCP call.
//
// # Chains
//
// A [Pipeline] runs interceptors in the order of their [Stage]: 1 to 5 on the
// request, then the [Forwarder], then stage 6 on the result, then the recorders
// (stage 7). [New] sorts them, so wiring code cannot change the order. Which
// stages run for a method is fixed in one routing table; a method that is not
// in it is denied. ADR-004 and ADR-005 in docs/adr define the rules.
//
// Everything fails closed: an error, a panic, a zero [Decision], a cancelled
// call or a failed audit write is a deny. [Pipeline.Run] sets the deny before
// anything else runs.
//
// # Writing a stage
//
//   - Handle must be safe for concurrent use and must respect ctx. Calls are
//     synchronous: a stage that ignores ctx holds its call.
//   - Return a [Decision] for everything that is about the call: content that
//     cannot be processed is a [Deny] with a rule ID. Return an error only when
//     a dependency is unavailable, and mark it with [Unavailable].
//   - Write only the [CallContext] fields that your stage owns. The pipeline
//     writes the fields of the transport and its own back after every step.
//   - Change the payload only through [Redact]. The bytes of Params, Arguments
//     and Result, and the elements of slices on the CallContext, are read-only:
//     a change in place is not detected.
//   - Never put secrets, matched content or internal error text into
//     Decision.Reason. It is returned to the agent.
//   - Do not keep the CallContext after Handle or Record returns, and do not
//     start a goroutine that uses it afterwards.
//   - Never call runtime.Goexit (in tests, t.FailNow and t.Fatal call it). It
//     ends the goroutine of the call, so nothing is recorded.
//
// The package imports only the standard library.
package pipeline
