// SPDX-License-Identifier: Apache-2.0

// Package audit writes one event per call to a hash-chained log and verifies
// such logs. It provides the primary recorders of stage 7.
//
// # Format
//
// An event is one line: a JSON object in ASCII, followed by a line feed. Its
// last member is "hash": SHA-256 over the exact bytes of the line without that
// member and without the line end. The member "prev_hash" repeats the hash of
// the event before it in the same chain; the first event of a chain has a value
// made from the chain ID. docs/audit.md describes every field.
//
// The chain has no key. It shows a change by someone who does not rewrite the
// rest of the chain; it does not show a rewrite up to the end of the chain or a
// missing end. For those, compare the last hash with a copy that is stored
// elsewhere.
//
// # Recorders
//
// [NewStdout] and [OpenFile] return a [Recorder], a pipeline.PrimaryRecorder.
// Each one has its own chain, which starts with the process and with an event
// "chain_start", so a sink that does not work gives no recorder. A file has one
// recorder at a time. A failed write
// makes Ready fail until a write succeeds. The pipeline also records the calls
// that it denies because of Ready, so the log recovers by itself.
//
// An event never holds arguments, results, credentials, text of an MCP server
// or the place and text of a detector's match.
package audit
