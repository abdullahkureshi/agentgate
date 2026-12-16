# ADR-001: Go for the data path

- **Status:** Accepted
- **Date:** 2026-12-16
- **Spec:** "System architecture" (component choices), "Security of the gateway itself" (hardening requirements), "Non-functional requirements and SLOs"; FR-01
- **Supersedes:** -

## Context

Every MCP request and every tool result passes through the gateway. The data path therefore decides most of the product's non-functional properties:

- **Latency:** the gateway may add at most 10 ms p95 and 25 ms p99 on the rule-based path.
- **Throughput and footprint:** at least 1,000 tool calls per second per replica on 1 vCPU and 512 MiB; core image under 50 MB; under 256 MiB memory when idle; ready in under 5 s.
- **Security:** the gateway sees every secret and every call, so it is a high-value target. The spec requires a memory-safe language for the data path and allows Python only in the optional ML sidecar.
- **Operations:** a single artefact that runs as a laptop binary, a Docker container and a Kubernetes Deployment, from a distroless, non-root, read-only image.
- **Ecosystem:** the policy engine of choice, OPA ([ADR-002](ADR-002-opa-policy-engine.md)), is a Go library; Prometheus, OpenTelemetry and most Kubernetes tooling have first-class Go clients.

## Decision

The data path (the `agentgate` binary in `cmd/agentgate` and every package under `internal/`) is written in Go, using the minimum version recorded in `go.mod`.

- Prefer the standard library: `net/http`, `crypto/tls`, `encoding/json`, `log/slog`, `context`. Every third-party module needs a stated reason.
- One static binary (`CGO_ENABLED=0` for release builds), so the image can be distroless. Tests use the race detector, which needs cgo only at test time.
- Components that need another language run out of process as sidecars and talk to the gateway over a local, authenticated HTTP API: the ML injection classifier (Python, ONNX Runtime; FR-12) and the PII analyser (Presidio; FR-11). The gateway treats them as detectors with timeouts; whether a failure denies the call is set by each detector's `required` flag (see [ADR-003](ADR-003-fail-closed-default.md)).

Whether the gateway uses an MCP SDK or its own wire types is decided by the task that builds the message model (T-02). The gateway needs only the JSON-RPC 2.0 wire format and typed views of a few MCP methods, not a full client or server framework.

## Consequences

**Positive**

- Memory safety without a garbage-collection cost that matters at this budget: Go's GC pauses are well below 1 ms for heaps of this size.
- Goroutines map naturally onto the workload: many concurrent, mostly I/O-bound calls, some of which wait minutes for a human approval (FR-10) without holding an OS thread.
- OPA embeds in-process, so policy evaluation has no network hop.
- Small static binary and image; fast startup; cross-compilation to amd64 and arm64 for the release pipeline.
- Native fuzzing (`go test -fuzz`) for the JSON-RPC parser and normalisers, which the spec's test plan requires.

**Negative**

- No zero-cost abstractions or compile-time memory guarantees like Rust; per-call allocations must be watched with benchmarks to stay inside the latency budget.
- The best NER and ML models are in Python, so PII and ML detection pay for an extra process and a local network hop (accepted: both sit outside the rule-based SLO).
- Some detection libraries exist only for other languages; equivalents must be ported or wrapped.

**Follow-up**

- T-02 and T-10 add Go benchmarks and fuzz targets for the parser and normaliser.
- T-29 measures p95 and p99 latency under load and records them in `BENCHMARKS.md`.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| Rust | Allowed by the spec and faster in the limit, but OPA would need a WASM runtime or a network hop, the Kubernetes and observability ecosystem is thinner, and iteration is slower for a small team. |
| Python (single process) | Not memory-safe in the sense the spec means for C extensions, too slow for 1,000 calls/s on 1 vCPU, and the spec reserves Python for the ML sidecar. |
| TypeScript / Node.js | The reference MCP SDK is in TypeScript, but the runtime is larger, single-threaded per process, and further from the 50 MB image and 10 ms p95 targets. |
| Envoy with an `ext_authz` or WASM filter | Strong proxy core, but MCP is JSON-RPC over stdio as well as HTTP; Envoy cannot proxy stdio, and stateful MCP inspection (sessions, tool pinning, held approvals) would be split across a filter and an external service. |
