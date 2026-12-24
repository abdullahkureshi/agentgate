# AgentGate

An open-source, self-hosted security gateway that sits between AI agents and MCP servers and enforces policy on every tool call.

> **Pre-alpha, work in progress. Not ready for use.** The gateway does not proxy or enforce anything yet. Today the repository holds the project skeleton, the CI workflow and a binary that prints its version, validates a configuration file, makes agent keys and verifies an audit log. There are no releases.

## What exists today

Requirements: Go 1.26 or newer. `make test` uses the race detector, so it also needs cgo (`CGO_ENABLED=1`) and a C compiler. `make lint` needs [golangci-lint](https://golangci-lint.run/) 2.16.0 and [actionlint](https://github.com/rhysd/actionlint) 1.7.12 on your `PATH`.

```bash
go run ./cmd/agentgate --version   # prints "agentgate dev"
go run ./cmd/agentgate config validate examples/gateway.yaml   # prints OK or every problem
go run ./cmd/agentgate key generate   # prints a new agent key and its hash
make lint test                     # golangci-lint (with gofmt), actionlint, go test -race
make                               # lists the available targets
```

`agentgate` without `--version`, or with any extra argument, prints usage and exits with code 2. `agentgate config validate` exits with code 2 for an invalid file; the fields and defaults are described in [docs/configuration.md](docs/configuration.md), agents and tool access in [docs/agents-and-access.md](docs/agents-and-access.md). `agentgate audit verify <file>` checks the hash chains of an audit log, see [docs/audit.md](docs/audit.md).

## Design and plan

- [docs/SPEC.md](docs/SPEC.md): product and engineering specification, including the delivery roadmap. A public roadmap will follow.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, trust boundaries, decision sequence and package map.
- [docs/adr/](docs/adr/README.md): Architecture Decision Records.
- [docs/DECISIONS.md](docs/DECISIONS.md): small design decisions.
- [CHANGELOG.md](CHANGELOG.md): changes not yet released.

## Licence

Licensed under [Apache-2.0](LICENSE).
