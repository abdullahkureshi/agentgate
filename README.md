# AgentGate

An open-source, self-hosted security gateway that sits between AI agents and MCP servers and enforces policy on every tool call.

> **Pre-alpha, work in progress. Not ready for production.** `agentgate stdio` runs one MCP server on stdio behind the gateway. It checks the key of the agent, allows or denies tools by name, looks for known prompt injection phrasing in calls, results and tool definitions, and writes a hash-chained audit log. The injection rules are signatures: they miss paraphrases, see [what is not detected](docs/detection.md#what-is-not-detected). **Still missing:** detection of secrets and personal data, the ML classifier for prompt injection, the policy engine, no approvals and no HTTP transport. There are no releases.

## What exists today

Requirements: Go 1.26 or newer. `make test` uses the race detector, so it also needs cgo (`CGO_ENABLED=1`) and a C compiler. `make lint` needs [golangci-lint](https://golangci-lint.run/) 2.16.0 and [actionlint](https://github.com/rhysd/actionlint) 1.7.12 on your `PATH`.

```bash
go run ./cmd/agentgate --version   # prints "agentgate dev"
go run ./cmd/agentgate config validate examples/gateway.yaml   # prints OK or every problem
go run ./cmd/agentgate key generate   # prints a new agent key and its hash
go run ./cmd/agentgate stdio --config gateway.yaml   # runs an MCP server behind the gateway, for a client that starts it
make lint test                     # golangci-lint (with gofmt), actionlint, go test -race
make                               # lists the available targets
```

`agentgate` without `--version`, or with any extra argument, prints usage and exits with code 2. `agentgate config validate` exits with code 2 for an invalid file; the fields and defaults are described in [docs/configuration.md](docs/configuration.md), agents and tool access in [docs/agents-and-access.md](docs/agents-and-access.md), prompt injection detection in [docs/detection.md](docs/detection.md). `agentgate audit verify <file>` checks the hash chains of an audit log, see [docs/audit.md](docs/audit.md).

To put the gateway between Claude Code and an MCP server, follow [docs/clients/claude-code.md](docs/clients/claude-code.md). [`examples/stdio.yaml`](examples/stdio.yaml) is a configuration that works today; `examples/gateway.yaml` shows the complete design and does not start yet.

## Design and plan

- [docs/SPEC.md](docs/SPEC.md): product and engineering specification, including the delivery roadmap. A public roadmap will follow.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, trust boundaries, decision sequence and package map.
- [docs/adr/](docs/adr/README.md): Architecture Decision Records.
- [docs/DECISIONS.md](docs/DECISIONS.md): small design decisions.
- [CHANGELOG.md](CHANGELOG.md): changes not yet released.

## Licence

Licensed under [Apache-2.0](LICENSE).
