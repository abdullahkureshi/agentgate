# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project will adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first release.

## [Unreleased]

### Added

- Repository skeleton: Go module `github.com/abdullahkureshi/agentgate`, the folder layout from the spec, Apache-2.0 licence, `.gitignore`, `.gitattributes`, `.editorconfig`, `.gitleaks.toml` and `.golangci.yml` (T-00).
- `agentgate --version` prints `agentgate <version>`. The version is set at build time with `-ldflags "-X main.version=..."` and is `dev` otherwise (T-00).
- `agentgate` rejects unexpected positional arguments, for example `agentgate --version extra`: it names them on stderr, prints usage and exits with code 2 (T-00).
- Makefile targets: `lint` (golangci-lint with gofmt, and actionlint on the workflows), `test` (`go test -race ./...`), `version-check` (checks that `-ldflags` sets the version), `fuzz` and `help`, the default target (T-00).
- CI workflow for pull requests and pushes to `main`: lint, race tests with the version check, Gitleaks and Semgrep (`p/default`, `p/golang`). Actions are pinned by commit SHA, the Semgrep container by digest, and every job has read-only permissions (T-00).
- Dependabot configuration for GitHub Actions and Go modules: weekly, only for versions published at least 7 days earlier (T-00).
- Architecture overview `docs/ARCHITECTURE.md`: components, trust boundaries, the seven-stage decision sequence, the package map and import rules, data flow per MCP method, scaling and the latency budget (T-01).
- Architecture Decision Records in `docs/adr/`: ADR-001 Go for the data path, ADR-002 OPA as the embedded policy engine, ADR-003 fail closed by default with a time-boxed fail-open switch, ADR-004 the interceptor pipeline and decision model (T-01).
- Configuration loading in `internal/config`: reads `gateway.yaml` (at most 1 MiB), validates it against `schemas/gateway.schema.json` (JSON Schema draft 2020-12) and cross-field rules, applies defaults (`mode: enforce`) and reports every problem with its field path, for example `upstreams[1].url: required when transport is http`. Unknown keys are errors (T-03).
- Secret fields (`upstreams[].token`, `approvals.webhook_url`, `approvals.signing_secret`) take only a `${ENV_NAME}` reference that is read from the environment; inline secrets, unset variables, `${...}` in other fields and credentials in upstream URLs and `policy.bundle` (user info, the scp form `user:password@host:path`, or query parameters such as `access_token`) are rejected, and error messages never contain a secret value (T-03).
- Secure limits and defaults in the configuration: a limit of 0 is an error and never means unlimited, every detector is `required` by default as in ADR-003, and `audit.sinks` must include a primary audit sink (T-03, T-07).
- `fail_open` switch from ADR-003: requires a reason and an `until` at most 7 days after startup (T-03).
- `agentgate config validate <file>` prints `OK` or every problem and exits 2 for an invalid file (T-03).
- `examples/gateway.yaml` (the example from the specification) and the configuration reference `docs/configuration.md` (T-03).
- `internal/proxy/jsonrpc`: strict JSON-RPC 2.0 parser and encoder with size (1 MiB by default), depth and batch limits. It rejects duplicate keys, invalid UTF-8 and other input that two parsers could read differently, and keeps IDs, `params` and `result` byte-exact. Encoded messages are always one line: raw line breaks between tokens become spaces, so one message cannot become several on stdio (T-02).
- `internal/mcp`: typed views of `initialize`, `server/discover`, `tools/list` and `tools/call` for MCP 2026-07-28, 2025-11-25 and 2025-06-18, with `_meta` accessors, protocol era classification, a version check that includes the era, and the unsupported-version error. Unknown members are preserved, but case variants of recognised members (`Name` for `name`) are rejected, and so are results that carry an unknown `resultType` or members of another type of result (T-02).
- `make fuzz` runs the `FuzzParse`, `FuzzViews`, `FuzzNewCall`, `FuzzLoad`, `FuzzLineReader` and `FuzzVerify` fuzz targets, 30 s each by default; set `FUZZTIME` to change it (T-02, T-04, T-05, T-07).
- ADR-005 on MCP protocol eras: which MCP versions work together through the gateway, version errors, gateway-made session keys, header and body checks, and what v1 refuses (T-04).
- `internal/pipeline`: the interceptor pipeline and decision model of ADR-004. It runs the stages in a fixed order, merges their decisions and fails closed on errors, panics, cancelled calls and failed audit writes. It has shadow mode, time-boxed fail-open for unavailable dependencies, redaction and approvals (T-04).
- `internal/proxy`: the steps that both transports will share: version and era checks for a parsed MCP message, the request for the MCP server, checks and rewrites of its answer, and the JSON-RPC response for the client. Error text of an MCP server is never passed on (T-04).
- Agents with static keys: the `agents` section holds names, groups and SHA-256 hashes of keys, several per agent for rotation. `internal/identity` checks the key of every call in constant time, and every refusal looks the same. A key anywhere in `gateway.yaml`, also in a comment, is an error that names the line and does not repeat the key (T-08).
- Tool allow and deny list: the `access` section with rules per agent, server and tool, exact names or a prefix with `*`. A deny rule always wins and ignores the case of tool names; allow rules are case-sensitive. Tools that no rule names are denied by default. Tool names with invisible characters, such as variation selectors, are always denied. The error names the tool and the rule. Tools that an agent may not call are removed from `tools/list` (T-08).
- `agentgate key generate` prints a new agent key with 256 random bits and its hash. The Gitleaks configuration of this repository finds such keys (T-08).
- Guide `docs/agents-and-access.md` and `examples/agents.yaml` (T-08).
- Prompt injection signatures: 54 rules in nine categories for arguments, tool results, tool definitions and server instructions. Text is normalised first (NFKC, invisible characters, look-alike letters, HTML entities, percent escapes, JSON in strings, base64 up to three levels). Texts with JSON escapes, HTML tags or terminal codes are scanned in each way they can be read. Findings hold the rule, the category, the score and the place, never the matched text. Content that cannot be scanned completely is denied. `detectors.injection` sets the threshold and the action. Nothing runs the scanners until the transports exist (T-10).
- `agentgate stdio` checks arguments, results, tool definitions and server instructions for prompt injection. This is on by default; `detectors.injection.timeout_ms` limits the time for all scans of one call, 2000 ms by default, and a call that needs longer is denied with `detect.timeout`. While the detector is on, a result over 1 MiB is denied (T-10).
- Rule pack `rules/injection`, built into the binary, with the schema `schemas/injection-rules.schema.json`. An invalid pack stops the gateway (T-10).
- Guides `docs/detection.md`, with the known limits and false positives, and `docs/injection-rules.md` (T-10).
- `make fuzz` also runs `FuzzNormalise`, `FuzzScan` and `FuzzScanner` (T-10).
- `make lint` enforces the import rules between packages with `depguard` (T-04).
- `internal/audit`: the audit log. One JSON line per call with trace ID, agent, tool, decision, rule, detections and latency, linked by a SHA-256 hash chain. It never holds payloads, credentials or text of an MCP server. Each chain begins with a `chain_start` event, so a sink that is broken from the start is found before the first call. When the log cannot be written, calls are denied until a write succeeds. See `agentgate stdio` for its use (T-07).
- `agentgate audit verify <file>` checks the hash chains of an audit log, names the line of every problem and exits 2 when the log is broken or empty. Lines that a cut-off write left are reported as `INCOMPLETE` with exit code 3 when nothing else is wrong. `--expect-last <hash>` compares the end of a chain with a hash stored elsewhere (T-07).
- Audit sink `file` with `audit.file.path`, as an alternative to `stdout` or next to it. One process per file, enforced by a lock. On Unix, calls are denied while the file is renamed, deleted or replaced. `audit.log_payloads: true` is now an error, because payloads are never logged (T-07).
- `docs/audit.md`: event format, sinks, verification, and what an unkeyed hash chain does not prove (T-07).
- `agentgate stdio --config <file>` runs one MCP server on stdio behind the gateway. A client such as Claude Code starts it in place of the server. It checks the agent's key and the access rules and writes an audit event for every call, for MCP 2025-06-18, 2025-11-25 and 2026-07-28. It does not look for secrets and personal data yet. The key comes from `AGENTGATE_KEY` or `--key-file` and never reaches the MCP server (T-05).
- The gateway does not start with a setting that this version cannot honour, for example a detector that it does not have, a policy bundle or the `stdout` audit sink on stdio (T-05).
- The MCP server runs without a shell, with a short list of environment variables, and is ended together with the processes it started. On Unix, a process that makes its own session gets away, and when the gateway is killed by force, Linux ends only the server itself and macOS nothing ([ADR-006](docs/adr/ADR-006-stdio-gateway-process.md)). Its standard error goes to the gateway's log, bounded and escaped. When it ends or takes no more messages, the gateway ends with exit code 1 (T-05).
- Configuration: `upstreams[].env` and `upstreams[].cwd` for stdio servers, `audit.file.dir` for one audit file per process, and `limits.max_request_bytes`, `max_response_bytes` and `max_concurrent_calls` (T-05).
- Guide `docs/clients/claude-code.md`, `examples/stdio.yaml` and ADR-006 on the stdio gateway process (T-05).
- CI job that runs the tests on Windows (T-05).

### Changed

- `internal/mcp`: results may carry the common members `description`, `status`, `statusMessage`, `createdAt`, `lastUpdatedAt`, `ttl` and `pollInterval`, which real servers add. `toolResult`, the form of MCP 2024-10-07, is refused (T-05).
