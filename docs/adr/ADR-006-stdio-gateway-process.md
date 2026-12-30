# ADR-006: One gateway process per stdio connection, and no restart

- **Status:** Accepted
- **Date:** 2026-12-30
- **Spec:** "System architecture", "Functional requirements" (FR-01, FR-04), "Threat model" (denial of service, elevation of privilege)
- **Supersedes:** - (amends [ADR-004](ADR-004-interceptor-pipeline.md) and [ADR-005](ADR-005-mcp-protocol-eras.md), see [Amendments](#amendments))

## Context

On stdio, an MCP client starts its server as a child process and talks to it over standard input and output. To be in between, the gateway takes the place of the server and starts the real one.

- A client starts one process per configured server, and often one set per session. Several gateways therefore run side by side on one machine.
- A server of the legacy era has state in its process, which `initialize` made.
- Clients stop a server quickly. Claude Code sends SIGINT, SIGTERM after 100 ms and SIGKILL after another 400 ms; on Windows it closes the input and ends the process tree after 300 ms ([documentation](https://code.claude.com/docs/en/mcp)).
- The client chooses the current directory and the environment of the gateway. The directory is often a cloned repository that nobody has reviewed.
- MCP clients rarely show what a server writes to standard error, so a warning there is easily missed.

## Decision

1. **One process serves one connection and one MCP server.** `agentgate stdio --config <file> [--server <name>]`. It ends when the client or the server ends.
2. **The gateway never restarts the server.** When the server ends, the running calls get `upstream.unavailable` and their audit events, and the gateway exits with code 1. The client decides whether to start again.
3. **A setting that this version cannot honour stops the start**, with the path of the field and exit code 2: a required detector, `policy`, rate limits, `approvals`, `pin_file`, and an audit sink other than `file`. The `stdout` sink is refused because standard output carries MCP messages. An optional detector (`required: false`) that does not exist is a warning.
4. **The server gets as little as possible.** No shell: the program is an absolute path or a name in `PATH`, and batch files are refused on Windows, because Windows runs them in a shell. Its environment is a short list of variables plus `upstreams[].env`. Its directory is that of `gateway.yaml` or `upstreams[].cwd`. The start fails when the agent key would be in its arguments or environment.
5. **No process is left behind.** Windows: a job object that ends its processes when it is closed; the server starts suspended and runs only after it is in the job. Unix: a session with a process group of its own that is killed at the end; on Linux also a signal to the server when the gateway dies. On other systems the server is not started.
6. **Everything is bounded:** the size of messages, running calls, the time per call, invalid lines of the server (100), log lines that wait, and each step of the shutdown. The code that reads from the server never waits for anything else, so neither a slow client nor a slow log can block it.
   - **The end of the client is noticed at once, or about one second later.** While a notification waits for the server, the gateway reads on and keeps up to 32 messages. When 32 wait, it stops reading for up to one second per notification, so that a burst of messages loses nothing when the server is healthy. After that second it refuses requests (`gateway.too_many_calls`) and drops notifications, cancellations included; each one has a line in the log. A server that is slow but takes every notification within the second makes the client wait instead, so the end is then noticed when the messages before it had their turn.
   - **Exception: a client that does not read its answers.** Refusals are never dropped, so the gateway waits until the client takes them and notices the end of the input only then. The memory stays bounded, and a signal, the end of the server or a closed standard output still ends the gateway in a fixed time.
   - **A server that takes no more messages counts as ended** (point 2), although its process lives. That is a server that closed its input, one second after a write failed, and a server that leaves a message in the pipe for `request_timeout_seconds` plus 30 seconds. A slow server is not affected: each part of a message that it reads starts the time again.
7. **Shutdown:** take no more messages, let running calls and the messages that were already read have 100 ms, then cancel the calls and drop the rest, write their audit events and answers, stop the server, close the audit log. After a signal the calls are cancelled at once and the server gets 150 ms per step.
8. **What does not depend on the transport is in `internal/proxy/relay`,** behind the interface `Link`: era and version of the connection, the probe, slots for running calls, request IDs, cancellation. A request whose ID belongs to one that still runs or waits is refused with a null ID, because the client would take an answer with the real ID for the answer to the first request. T-06 adds a `Link` for HTTP. `internal/gateway/stages.go` is the one place that decides which stages run.

The probe of ADR-005 and two protocol rules are the only messages that do not pass the pipeline: progress, rebuilt from its token and numbers, and the answers of the gateway to requests of a legacy server (`{}` for `ping`, -32601 for everything else).

## Amendments

| Rule before | Now |
| --- | --- |
| ADR-004: T-05 and T-06 add a circuit breaker per upstream | Only T-06. On stdio a dead server ends the gateway, and a server that hangs is bounded by the timeout and the slots. A breaker is useful for a server that many clients share |
| ADR-005, rule 3: after a timeout the gateway probes again | On stdio the end of the wait (10 seconds) does not end the probe. A pipe loses nothing, so asking twice brings nothing; the answer counts whenever it comes. Back-off applies when the probe itself failed |
| ADR-005, open: the timeout of the probe | 10 seconds. Claude Code gives a server 30 seconds to start, so there is time left to fall back |

## Consequences

**Positive**

- A crash of the server looks the same to the client as without a gateway. There is no replayed handshake and no crash loop.
- The gateway for one server never reads the secrets of another one.
- Nobody runs with less protection than the configuration says.

**Negative**

- Each process has an audit file and a hash chain of its own (`audit.file.dir`), and nothing deletes them.
- Limits count per process. The budgets of T-12 would start at zero in every session; they need state that processes share (T-18) or a warning.
- `examples/gateway.yaml` does not start until its detectors, policy, limits and approvals exist. `examples/stdio.yaml` does.
- `npx` and similar batch files do not work on Windows; [the guide](../clients/claude-code.md#windows) has another way.
- A client that does not start a server again needs a manual reconnect.
- On Unix, a process that the server puts into a session of its own gets away. When the gateway is killed with SIGKILL, Linux ends only the server itself and macOS nothing. A container closes this gap (T-13).
- The gateway, the client and the server run as the same user. The boundary holds for MCP messages, not for the operating system.

**Follow-up**

- **T-06:** circuit breaker, read deadlines and `/readyz` for HTTP. stdio has no read deadline: an idle client is normal, and one process serves one client.
- **T-11:** put the detectors for secrets and personal data into `internal/gateway/stages.go`. The one for prompt injection is there (T-10).
- **T-14:** record what Cursor and VS Code send.

## Alternatives considered

| Option | Why not chosen |
| --- | --- |
| Restart the server and replay the handshake | The client does not know about the new process, which may offer other tools or another version. Needs a back-off and a limit for crash loops, which clients already have |
| A daemon that small stdio programs connect to | One audit file and shared limits, but also a local listener to authenticate and a service to install. Possible later on top of T-06 |
| All servers in one process, with prefixes for the tools | Changes the names of the tools, so rules and pins no longer match the names of the server |
| Only warn about settings that do not work yet | Nobody sees the warning, and the gateway protects less than its file says |
| Send the `stdout` audit sink to standard error | Mixes events with the log, and clients throw standard error away |
| Run batch files on Windows with careful quoting | The quoting rules of `cmd.exe` are a known source of command injection |
