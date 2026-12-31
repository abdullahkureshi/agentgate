# Audit log

AgentGate writes one audit event for every call that reaches the pipeline, allowed or not (FR-04). The events form a hash chain, and `agentgate audit verify` finds the line where a chain was broken.

> **Status:** T-07 builds the events, the `stdout` and `file` sinks and the verifier (`internal/audit`). `agentgate stdio` uses the `file` sink. Export to a SIEM comes with T-23.

A message that the transport refuses before stage 1, for example malformed JSON-RPC, is in the gateway's log and not in the audit log ([ADR-005](adr/ADR-005-mcp-protocol-eras.md)).

## Sinks

Set the sinks in [`gateway.yaml`](configuration.md#audit):

```yaml
audit:
  sinks: [file]
  file: { path: /var/log/agentgate/audit.log }
```

`stdout` and `file` are **primary** sinks and at least one is required. With both, each one gets every event and has its own chain.

- **A sink that fails stops the calls.** A call whose event cannot be written gets a deny. After that the sink counts as not ready, and calls are denied before they reach an MCP server, also in shadow mode and under fail-open. The denied calls are still recorded, so the gateway works again as soon as one write succeeds. The first event after a failure has `events_lost`, the number of events that are missing. The gateway's log says when the sink fails and when it works again.
- **A sink must work before the first call.** The gateway writes a `chain_start` event to each sink when it opens it. If that fails or takes longer than 2 seconds, the sink does not open and the gateway must not start.
- **What a write failure cannot undo.** If a write fails after the call was forwarded, the agent gets no result, but the MCP server did the work. When a sink breaks while the gateway runs, this can happen to **every call that is in flight at that moment**, not only to one. These calls have no audit event. The gateway's own log has a line for each, with the trace ID: `recorder failed, call denied` and `forwarded: true`. Keep that log too.
- **A gateway that is killed by force records nothing more.** The event of a call is written when the call ends, so a call that is still running at that moment has no event, although the MCP server may have done the work.
- **An event can say more than the agent got.** If a write takes longer than 2 seconds, or a second recorder fails, the agent gets a deny although the event may say `allow`.
- **An event does not say whether a denied call reached the MCP server.** A call that was cancelled, or whose result was denied, can look like one that was denied before. `latency_ms.upstream` above 0 shows that it was forwarded; 0 does not prove the opposite.
- **Durability.** Each event is handed to the operating system in one write. It survives a crash of the gateway. It is not synced to the disk one by one, so a crash of the machine can lose the last events.

### The file

- Opened for appending only and created with mode `0600`. The directory must exist.
- Refused: a symbolic link, anything that is not a regular file, and on Unix a file that the group or others can write. A symbolic link in the path of the directory is followed, so protect the directory too. The owner of an existing file is not checked: a gateway that runs as root accepts a file of another user, who can then change it. On Windows, access rights are not checked; set them on the directory.
- Every start of the gateway appends a new chain. If the last line was cut off by a crash, the gateway ends that line first. `audit verify` then reports it as incomplete.
- **One gateway process per file.** The gateway locks the file and does not start when another process has it (`in use by another process`). Give each replica its own file. The lock ends with the process, also after a crash. Other programs can read the file while the gateway runs, `audit verify` included.
  - On Unix the lock is `flock`. It stops other gateways, not other programs that write to the file. Use a local disk: on a network file system the lock may not work between machines, and a file system that hangs also blocks the calls: the check of the path before each call has no time limit.
  - On Windows nobody else can open the file for writing. A program that already has it open for writing prevents the start.
  - On a system with neither (AIX, Solaris), the file sink does not start.
- **A file that is moved away stops the calls.** On Unix, the gateway checks before each call is forwarded and before each write that the path still names the file it opened. While the file is renamed, deleted or replaced, calls are denied and nothing is written, and the gateway's log says `audit log failed` with the path. Move the same file back or restart the gateway. After the file is back, one more call is denied: its event shows that the log works. Calls that are in flight when the file goes away have no event, as with any failure. Windows does not let anyone rename, delete or empty the open file.

### One file for each process

A client on stdio starts a gateway for each MCP server and each session, and two gateways cannot share a file. Set a directory instead of a path:

```yaml
audit:
  sinks: [file]
  file: { dir: /home/you/.local/state/agentgate }
```

The directory must exist. Each gateway creates `agentgate-<server>-<UTC time>-<random>.log` in it, with one chain. The rules above apply to each file. The gateway never deletes one.

### Rotate the file

The gateway does not rotate the file, does not delete old events, and does not open a new file while it runs. To rotate:

1. Stop the gateway.
2. Move the file, and store the output of `agentgate audit verify` for it (see [below](#what-the-chain-proves-and-what-it-does-not)).
3. Start the gateway. It creates a new file with a new chain, so each file can be verified alone.

Do not use a tool that moves the file first and restarts the gateway later: in between, all calls are denied.

**`copytruncate` is not supported.** It copies the file and then empties it under the running gateway. Events written between the two steps are lost, and the gateway goes on with its chain in the emptied file. That file then does not begin with the start of the chain, so `audit verify` says `BROKEN` (`starts with seq ...`). The gateway does not notice this on Unix. On Windows, emptying the file is refused.

### Standard output

When the gateway talks to an agent over stdio, its standard output carries MCP messages. `agentgate stdio` does not start with the `stdout` sink. The gateway's own log must not go to standard output when `stdout` is a sink, because `audit verify` reports every line that is not an event. For the same reason, do not send the output of several gateways to one file.

Container runtimes rotate standard output. The second part of such a log begins in the middle of a chain and is `BROKEN` when it is verified alone. Join all parts in their order first, and make sure that the lines are the raw output: some runtimes put a time stamp in front of each line.

```bash
cat audit.log.2 audit.log.1 audit.log > joined.log
agentgate audit verify joined.log
```

## Event

One event is one line of ASCII: a JSON object and a line feed. Every other character is a `\u` escape, so no value can start a new line or control a terminal. This example is shown on several lines:

```json
{
  "chain_id": "c-5f0c1b7e9a3d4c2e8b6f7a1d0e9c8b7a",
  "seq": 42,
  "time": "2026-12-24T09:14:22.481Z",
  "event": "tool_call",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "request_id": "7",
  "method": "tools/call",
  "protocol_version": "2025-11-25",
  "actor": { "user": "alice@example.com", "agent": "claude-code", "session": "s-81f2" },
  "target": { "server": "github", "tool": "push_files", "tool_hash": "sha256:9c1e..." },
  "mode": "enforce",
  "outcome": "deny",
  "decision": "deny",
  "rule": "tools.unlisted",
  "reason": "tool is not on the allow list",
  "fail_open": false,
  "detections": [
    { "type": "secrets", "rule": "aws-access-key", "label": "aws_access_key", "score": 1, "action": "redact" }
  ],
  "risk_score": 0.42,
  "latency_ms": { "gateway": 4.1, "upstream": 0 },
  "prev_hash": "sha256:77ab...",
  "hash": "sha256:1f3c..."
}
```

The first event of every chain is not a call. It says that a gateway started and that the sink worked:

```json
{
  "chain_id": "c-5f0c1b7e9a3d4c2e8b6f7a1d0e9c8b7a",
  "seq": 1,
  "time": "2026-12-24T09:12:01.007Z",
  "event": "chain_start",
  "mode": "enforce",
  "gateway_version": "v0.1.0",
  "prev_hash": "sha256:5d02...",
  "hash": "sha256:c37e..."
}
```

It has only these members. The first call has `seq` 2.

| Member | Meaning |
| --- | --- |
| `chain_id` | Random ID of the chain: one per start of the gateway and sink. |
| `seq` | Number of the event in its chain, from 1. |
| `events_lost` | Events that could not be written just before this one. Left out when 0. |
| `time` | When the event was written, UTC. |
| `event` | `chain_start` for the first event of a chain, `tool_call` for `tools/call`, `mcp_message` for every other method. |
| `gateway_version` | Version of the gateway, `unknown` when it was not set. Only in `chain_start`. |
| `trace_id`, `request_id` | The gateway's trace ID and the JSON-RPC ID from the client. `request_id` is left out for a notification. |
| `method`, `notification`, `protocol_version` | The MCP message. `notification` is only there when `true`. |
| `actor` | User, agent and session key. Empty when authentication failed. |
| `target` | MCP server, tool and pinned hash of the tool definition (when known). |
| `mode` | `enforce` or `shadow`. |
| `outcome` | What happened to the call: `allow`, `deny`, or `upstream_error` when the MCP server failed. An upstream error is not a policy decision. |
| `decision` | The enforced decision: `allow`, `redact` or `deny`. A call that a person approved has `allow` or `redact`, and `approved_by`. `redact` with the rule `tools.hidden` means that tools were removed from `tools/list` ([Agents and access](agents-and-access.md)), not that content was masked; masked content is in `detections`. |
| `rule`, `reason` | Rule of the decision and the text for the agent. Empty for `allow`. |
| `evaluated` | `decision`, `rule` and `reason` that enforce mode would have had. Only there when shadow mode or fail-open changed the verdict or the rule. A `would_deny` is `evaluated.decision: deny`, also when the call was forwarded and then failed (`outcome: upstream_error`, or `deny` with the rule `gateway.cancelled`). For a call that failed, a would-be redaction or approval is not kept. |
| `fail_open` | `true` when the fail-open switch let the call through. |
| `approved_by` | Who approved the call. |
| `detections` | At most 32 findings; `detections_omitted` counts the rest, and the most severe actions are kept. `unavailable: true` marks an optional detector that did not run. |
| `risk_score` | Highest risk score of the call, 0 to 1. |
| `latency_ms` | Time in the gateway, at the MCP server, and waiting for approval (`approval`, when not 0). |
| `upstream_code` | JSON-RPC error code of the MCP server. |
| `mitre_atlas` | MITRE ATLAS techniques: `AML.T0051` when a finding has the label `prompt_injection` or `prompt_injection.<category>`. |
| `truncated` | Names of members that were cut because they were too long. |

**Never in an event:** arguments, results, credentials, text of an MCP server, error text of a detector, and the text or place of a match. The place would name members of the arguments. There is no setting that adds payloads: `audit.log_payloads: true` is refused.

The client chooses `request_id`, `method` and the tool name, each cut at 128 bytes. A client that puts a secret there puts it in the log.

## Verify a log

```bash
agentgate audit verify audit.log
```

```text
OK: audit.log: 1207 event(s) in 2 chain(s)
  c-5f0c1b7e9a3d4c2e8b6f7a1d0e9c8b7a events=1200 last=sha256:1f3c...
  c-0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d events=7 last=sha256:e4d1...
```

The counts include the `chain_start` events.

```text
BROKEN: audit.log: 1 problem(s), 1206 intact event(s)
  line 17: the hash does not match the line: the line was changed
```

```text
INCOMPLETE: audit.log: 1 incomplete line(s), 1206 intact event(s) in 2 chain(s)
  line 1200: incomplete: only the start of an event
  Do not trust the content of these lines. Events at the end of their chains can be missing: compare the last hashes with a copy.
  c-5f0c1b7e9a3d4c2e8b6f7a1d0e9c8b7a events=1199 last=sha256:1f3c...
  c-0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d events=7 last=sha256:e4d1...
```

| Exit code | Meaning |
| --- | --- |
| 0 | Every line is an intact event and every chain is complete up to its last line. |
| 3 | `INCOMPLETE`: the only finding is one or more lines that hold just the start of an event. |
| 2 | `BROKEN`: any other problem was found, the file has no intact event, no chain ends with the hash of `--expect-last`, or the command was used wrongly. The first 20 problems are printed with their line numbers. |
| 1 | The file cannot be read. |

- A removed, added or moved event is reported on the first line after the gap where the chain does not fit.
- Lines of several chains may be mixed. Line ends may be CRLF. The file is read once and memory use does not grow with its size.
- If the gateway is running, the last line can be incomplete for a moment. Run the command again.

### Incomplete lines

A write that was cut off by a full disk or a crash of the gateway leaves the start of an event. A line counts as incomplete only when it has no complete hash and is an unfinished JSON object that begins with a `chain_id` and the `seq` that comes next in that chain (or 1 for a chain that is not in the file yet), as far as the line goes. Everything else, for example zero bytes after a crash of the machine, is `BROKEN`.

The verifier cannot know who cut the line, and **nothing in it can be trusted**. The separate result still gives an attacker nothing:

- A line that is cut in the middle of a chain leaves a gap in `seq`. That is a second finding, so the result is `BROKEN`.
- A line that is cut at the end of a chain can hide the last events of that chain. An attacker who can do this can also remove these events completely, and the result is then `OK` (see below). The cut makes the attack easier to see, not harder.
- An incomplete line that somebody adds removes nothing.

So treat exit 3 as "find out why": look for a crash or a full disk at that time, and compare the last hash of that chain with a stored copy.

## What the chain proves, and what it does not

The chain has **no key**. It shows that a line was edited, removed, added or moved by someone who did not rewrite the rest of the chain. It does **not** show:

- a **rewrite up to the end of a chain**: whoever can write the file can change any event and compute the hashes of all events after it again. Changing the last event, or adding events after it, needs only the new hashes of these;
- a **missing end**: a chain without its last events is still a valid, shorter chain. This holds for **every** chain in the file, also the older ones, not only for the end of the file;
- a **missing chain**: all events of one start of the gateway can be removed;
- another **order of the chains** in the file.

To find these, keep the output of `audit verify` or a copy of the events where the gateway's machine cannot change it, and compare the number of chains, the counts and the last hashes. For a file that is no longer written, `--expect-last` does this for one chain and exits 2 if no chain ends with the hash:

```bash
agentgate audit verify --expect-last sha256:<64 hex digits> audit.log
```

## Hash format

For another implementation of the verifier:

- `hash` is always the last member. Remove `,"hash":"sha256:<64 hex digits>"` from the line, and the line end. The hash is SHA-256 over the remaining bytes, exactly as they are. Never decode and encode the JSON.
- `prev_hash` is the `hash` of the event with the previous `seq` in the same chain.
- For `seq` 1, `prev_hash` is SHA-256 over `agentgate-audit-v1`, a line feed and the `chain_id`.
- A line in which one object has the same member name twice is not valid.

The hash of the first line with standard tools:

```bash
head -n 1 audit.log | sed 's/,"hash":"sha256:[0-9a-f]*"}$/}/' | tr -d '\n' | sha256sum
```
