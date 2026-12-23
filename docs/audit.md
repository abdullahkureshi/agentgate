# Audit log

AgentGate writes one audit event for every call that reaches the pipeline, allowed or not (FR-04). The events form a hash chain, and `agentgate audit verify` finds the line where a chain was broken.

> **Status:** T-07 builds the events, the `stdout` and `file` sinks and the verifier (`internal/audit`). The gateway does not run yet (T-05 connects the parts). Export to a SIEM comes with T-23.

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
- **What a write failure cannot undo.** If a write fails after the call was forwarded, the agent gets no result, but the MCP server did the work. A sink that is broken from the start is found by the first write, so this can happen to the first call.
- **An event can say more than the agent got.** If a write takes longer than 2 seconds, or a second recorder fails, the agent gets a deny although the event may say `allow`.
- **Durability.** Each event is handed to the operating system in one write. It survives a crash of the gateway. It is not synced to the disk one by one, so a crash of the machine can lose the last events.

### The file

- Opened for appending only and created with mode `0600`. The directory must exist.
- Refused: a symbolic link, anything that is not a regular file, and on Unix a file that the group or others can write. A symbolic link in the path of the directory is followed, so protect the directory too. On Windows, access rights are not checked; set them on the directory.
- Every start of the gateway appends a new chain. If the last line was cut off by a crash, the gateway ends that line first. `audit verify` then reports it.
- **Do not rotate, rename or delete the file while the gateway runs.** It keeps writing to the file that it opened, also when that file no longer has a name. Stop the gateway, move the file, start it again. The gateway does not delete old events.
- Several processes can append to one file on a local disk. Do not do this on a network file system.

### Standard output

When the gateway talks to an agent over stdio, its standard output carries MCP messages. Use the `file` sink there. The gateway's own log must not go to standard output when `stdout` is a sink, because `audit verify` reports every line that is not an event.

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

| Member | Meaning |
| --- | --- |
| `chain_id` | Random ID of the chain: one per start of the gateway and sink. |
| `seq` | Number of the event in its chain, from 1. |
| `events_lost` | Events that could not be written just before this one. Left out when 0. |
| `time` | When the event was written, UTC. |
| `event` | `tool_call` for `tools/call`, `mcp_message` for every other method. |
| `trace_id`, `request_id` | The gateway's trace ID and the JSON-RPC ID from the client. `request_id` is left out for a notification. |
| `method`, `notification`, `protocol_version` | The MCP message. `notification` is only there when `true`. |
| `actor` | User, agent and session key. Empty when authentication failed. |
| `target` | MCP server, tool and pinned hash of the tool definition (when known). |
| `mode` | `enforce` or `shadow`. |
| `outcome` | What happened to the call: `allow`, `deny`, or `upstream_error` when the MCP server failed. An upstream error is not a policy decision. |
| `decision` | The enforced decision: `allow`, `redact` or `deny`. A call that a person approved has `allow` or `redact`, and `approved_by`. |
| `rule`, `reason` | Rule of the decision and the text for the agent. Empty for `allow`. |
| `evaluated` | `decision`, `rule` and `reason` that enforce mode would have had. Only there when shadow mode or fail-open changed the decision. A `would_deny` is `evaluated.decision: deny`. |
| `fail_open` | `true` when the fail-open switch let the call through. |
| `approved_by` | Who approved the call. |
| `detections` | At most 32 findings; `detections_omitted` counts the rest, and the most severe actions are kept. `unavailable: true` marks an optional detector that did not run. |
| `risk_score` | Highest risk score of the call, 0 to 1. |
| `latency_ms` | Time in the gateway, at the MCP server, and waiting for approval (`approval`, when not 0). |
| `upstream_code` | JSON-RPC error code of the MCP server. |
| `mitre_atlas` | MITRE ATLAS techniques: `AML.T0051` for the label `prompt_injection`. |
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

```text
BROKEN: audit.log: 1 problem(s), 1206 intact event(s)
  line 17: the hash does not match the line: the line was changed
```

| Exit code | Meaning |
| --- | --- |
| 0 | Every line is an intact event and every chain is complete up to its last line. |
| 2 | A problem was found, the file has no events, or the command was used wrongly. The first 20 problems are printed with their line numbers. |
| 1 | The file cannot be read. |

- A removed, added or moved event is reported on the first line after the gap where the chain does not fit.
- Lines of several chains may be mixed. Line ends may be CRLF. The file is read once and memory use does not grow with its size.
- A write that was cut off by a full disk or a crash leaves an incomplete line. It is reported like any other problem, because it cannot be told apart from a change. The events around it are still checked: when it is the only problem, the events before and after it in the same chain still fit together.
- If the gateway is running, the last line can be incomplete for a moment. Run the command again.

## What the chain proves, and what it does not

The chain has **no key**. It shows that a line was edited, removed, added or moved by someone who did not rewrite the rest of the chain. It does **not** show:

- a **full rewrite**: whoever can write the file can compute a new, valid chain;
- a **missing end**: a log without its last events is still a valid, shorter chain;
- a **missing chain**: all events of one start of the gateway can be removed.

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
