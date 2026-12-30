# Agents and access

Two sections of `gateway.yaml` decide who may call which tool (FR-02): `agents` lists the agents and the hashes of their keys, `access` lists what they may do. All fields are in the [configuration reference](configuration.md#agents). A complete example is [`examples/agents.yaml`](../examples/agents.yaml).

> **Status:** both checks work with `agentgate stdio`. How a client passes its key over HTTP is part of T-06.

## Add an agent

1. Make a key:

   ```bash
   agentgate key generate
   ```

   It prints the key, which starts with `agk_`, and `key_sha256`, its hash. The key is not stored and cannot be shown again.

2. Give the key to the agent, for example through a secret manager. Never write it in `gateway.yaml`: a key anywhere in the file, also in a comment, is an error that names the line.
3. Put the hash in the file:

   ```yaml
   agents:
     - name: claude-code
       groups: [developers]
       key_sha256: ["<the printed hash>"]
   ```

> **Warning:** never hash a password or anything else that a person chose. The hash is SHA-256 without a salt. That is safe for a key with 256 random bits, but a password can often be guessed from its hash quickly.

Without agents, every call is denied. Authentication is enforced in shadow mode too. A missing, empty, unknown or over-long key (more than 512 bytes) always gets the same answer.

### Pass the key on stdio

`agentgate stdio` takes the key of its client from one of two places, and does not start when both or none are given:

- the environment variable `AGENTGATE_KEY`,
- a file, with `--key-file <path>`. It has at most 4 KiB. One line end at the end is ignored, everything else belongs to the key. On Unix, the group and others must not have access to it (mode `0600`).

There is no option for the key itself, because other programs can read command lines. The gateway does not pass the key on to the MCP server. An unknown key does not stop the start: every call is denied and recorded. A complete example is in the [guide for Claude Code](clients/claude-code.md).

### Rotate a key

An agent can have several hashes. Add the hash of the new key, move the agent to the new key, then remove the old hash. The gateway reads the file when it starts, so each change of the file needs a restart.

If a key leaked, remove its hash first.

## Allow and deny tools

```yaml
access:
  default: deny
  rules:
    - id: read-code
      agents: ["*"]
      servers: [github]
      tools: [search_code, "get_*"]
      action: allow
    - id: no-secret-alerts
      agents: ["*"]
      servers: [github]
      tools: ["get_secret_*"]
      action: deny
```

- A rule applies when the agent, the server and the tool each match one entry of its lists. All three lists are required; write `["*"]` for "all".
- **A deny rule always wins**, wherever it is in the file. The order of the rules does not matter.
- A tool that no rule names gets `default`, which is `deny` unless you change it.

An entry is one of these:

| Entry | Matches |
| --- | --- |
| `get_issue` | this name |
| `get_*` | every name that starts with `get_`, and `get_` itself |
| `*` | every name |

A `*` anywhere else is an error. There are no regular expressions.

### Upper and lower case

**Deny rules ignore the case of tool names, allow rules do not.** A deny rule for `delete_*` also denies `Delete_repo` and `DELETE_REPO`, because an MCP server that ignores case would run the denied tool. An allow rule for `read_file` does not allow `Read_file`. Agent and server names are always case-sensitive.

So if a server has two tools whose names differ only by case, you cannot deny just one of them: a deny rule for one denies both. To allow only one, use `default: deny` and allow that name.

Case variants are the pairs of Unicode simple case folding, for example `K` and the Kelvin sign (U+212A). Other lookalikes are different names, for example a Cyrillic `а`, `ß` and `ss`, or `é` written as one character and as `e` with a combining accent. A deny rule for one does not cover the other.

Prefer `default: deny` with a list of allowed tools. The gateway logs a warning at startup for `default: allow` and for each rule that allows `*`.

Write the name as the MCP server reports it, without the server name: `push_files`, not `github/push_files`. The configuration check finds agents and servers that do not exist, but it cannot know the tools of a server.

A call with a tool name that is empty or has spaces, `*`, control characters or invisible characters is always denied, because no deny rule could name it. Invisible characters include variation selectors (such as U+FE0F), fillers (such as U+3164) and everything else that Unicode marks as ignorable. Some Persian, Sinhala and emoji names need such characters (U+200C, U+200D, U+FE0F); tools with these names cannot be called through the gateway. A pattern with such a character is an error.

## What the agent sees

A denied call gets a JSON-RPC error that names the tool and the rule. The audit log (T-07) gets the same rule and reason.

```json
{"code": -31001, "message": "blocked: access rule \"no-secret-alerts\" denies tool \"get_secret_alert\"", "data": {"rule": "access.no-secret-alerts", "trace_id": "..."}}
```

| Rule in `data.rule` | Meaning |
| --- | --- |
| `identity.unauthenticated` | No key, or a key that belongs to no agent |
| `access.<id>` | The deny rule with this ID |
| `tools.unlisted` | No rule allows the tool, and the default is `deny` |
| `tools.invalid_name` | No rule can name this tool |

`tools/list` works for an agent that may call at least one tool of the server. Tools that it may not call are removed from the list, by the same matching rules; the audit event then has the decision `redact`, usually with the rule `tools.hidden`. `tools.hidden` does not mean that content was masked, and it is missing when another check changed the same list first; masked content is in the detections of the audit event. This only helps the agent to plan. The check happens at each call.

In shadow mode the access list blocks and hides nothing; the outcome says what enforce mode would do.
