# Configuration (`gateway.yaml`)

AgentGate reads one YAML file, `gateway.yaml`. The file is validated when it is loaded: an invalid file stops the gateway with a list of every problem and its field path (fail closed, [ADR-003](adr/ADR-003-fail-closed-default.md)).

- Schema: [`schemas/gateway.schema.json`](../schemas/gateway.schema.json) (JSON Schema draft 2020-12). Editors with YAML schema support can use it for completion.
- Example: [`examples/gateway.yaml`](../examples/gateway.yaml), the example from the [specification](SPEC.md). It asks for parts that do not exist yet, so the gateway does not start with it. [`examples/stdio.yaml`](../examples/stdio.yaml) does start; [`examples/agents.yaml`](../examples/agents.yaml) shows agents and access rules.
- Go package: `internal/config` (`config.Load`).

> **Status:** some sections are for parts of the gateway that later tasks build (named in the tables). `agentgate config validate` accepts them, but valid does not mean available: see [What does not work yet](#what-does-not-work-yet).

## Check a file

```bash
agentgate config validate gateway.yaml
```

Prints `OK: gateway.yaml is valid` and exits 0, or prints every problem and exits 2. A file that cannot be read exits 1.

The command also reads the variables of the secret fields (see [Secrets](#secrets)), so they must be set. In a CI check, any non-empty placeholder value works.

```text
invalid configuration gateway.yaml: 3 problems
  mode: must be one of "enforce", "shadow"
  upstreams[0].url: required when transport is http
  upstreams[1].name: duplicate upstream name "github" (also used by upstreams[0])
```

Problems are found in two passes. The first checks YAML syntax, the schema (structure, types, allowed values, ranges, unknown keys) and the placement of `${...}` references. The cross-field checks (marked "cross-field" below) run once the first pass is clean.

## What does not work yet

`agentgate stdio` does not start with a setting that it cannot honour, so that nobody relies on a protection that is not there. It names each field and exits with code 2.

| Setting | On `agentgate stdio` |
| --- | --- |
| `detectors.secrets`, `detectors.pii` or `detectors.ml` with `enabled: true` and `required: true` | Refused: these detectors do not exist yet. `secrets` is on by default, so switch it off explicitly. `injection` works |
| `detectors.pii` or `detectors.ml` with `enabled: true` and `required: false` | It starts with a warning in the log, and **this detector checks nothing** |
| `policy`, `approvals`, `limits.default`, `limits.per_agent`, `limits.per_tool`, and `pin_file` of the chosen upstream | Refused |
| `audit.sinks` with `stdout` | Refused: standard output carries MCP messages |
| `audit.sinks` with `otlp` or `syslog` | Refused |
| `audit.file.path` or `audit.file.dir` that is not absolute | Refused: the client chooses the current directory |
| An upstream with transport `http` | Cannot be chosen |
| `listen` | Ignored |

On Unix, the file is also refused when every user can write to it, because it names a program to run.

## Rules for the file

- At most 1 MiB and exactly one YAML document.
- Unknown keys are errors, at every level.
- Duplicate keys, anchors, aliases, merge keys (`<<`) and custom tags are not supported.
- Timestamps use RFC 3339 with upper case `T` and `Z` and no leap second, for example `2026-12-17T08:00:00Z`.

## Secrets

Secrets are never written in `gateway.yaml` ([SPEC](SPEC.md), "Security of the gateway itself"). A **secret field** holds exactly one environment variable reference, `${ENV_NAME}` (upper case letters, digits and `_`), and the gateway reads the value from that variable when it starts. In Kubernetes, set the variable from a Secret.

| Secret field | Used for |
| --- | --- |
| `upstreams[].token` | Bearer token sent to an `http` upstream |
| `upstreams[].env`, every value | Variables for a `stdio` MCP server |
| `approvals.webhook_url` | Slack incoming-webhook or generic webhook URL |
| `approvals.signing_secret` | Key that signs approval callbacks |

These are errors:

- an inline value in a secret field, for example `token: abc123` or `token: "x${TOKEN}"`;
- a variable that is not set or is empty;
- a `${...}` reference in any other field or in a key;
- credentials in a URL (`https://user:password@host`) in `upstreams[].url` or `policy.bundle`, or in the scp form (`user:password@host:path`) in `policy.bundle`. A user without a password counts too, because it is often a token. The bare user `git` over ssh (`git+ssh://git@host/...`, `git@host:path`) is not a credential. In `policy.bundle`, anything that reads as `user:password@host` is rejected, for example `host:path@v1`; a password that starts with a number and a slash (`https://user:80/word@host`) is not recognised, because it reads as a port;
- a query parameter in `upstreams[].url` or `policy.bundle` whose name looks like a credential. Case, `-`, `_` and `.` are ignored. Names that end in `token`, `api_key`, `access_key`, `secret_key`, `secret` or `password` match, and so do `auth`, `authorization`, `bearer`, `credential`, `credentials`, `jwt`, `passwd`, `pwd`, `sig` and `signature`. Other names are not recognised, so never put a secret in a URL;
- an agent key (`agk_...`) anywhere in the file, also in a comment or a tag. The error names the line. The file holds only hashes of agent keys, in `agents[].key_sha256`. The hashes print as `[REDACTED]` too.

Error messages name the field and the variable, never a value. They do repeat names of keys that have only letters, digits, `.`, `_`, `/` and `-`, so never use a secret as a key. Other names are not shown, because a missing space makes a value part of the key (`{token:abc}`). The loaded secret prints as `[REDACTED]` in logs and `fmt` output; where code keeps it in an unexported struct field, the output has a memory address instead.

## Fields

### Top level

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `listen` | `host:port` | `127.0.0.1:8443` | Agent-facing listener. Port 1 to 65535, no spaces or `/` in the host. Use `0.0.0.0:8443` in a container. |
| `mode` | `enforce` \| `shadow` | `enforce` | `shadow` evaluates and logs `would_deny` but blocks nothing in stages 2 to 6; authentication and audit are always enforced (FR-15, T-17). |
| `request_timeout_seconds` | integer 1 to 86460 | 60, or `approvals.timeout_seconds` + 60 when `approvals` is set | Timeout for one request, from when the gateway has read it. Progress messages do not extend it. Cross-field: must be longer than `approvals.timeout_seconds`, so a held call does not time out before its approval ([ADR-004](adr/ADR-004-interceptor-pipeline.md), step 8). |
| `upstreams` | list | required, at least one | MCP servers behind the gateway. |
| `agents` | list | none | Agents and the hashes of their keys, see below (FR-02, T-08). Without agents, every call is denied. |
| `access` | object | `default: deny`, no rules | Tool allow and deny list, see below (FR-02, T-08). |
| `policy` | object | none | OPA policy bundle (FR-08, T-15). |
| `detectors` | object | see below | Content scanners. |
| `limits` | object | see below | Size and number of messages (T-05), rate limits and budgets (FR-07, T-12). |
| `approvals` | object | none | Human approval (FR-10, T-19). Without it, a call that policy marks `require_approval` is denied. |
| `audit` | object | see below | Audit log (FR-04, T-07). |
| `fail_open` | object | off | Emergency switch, see below. |

### `upstreams[]`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | required | Lower case letters, digits, `-` and `_`, up to 63 characters. Cross-field: unique. |
| `transport` | `http` \| `stdio` | required | |
| `url` | `http://` or `https://` URL | | Cross-field: required for `http`, not allowed for `stdio`; must have a host, a valid query string and no credentials. |
| `command` | list of strings | | Program and arguments, started without a shell. The program is an absolute path or a name in `PATH`; batch files (`.cmd`, `.bat`) are refused on Windows ([what to do](clients/claude-code.md#windows)). Cross-field: required for `stdio`, not allowed for `http`. |
| `env` | map of variable name to secret | none | Cross-field: `stdio` only. Variables for the MCP server, see below. Names have letters, digits and `_` and do not start with a digit. At most 64, and no two that differ only in case. `${AGENTGATE_KEY}`, the key of the agent, is refused. |
| `cwd` | absolute path | directory of `gateway.yaml` | Cross-field: `stdio` only. Working directory of the MCP server. |
| `pin_file` | path | none | Tool-definition pin file (FR-09). |
| `token` | secret | none | Cross-field: `http` only. |

**What a `stdio` server gets from the environment.** Not the whole environment of the gateway, but only these variables, when they are set, and then those in `env`:

- Unix: `HOME`, `LOGNAME`, `USER`, `PATH`, `TMPDIR`, `TZ`, `LANG`, `LC_ALL`, `LC_CTYPE`
- Windows: `APPDATA`, `HOMEDRIVE`, `HOMEPATH`, `LOCALAPPDATA`, `PATH`, `PATHEXT`, `PROCESSOR_ARCHITECTURE`, `SYSTEMDRIVE`, `SYSTEMROOT`, `TEMP`, `TMP`, `USERNAME`, `USERPROFILE`, `WINDIR`

Every value in `env` is a reference, also one that is not secret:

```yaml
upstreams:
  - name: github
    transport: stdio
    command: ["github-mcp-server", "stdio"]
    env:
      GITHUB_PERSONAL_ACCESS_TOKEN: ${GITHUB_MCP_TOKEN}
      LOG_LEVEL: ${GITHUB_MCP_LOG_LEVEL}
```

`agentgate stdio` reads only the variables of the server that it runs.

### `agents[]`

How to add an agent and rotate its key: [Agents and access](agents-and-access.md).

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | required | Letters, digits, `.`, `_` and `-`, up to 128 characters, first a letter or digit. Cross-field: unique. |
| `groups` | list of strings | none | Same characters as `name`, unique. Input for policy (T-15); access rules do not use them. |
| `key_sha256` | list of hashes | required, at least one | SHA-256 of a key from `agentgate key generate`, 64 lower case hex digits. Several hashes allow key rotation. Cross-field: two agents cannot share a hash, and the hash of an empty key is an error. |

### `access`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `default` | `deny` \| `allow` | `deny` | For a tool that no rule names. `allow` logs a warning at startup. |
| `rules[].id` | string | required | Same characters as an agent name, up to 64. Cross-field: unique. The agent sees it when the rule denies a call. |
| `rules[].agents` | list of patterns | required, at least one | Cross-field: each entry except `*` matches an agent, so that a typo cannot switch a deny rule off. |
| `rules[].servers` | list of patterns | required, at least one | Cross-field: each entry except `*` matches the name of an upstream. |
| `rules[].tools` | list of patterns | required, at least one | Case-sensitive in an `allow` rule; a `deny` rule ignores case ([why](agents-and-access.md#upper-and-lower-case)). No spaces, control or invisible characters. |
| `rules[].action` | `allow` \| `deny` | required | A deny always wins, whatever the order. |

A pattern is an exact name, a prefix with one `*` at the end, or `*`.

### `policy`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `bundle` | string | required | Local path or `git+https://...` URL. Cross-field: no credentials, and a URL has a valid query string (see [Secrets](#secrets)). |
| `reload_seconds` | integer 1 to 86400 | 30 | |
| `query` | string | `data.agentgate.tools.decision` | Rego decision to evaluate. |

### `detectors`

Each detector has `enabled` and `required`. `required` is `true` by default for every detector. A required detector that is unavailable denies the call; an optional one is skipped and logged ([ADR-003](adr/ADR-003-fail-closed-default.md)). The built-in detectors (`secrets`, `injection`) cannot be optional. `action` is `allow` (record the finding only), `redact` or `deny`.

> **Warning:** `enabled: false` switches a detector off completely, also a built-in one: `secrets: { enabled: false }` means that no call is checked for secrets, and `injection: { enabled: false }` that none is checked for prompt injection. `required` has no effect on a detector that is off.

| Detector | Fields and defaults |
| --- | --- |
| `secrets` | `enabled: true`, `required: true` (cannot be `false`), `action: redact` |
| `pii` | `enabled: false`, `required: true`, `entities: [EMAIL, IBAN, PHONE]` (upper case, unique), `action: redact` |
| `injection` | `enabled: true`, `required: true` (cannot be `false`), `threshold: 0.8` (0 to 1), `action: deny`, `timeout_ms: 2000` (100 to 10000) |
| `ml` | `enabled: false`, `required: true`, `timeout_ms: 40` (1 to 60000). With `enabled: true`, set `required: false` to let calls continue when the sidecar is down. |

[detection.md](detection.md) explains the scores of `injection`, what `redact` masks, what is not detected and which harmless texts are blocked. A call that cannot be scanned completely is denied, also with `action: allow`.

`injection.timeout_ms` is the limit for all scans of one call together: the arguments, the result, the second scan after masking, and the time a scan waits for others. When it runs out, the call is denied with `detect.timeout`, also with `action: allow` and with `fail_open`. How many scans run at once is not a setting: one less than the processors, and at least one ([why](detection.md#time-limit)).

### `limits`

| Field | Type | Notes |
| --- | --- | --- |
| `max_request_bytes` | integer, 1024 to 16777216, default 1048576 | Largest message from a client. While `detectors.injection` is on, a request with more than 1 MiB of `params` is denied with `detect.too_large`, because it cannot be scanned. |
| `max_response_bytes` | integer, 1024 to 67108864, default 4194304 | Largest message from an MCP server. While `detectors.injection` is on, a result over 1 MiB is denied with `detect.too_large`, because it cannot be scanned; this includes images. |
| `max_concurrent_calls` | integer, 1 to 1024, default 32 | Requests that run at once in one gateway process. One more is refused, not queued. |
| `default` | limit | Applies to every agent. |
| `per_agent` | map of agent name to limit | |
| `per_tool` | map of tool name to limit | Tool names may contain `/`, for example `github/push_files`. |

A limit has at least one of `calls_per_minute` (integer, 1 to 1000000000) and `daily_budget_eur` (number, greater than 0). A field that is left out is not limited. Zero is an error: it does not mean "unlimited" or "nothing allowed". The three `max_` fields always apply, also when the section is missing. The memory for messages is at most about `max_concurrent_calls` x (`max_request_bytes` + `max_response_bytes`), times a small factor for copies.

### `approvals`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `channel` | `slack` \| `webhook` | required | |
| `timeout_seconds` | integer 1 to 86400 | 300 | |
| `on_timeout` | `deny` | `deny` | The only accepted value: a timeout never approves a call. |
| `webhook_url` | secret | none | |
| `signing_secret` | secret | none | |

### `audit`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `sinks` | list of `stdout`, `file`, `otlp`, `syslog` | `[stdout]` | Unique. Cross-field: must include a primary audit sink, `stdout` or `file`. The gateway denies calls that it cannot record there ([ADR-004](adr/ADR-004-interceptor-pipeline.md)); `otlp` and `syslog` only export events. |
| `file.path` | path | none | File that events are appended to; its directory must exist. One gateway process per file: the start fails when another process has it. Do not move or empty it while the gateway runs ([how to rotate](audit.md#rotate-the-file)). Cross-field: `file` is required with the sink `file` and not allowed without it, and has exactly one of `path` and `dir`; not blank and without control characters. |
| `file.dir` | path | none | Existing directory in which every gateway process creates a file of its own. For stdio, where a client starts one gateway per server and session. |
| `log_payloads` | boolean | `false` | Cross-field: only `false` is accepted. Payloads are never written to the audit log. |

[audit.md](audit.md) describes the events, the rules for the file and `agentgate audit verify`.

### `fail_open`

An emergency switch for incidents ([ADR-003](adr/ADR-003-fail-closed-default.md)). When it is active, an unavailable dependency at stages 2, 3, 4 or 6 allows the call instead of denying it. It never covers authentication, approvals, audit, panics or explicit denials.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | |
| `reason` | string | | Cross-field: required and not blank when enabled, for example an incident ID. |
| `until` | RFC 3339 timestamp | | Cross-field: required when enabled, in the future, and at most 7 days after startup. After this time the gateway is fail-closed again. |

Remove the block or set `enabled: false` before `until`. A running gateway goes back to fail-closed on its own, but an expired block is an invalid configuration, so the next start fails (for example when a pod is rescheduled).

```yaml
fail_open:
  enabled: true
  reason: "INC-2041: PII sidecar outage"
  until: "2026-12-17T08:00:00Z"
```
