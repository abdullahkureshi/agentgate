# Configuration (`gateway.yaml`)

AgentGate reads one YAML file, `gateway.yaml`. The file is validated when it is loaded: an invalid file stops the gateway with a list of every problem and its field path (fail closed, [ADR-003](adr/ADR-003-fail-closed-default.md)).

- Schema: [`schemas/gateway.schema.json`](../schemas/gateway.schema.json) (JSON Schema draft 2020-12). Editors with YAML schema support can use it for completion.
- Example: [`examples/gateway.yaml`](../examples/gateway.yaml), the example from the [specification](SPEC.md).
- Go package: `internal/config` (`config.Load`).

> **Status:** T-03 loads and validates the file. The parts of the gateway that use each section are built by later tasks (named in the tables), so a valid setting may not have an effect yet.

## Check a file

```bash
agentgate config validate gateway.yaml
```

Prints `OK: gateway.yaml is valid` and exits 0, or prints every problem and exits 2. A file that cannot be read exits 1.

```text
invalid configuration gateway.yaml: 3 problems
  mode: must be one of "enforce", "shadow"
  upstreams[0].url: required when transport is http
  upstreams[1].name: duplicate upstream name "github" (also used by upstreams[0])
```

Problems are found in two passes. The first checks YAML syntax, the schema (structure, types, allowed values, ranges, unknown keys) and the placement of `${...}` references. The cross-field checks (marked "cross-field" below) run once the first pass is clean.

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
| `approvals.webhook_url` | Slack incoming-webhook or generic webhook URL |
| `approvals.signing_secret` | Key that signs approval callbacks |

These are errors:

- an inline value in a secret field, for example `token: abc123` or `token: "x${TOKEN}"`;
- a variable that is not set or is empty;
- a `${...}` reference in any other field or in a key;
- credentials in a URL (`https://user:password@host`) in `upstreams[].url` or `policy.bundle`. The bare user `git` in an ssh URL (`git+ssh://git@host/...`) is not a credential;
- a query parameter in `upstreams[].url` whose name looks like a credential. Case, `-`, `_` and `.` are ignored. Names that end in `token`, `api_key`, `access_key`, `secret_key`, `secret` or `password` match, and so do `auth`, `authorization`, `bearer`, `credential`, `credentials`, `jwt`, `passwd`, `pwd`, `sig` and `signature`. Other names are not recognised, so never put a secret in a URL.

Error messages name the field and the variable, never a value. The loaded secret prints as `[REDACTED]` in logs and `fmt` output.

## Fields

### Top level

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `listen` | `host:port` | `127.0.0.1:8443` | Agent-facing listener. Port 1 to 65535, no spaces in the host. Use `0.0.0.0:8443` in a container. |
| `mode` | `enforce` \| `shadow` | `enforce` | `shadow` evaluates and logs `would_deny` but blocks nothing in stages 2 to 6; authentication and audit are always enforced (FR-15, T-17). |
| `request_timeout_seconds` | integer 1 to 86400 | 60, or `approvals.timeout_seconds` + 60 when `approvals` is set | Timeout for one `tools/call`. Cross-field: must be longer than `approvals.timeout_seconds`, so a held call does not time out before its approval ([ADR-004](adr/ADR-004-interceptor-pipeline.md), step 8). |
| `upstreams` | list | required, at least one | MCP servers behind the gateway. |
| `policy` | object | none | OPA policy bundle (FR-08, T-15). |
| `detectors` | object | see below | Content scanners. |
| `limits` | object | none | Rate limits and budgets (FR-07, T-12). |
| `approvals` | object | none | Human approval (FR-10, T-19). Without it, a call that policy marks `require_approval` is denied. |
| `audit` | object | see below | Audit log (FR-04, T-07). |
| `fail_open` | object | off | Emergency switch, see below. |

### `upstreams[]`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `name` | string | required | Lower case letters, digits, `-` and `_`, up to 63 characters. Cross-field: unique. |
| `transport` | `http` \| `stdio` | required | |
| `url` | `http://` or `https://` URL | | Cross-field: required for `http`, not allowed for `stdio`; must have a host, a valid query string and no credentials. |
| `command` | list of strings | | Program and arguments. Cross-field: required for `stdio`, not allowed for `http`. |
| `pin_file` | path | none | Tool-definition pin file (FR-09). |
| `token` | secret | none | Cross-field: `http` only. |

### `policy`

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `bundle` | string | required | Local path or `git+https://...` URL, without credentials. |
| `reload_seconds` | integer 1 to 86400 | 30 | |
| `query` | string | `data.agentgate.tools.decision` | Rego decision to evaluate. |

### `detectors`

Each detector has `enabled` and `required`. A required detector that is unavailable denies the call; an optional one is skipped and logged ([ADR-003](adr/ADR-003-fail-closed-default.md)). The built-in detectors (`secrets`, `injection`) cannot be optional. `action` is `allow` (record the finding only), `redact` or `deny`.

| Detector | Fields and defaults |
| --- | --- |
| `secrets` | `enabled: true`, `required: true` (cannot be `false`), `action: redact` |
| `pii` | `enabled: false`, `required: true`, `entities: [EMAIL, IBAN, PHONE]` (upper case, unique), `action: redact` |
| `injection` | `enabled: true`, `required: true` (cannot be `false`), `threshold: 0.8` (0 to 1), `action: deny` |
| `ml` | `enabled: false`, `required: false`, `timeout_ms: 40` (1 to 60000) |

### `limits`

| Field | Type | Notes |
| --- | --- | --- |
| `default` | limit | Applies to every agent. |
| `per_agent` | map of agent name to limit | |
| `per_tool` | map of tool name to limit | Tool names may contain `/`, for example `github/push_files`. |

A limit has at least one of `calls_per_minute` (integer, 1 to 1000000000) and `daily_budget_eur` (number, at least 0). No limit is applied when the section is missing.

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
| `sinks` | list of `stdout`, `otlp`, `syslog` | `[stdout]` | Unique. |
| `log_payloads` | boolean | `false` | Full request and result payloads in the audit log. |

### `fail_open`

An emergency switch for incidents ([ADR-003](adr/ADR-003-fail-closed-default.md)). When it is active, an unavailable dependency at stages 2, 3, 4 or 6 allows the call instead of denying it. It never covers authentication, approvals, audit, panics or explicit denials.

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | |
| `reason` | string | | Cross-field: required and not blank when enabled, for example an incident ID. |
| `until` | RFC 3339 timestamp | | Cross-field: required when enabled, in the future, and at most 7 days after startup. After this time the gateway is fail-closed again. |

```yaml
fail_open:
  enabled: true
  reason: "INC-2041: PII sidecar outage"
  until: "2026-12-17T08:00:00Z"
```
