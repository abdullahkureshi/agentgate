# Architecture Decision Records

An Architecture Decision Record (ADR) captures one significant design decision: the context, the decision, and its consequences. A decision in an accepted ADR changes only through a new ADR. If the new one replaces the old one, set the old one's status to `Superseded by ADR-NNN`. If it changes only some points, it lists them, and the old ADR is corrected in place with a dated amendment note, so that no example or rule in it is wrong.

Smaller decisions that do not need a full record go to [`docs/DECISIONS.md`](../DECISIONS.md).

## Index

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [ADR-001](ADR-001-go-data-path.md) | Go for the data path | Accepted | 2026-12-16 |
| [ADR-002](ADR-002-opa-policy-engine.md) | OPA (Rego), embedded as a library, as the policy engine | Accepted | 2026-12-16 |
| [ADR-003](ADR-003-fail-closed-default.md) | Fail closed by default, with an explicit and logged fail-open switch | Accepted, amended by ADR-005 | 2026-12-16 |
| [ADR-004](ADR-004-interceptor-pipeline.md) | Interceptor pipeline and decision model | Accepted, amended by ADR-005 and ADR-006 | 2026-12-16 |
| [ADR-005](ADR-005-mcp-protocol-eras.md) | MCP protocol eras: same-era relay, one session key, no translation | Accepted, amended by ADR-006 | 2026-12-21 |
| [ADR-006](ADR-006-stdio-gateway-process.md) | One gateway process per stdio connection, and no restart | Accepted | 2026-12-30 |

## Writing a new ADR

1. Copy [`template.md`](template.md) to `ADR-NNN-short-title.md`, using the next free number.
2. Fill in every section. Reference the spec section and requirement IDs (FR-xx) the decision serves.
3. Open the pull request with the status `Proposed`; set it to `Accepted` when the pull request is approved.
4. Add a row to the index above.

## Statuses

| Status | Meaning |
| --- | --- |
| Proposed | Under review in an open pull request. |
| Accepted | In force. Code and docs must follow it. |
| Deprecated | No longer recommended, but not replaced. |
| Superseded by ADR-NNN | Replaced by a newer ADR. |
