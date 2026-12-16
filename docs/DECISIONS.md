# Decisions

Small decisions, newest last. Larger ones get an ADR in `docs/adr/`.

## 2026-12-15 | T-00 | Module owner is `abdullahkureshi`

- **Decision:** the module path is `github.com/abdullahkureshi/agentgate`.
- **Reason:** the repository lives under the owner's GitHub account. Confirmed by the owner on 2026-12-14 (repository `abdullahkureshi/agentgate` approved).
- **Alternatives:** wait for an owner setting; a placeholder path that every import would later have to change.

## 2026-12-15 | T-00 | The GitHub repository is public from the start

- **Decision:** create `abdullahkureshi/agentgate` as a public repository. This replaces "private until T-33" in the project's task plan. Publishing releases and posting online still wait for the owner's approval.
- **Reason:** the owner asked for it.
- **Consequence:** anything pushed must be treated as permanently public, so work is pushed only after code review and a clean Gitleaks run over the full history.
- **Alternatives:** private until v1.0, as first planned.

## 2026-12-15 | T-00 | docs/SPEC.md omits one non-technical section of the master spec

- **Decision:** `docs/SPEC.md` leaves out one owner-only, non-technical section of the master spec; all technical content is unchanged.
- **Reason:** the owner keeps that section private.
- **Consequence:** when the spec is re-exported, drop that section again before committing.
- **Alternatives:** publish the full spec.

## 2026-12-15 | T-00 | Go 1.26 as the minimum version

- **Decision:** `go 1.26` in `go.mod`; CI reads the version from there.
- **Reason:** the project conventions ask for Go 1.23 or newer. On this date go.dev lists 1.27 and 1.26 as the stable releases, so 1.26 is the oldest one listed there.
- **Alternatives:** 1.23, which go.dev no longer lists as stable.

## 2026-12-15 | T-00 | CI tool pinning

- **Decision:** actions are pinned by commit SHA, and golangci-lint, Gitleaks and actionlint by exact version (actionlint through `go install`, which checks the Go checksum database). Semgrep runs in the official `semgrep/semgrep:1.189.0` container, pinned by the digest of its multi-arch image index (`sha256:2408c330...27d40`, resolved on 2026-12-16 with `docker buildx imagetools inspect`). It runs the `p/default` and `p/golang` rule sets with metrics off. Dependabot (`.github/dependabot.yml`) proposes updates for actions and Go modules weekly, only for versions published at least 7 days earlier (`cooldown`).
- **Reason:** repeatable runs with no Semgrep account or token. The digest pins Semgrep and all of its dependencies in one value; a pip install pinned only the top-level version.
- **Known limits:** the Semgrep registry rule sets are fetched at run time and are not pinned, so results can still change between runs. Dependabot does not update the container digest in a `container:` key; bump it by hand when Semgrep is upgraded.
- **Alternatives:** pip with a `--require-hashes` requirements file (more files to maintain, needs setup-python); `--config auto`, which needs metrics on; vendored rules.

## 2026-12-15 | T-00 | Two config files beyond the task list

- **Decision:** add `.gitattributes` (LF line endings) and `.golangci.yml` (standard linters plus gofmt).
- **Reason:** CRLF checkouts on Windows fail gofmt, and golangci-lint checks formatting only when it is configured to.
- **Alternatives:** a separate gofmt step in the Makefile, which is harder to keep portable between Windows and Linux.

## 2026-12-15 | T-00 | Only the folders in the spec's layout

- **Decision:** create the folders shown in the spec. `web/`, `schemas/` and `tests/fixtures/` appear in the project conventions or the task plan but not in that layout, so the tasks that need them will create them.
- **Reason:** follows the spec without adding empty top-level folders early.
- **Alternatives:** create them all now.

## 2026-12-16 | T-00 | Scope of `make lint`

- **Decision:** `make lint` runs golangci-lint (with gofmt) and actionlint (1.7.12) on the workflows. hadolint and helm lint are added by T-13 (first Dockerfile) and T-26 (Helm chart). yamllint is not added: the only YAML files are GitHub workflows and the Dependabot config, and actionlint is the stricter check for workflows.
- **Reason:** the project conventions list hadolint, yamllint and helm lint for `make lint`, but there is nothing for them to check yet. Recording the gap keeps it explicit.
- **Consequence:** T-13 and T-26 must extend `make lint` and CI.
- **Alternatives:** add all linters now as no-ops; add zizmor for workflow security (possible follow-up).
