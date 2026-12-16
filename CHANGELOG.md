# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project will adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first release.

## [Unreleased]

### Added

- Repository skeleton: Go module `github.com/abdullahkureshi/agentgate`, the folder layout from the spec, Apache-2.0 licence, `.gitignore`, `.gitattributes`, `.editorconfig`, `.gitleaks.toml` and `.golangci.yml` (T-00).
- `agentgate --version` prints `agentgate <version>`. The version is set at build time with `-ldflags "-X main.version=..."` and is `dev` otherwise (T-00).
- `agentgate` rejects unexpected positional arguments, for example `agentgate --version extra`: it names them on stderr, prints usage and exits with code 2 (T-00).
- Makefile targets: `lint` (golangci-lint with gofmt, and actionlint on the workflows), `test` (`go test -race ./...`), `version-check` (checks that `-ldflags` sets the version), `fuzz` (stub until T-02) and `help`, the default target (T-00).
- CI workflow for pull requests and pushes to `main`: lint, race tests with the version check, Gitleaks and Semgrep (`p/default`, `p/golang`). Actions are pinned by commit SHA, the Semgrep container by digest, and every job has read-only permissions (T-00).
- Dependabot configuration for GitHub Actions and Go modules: weekly, only for versions published at least 7 days earlier (T-00).
