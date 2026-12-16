.DEFAULT_GOAL := help
.PHONY: help lint lint-go lint-actions test version-check fuzz

GO ?= go
GOLANGCI_LINT ?= golangci-lint
ACTIONLINT ?= actionlint

help:
	@echo "Targets:"
	@echo "  lint           golangci-lint (with gofmt) and actionlint"
	@echo "  test           go test -race ./..."
	@echo "  version-check  check that -ldflags sets the version string"
	@echo "  fuzz           short fuzz run (stub until T-02)"

# CI runs lint-go through golangci-lint-action and lint-actions through make;
# keep the two in sync.
lint: lint-go lint-actions

# golangci-lint also checks gofmt, see .golangci.yml.
lint-go:
	$(GOLANGCI_LINT) run ./...

# actionlint finds the workflows in .github/workflows by itself.
lint-actions:
	$(ACTIONLINT)

# The race detector needs cgo and a C compiler.
test:
	$(GO) test -race ./...

# Fails if a rename of main.version breaks release builds.
version-check:
	$(GO) run -ldflags "-X main.version=ldflags-check" ./cmd/agentgate --version | grep -qx "agentgate ldflags-check"

# Stub: T-02 adds the first fuzz target.
fuzz:
	@echo "fuzz: stub, no fuzz targets exist yet (first one arrives in T-02)"
