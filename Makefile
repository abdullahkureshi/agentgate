.DEFAULT_GOAL := help
.PHONY: help lint lint-go lint-actions test version-check fuzz

GO ?= go
GOLANGCI_LINT ?= golangci-lint
ACTIONLINT ?= actionlint
FUZZTIME ?= 30s

help:
	@echo "Targets:"
	@echo "  lint           golangci-lint (with gofmt) and actionlint"
	@echo "  test           go test -race ./..."
	@echo "  version-check  check that -ldflags sets the version string"
	@echo "  fuzz           fuzz each target for FUZZTIME (default 30s)"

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

# go test fuzzes one target per run. Override the time per target with
# FUZZTIME, for example: make fuzz FUZZTIME=2m
fuzz:
	$(GO) test -run='^$$' -fuzz='^FuzzParse$$' -fuzztime=$(FUZZTIME) ./internal/proxy/jsonrpc
	$(GO) test -run='^$$' -fuzz='^FuzzViews$$' -fuzztime=$(FUZZTIME) ./internal/mcp
	$(GO) test -run='^$$' -fuzz='^FuzzNewCall$$' -fuzztime=$(FUZZTIME) ./internal/proxy
	$(GO) test -run='^$$' -fuzz='^FuzzLoad$$' -fuzztime=$(FUZZTIME) ./internal/config
	$(GO) test -run='^$$' -fuzz='^FuzzLineReader$$' -fuzztime=$(FUZZTIME) ./internal/proxy/stdio
	$(GO) test -run='^$$' -fuzz='^FuzzVerify$$' -fuzztime=$(FUZZTIME) ./internal/audit
	$(GO) test -run='^$$' -fuzz='^FuzzNormalise$$' -fuzztime=$(FUZZTIME) ./internal/detect/normalise
	$(GO) test -run='^$$' -fuzz='^FuzzScan$$' -fuzztime=$(FUZZTIME) ./internal/detect/signature
	$(GO) test -run='^$$' -fuzz='^FuzzScanner$$' -fuzztime=$(FUZZTIME) ./internal/detect
