# Copyright 2026 Sai Vineeth Arumalla
# SPDX-License-Identifier: Apache-2.0

# `make check` runs locally what CI runs. Tools are pinned and installed
# into ./bin so everyone gets the same results.

BIN      := $(CURDIR)/bin
GO       ?= go
FUZZTIME ?= 30s
export PATH := $(BIN):$(PATH)

GOFUMPT_VERSION       := v0.12.0
GOLANGCI_LINT_VERSION := v2.16.0
STATICCHECK_VERSION   := v0.8.2
GOVULNCHECK_VERSION   := v1.11.0
DEADCODE_VERSION      := v0.54.0

# Every fuzz target in the repository, as ./package:FuzzName.
FUZZ_TARGETS = $(shell grep -rE '^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' ./action ./cmd ./internal | sed -E 's,/[^/]*:func (Fuzz[A-Za-z0-9_]+).*,:\1,' | sort)

# need stops with a hint when a tool from `make tools` is missing.
need = test -x $(BIN)/$(1) || { echo "$(1) is missing; run: make tools"; exit 1; }

.PHONY: help
help: ## Show the targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'

.PHONY: tools
tools: ## Install the pinned tools into ./bin
	GOBIN=$(BIN) $(GO) install mvdan.cc/gofumpt@$(GOFUMPT_VERSION)
	GOBIN=$(BIN) $(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	GOBIN=$(BIN) $(GO) install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
	GOBIN=$(BIN) $(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	GOBIN=$(BIN) $(GO) install golang.org/x/tools/cmd/deadcode@$(DEADCODE_VERSION)

.PHONY: build
build: ## Build ./kryptcode
	$(GO) build -trimpath -o kryptcode ./cmd/kryptcode

.PHONY: fmt
fmt: ## Format the code
	$(BIN)/golangci-lint fmt ./...

.PHONY: fmt-check
fmt-check: ## Fail if any file is not formatted
	@$(call need,gofumpt)
	@out="$$($(BIN)/gofumpt -l .)" || exit 1; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi

.PHONY: vet
vet: ## go vet
	$(GO) vet ./...

.PHONY: lint
lint: ## golangci-lint with the strict config
	@$(call need,golangci-lint)
	$(BIN)/golangci-lint run ./...

.PHONY: staticcheck
staticcheck: ## staticcheck
	@$(call need,staticcheck)
	$(BIN)/staticcheck ./...

.PHONY: vuln
vuln: ## Known vulnerabilities in dependencies and the standard library
	@$(call need,govulncheck)
	$(BIN)/govulncheck ./...

.PHONY: deadcode
deadcode: ## Fail on code that nothing, not even a test, reaches
	@$(call need,deadcode)
	@out="$$($(BIN)/deadcode -test ./...)" || exit 1; if [ -n "$$out" ]; then echo "$$out"; exit 1; fi

.PHONY: test
test: ## Tests with the race detector; bin/test-*.log keeps what they print
	@mkdir -p $(BIN)
	@bash -o pipefail -c '$(GO) test -race -count=1 ./... 2>&1 | tee $(BIN)/test-$(shell date +%Y%m%d-%H%M%S).log'

.PHONY: cover
cover: ## Tests with a coverage summary (coverage.out)
	$(GO) test -race -count=1 -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -1

.PHONY: fuzz
fuzz: ## Run every fuzz target for FUZZTIME (default 30s)
	@set -e; for t in $(FUZZ_TARGETS); do \
		pkg=$${t%%:*}; name=$${t##*:}; \
		echo "fuzz $$name ($$pkg) for $(FUZZTIME)"; \
		$(GO) test $$pkg -run '^$$' -fuzz "^$$name\$$" -fuzztime $(FUZZTIME); \
	done

.PHONY: check
check: fmt-check vet lint staticcheck deadcode vuln test fuzz ## Everything CI runs

.PHONY: release-snapshot
release-snapshot: ## Build release archives locally without publishing
	goreleaser release --snapshot --clean --skip=sign,sbom

.PHONY: enable-ci
enable-ci: ## Launch day only: move the CI and bot configs into .github
	@test -d ci/github || { echo "already enabled"; exit 1; }
	mkdir -p .github/workflows
	git mv ci/github/workflows/*.yml .github/workflows/
	git mv ci/github/dependabot.yml ci/github/labeler.yml .github/
	@echo "Moved. Next: pin action versions to commit SHAs (docs/maintainers/LAUNCH.md), commit, push."

.PHONY: clean
clean: ## Remove build output
	rm -f kryptcode coverage.out
	rm -rf dist
