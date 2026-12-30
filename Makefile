GO ?= GOTOOLCHAIN=local go
BINARY ?= resource-manager
CONFIG ?= config.toml

.PHONY: help build run test vet clean

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-10s %s\n", $$1, $$2}'

build: ## Build the server binary locally
	$(GO) build -o "$(BINARY)" ./cmd/server

run: ## Run the server locally using CONFIG (default: config.toml)
	@if [ ! -f "$(CONFIG)" ]; then \
		echo "Error: config file '$(CONFIG)' not found. Run: cp config.example.toml '$(CONFIG)'" >&2; \
		exit 1; \
	fi
	$(GO) run ./cmd/server -config "$(CONFIG)"

vet: ## Run go vet across all packages
	$(GO) vet ./...

test: vet ## Run go vet and all Go tests with race detector
	$(GO) test -race -count=1 ./...

clean: ## Remove built binary
	rm -f "$(BINARY)"
