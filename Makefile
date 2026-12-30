# Simple Resource Manager
# Copyright (C) 2026  Andrej Zacharevicz
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

GO ?= GOTOOLCHAIN=local go
BINARY ?= resource-manager
CONFIG ?= config.toml

IMAGE_NAME ?= resource-manager
IMAGE_TAG ?= latest
IMAGE ?= $(IMAGE_NAME):$(IMAGE_TAG)
DOCKER ?= docker
PODMAN ?= podman
PORT ?= 8080
CONTAINER_VOLUME ?= resource-manager-data

.PHONY: help build run test vet clean docker-build podman-build docker-run podman-run

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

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

docker-build: ## Build container image with Docker (IMAGE=name:tag)
	$(DOCKER) build -t "$(IMAGE)" .

podman-build: ## Build container image with Podman (IMAGE=name:tag)
	$(PODMAN) build -t "$(IMAGE)" .

docker-run: ## Run container with Docker mounting CONFIG and persistent /data volume
	@if [ ! -f "$(CONFIG)" ]; then \
		echo "Error: config file '$(CONFIG)' not found. Run: cp config.example.toml '$(CONFIG)'" >&2; \
		exit 1; \
	fi
	cfg_dir="$$(cd -- "$$(dirname -- "$(CONFIG)")" && pwd)" && \
	$(DOCKER) run --rm -p "$(PORT):8080" \
		-v "$${cfg_dir%/}/$$(basename -- "$(CONFIG)"):/etc/resource-manager/config.toml:ro" \
		-v "$(CONTAINER_VOLUME):/data" \
		"$(IMAGE)"

podman-run: ## Run container with Podman mounting CONFIG and persistent /data volume
	@if [ ! -f "$(CONFIG)" ]; then \
		echo "Error: config file '$(CONFIG)' not found. Run: cp config.example.toml '$(CONFIG)'" >&2; \
		exit 1; \
	fi
	cfg_dir="$$(cd -- "$$(dirname -- "$(CONFIG)")" && pwd)" && \
	$(PODMAN) run --rm -p "$(PORT):8080" \
		-v "$${cfg_dir%/}/$$(basename -- "$(CONFIG)"):/etc/resource-manager/config.toml:ro" \
		-v "$(CONTAINER_VOLUME):/data" \
		"$(IMAGE)"
