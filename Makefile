BINARY       := interoffice
CMD          := ./cmd/interoffice
DATA_DIR     ?= $(HOME)/appdata/interoffice
HOST         ?= 127.0.0.1
PORT         ?= 8765
INSTALL_DIR  ?= $(HOME)/.local/bin
DIST_DIR     := dist
LDFLAGS      := -s -w

.DEFAULT_GOAL := help

.PHONY: help templ build test test-race vet fmt tidy check clean \
        build-linux-amd64 build-linux-arm64 build-darwin-arm64 build-all \
        install init serve serve-tailscale backup \
        nix-build nix-install nix-shell

help: ## Show this help message
	@echo "interoffice Makefile"
	@echo ""
	@echo "Usage: make <target> [DATA_DIR=~/appdata/interoffice] [HOST=127.0.0.1] [PORT=8765]"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

templ: ## Generate Go code from .templ templates
	go run github.com/a-h/templ/cmd/templ@v0.3.1118 generate

build: ## Build the local interoffice binary (CGO_ENABLED=0)
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(BINARY) $(CMD)

build-linux-amd64: ## Cross-compile static binary for Linux amd64
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-amd64 $(CMD)

build-linux-arm64: ## Cross-compile static binary for Linux arm64
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-linux-arm64 $(CMD)

build-darwin-arm64: ## Cross-compile binary for macOS arm64
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY)-darwin-arm64 $(CMD)

build-all: build-linux-amd64 build-linux-arm64 build-darwin-arm64 ## Cross-compile binaries for Linux (amd64/arm64) and macOS (arm64)

install: build ## Install binary into INSTALL_DIR (default ~/.local/bin)
	@mkdir -p $(INSTALL_DIR)
	install -m 0755 $(BINARY) $(INSTALL_DIR)/$(BINARY)

test: ## Run all Go tests
	go test -v ./...

test-race: ## Run all Go tests with the race detector
	go test -race -v ./...

vet: ## Run go vet across all packages
	go vet ./...

fmt: ## Format all Go source files
	gofmt -s -w .

tidy: ## Tidy go.mod and go.sum
	go mod tidy

check: vet test build ## Run vet, tests, and build

init: build ## Initialize board in DATA_DIR (default ~/appdata/interoffice)
	./$(BINARY) init --data-dir "$(DATA_DIR)"

serve: build ## Run server locally (HOST=127.0.0.1 PORT=8765)
	./$(BINARY) serve --data-dir "$(DATA_DIR)" --host "$(HOST)" --port "$(PORT)"

serve-tailscale: build ## Run server bound strictly to this host's Tailscale IP
	./$(BINARY) serve --data-dir "$(DATA_DIR)" --host tailscale --port "$(PORT)"

backup: build ## Write a consistent SQLite snapshot into DATA_DIR/backups/
	@mkdir -p "$(DATA_DIR)/backups"
	./$(BINARY) backup --data-dir "$(DATA_DIR)" --out "$(DATA_DIR)/backups/board-$$(date -u +%Y%m%dT%H%M%SZ).db"

nix-build: ## Build package via Nix flake
	nix build .

nix-install: ## Install package into current Nix profile
	nix profile install .

nix-shell: ## Enter Nix development shell
	nix develop

clean: ## Remove built binaries and dist/ artifacts
	rm -rf $(BINARY) $(DIST_DIR) result
