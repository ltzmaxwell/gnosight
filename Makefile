GO_BIN ?= $(shell command -v go 2>/dev/null || echo /usr/local/go/bin/go)
NPM_BIN ?= $(shell command -v npm 2>/dev/null || echo /opt/homebrew/bin/npm)
GOCACHE_DIR ?= /tmp/gnosight-gocache

.PHONY: all test test-contracts test-server build build-server build-web dev clean

all: test build

test: test-contracts test-server

test-contracts:
	@./scripts/test-contracts.sh

test-server:
	@cd server && GOCACHE=$(GOCACHE_DIR) $(GO_BIN) test -v -race ./...

build: build-server build-web

build-server:
	@mkdir -p bin
	@cd server && GOCACHE=$(GOCACHE_DIR) $(GO_BIN) build -o ../bin/gnosight-server ./cmd/gnosight-server

build-web:
	@cd web && PATH="/opt/homebrew/bin:$$PATH" $(NPM_BIN) run typecheck && PATH="/opt/homebrew/bin:$$PATH" $(NPM_BIN) run build

dev:
	@./scripts/dev.sh

clean:
	@rm -rf bin web/dist
