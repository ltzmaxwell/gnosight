#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GO_BIN="${GO_BIN:-$(command -v go 2>/dev/null || echo /usr/local/go/bin/go)}"
NPM_BIN="${NPM_BIN:-$(command -v npm 2>/dev/null || echo /opt/homebrew/bin/npm)}"

GNOPROVE_DIR="${GNOPROVE_DIR:-${ROOT_DIR}/../gnoprove-public}"
GNOCAST_DIR="${GNOCAST_DIR:-${ROOT_DIR}/../gnocast}"

echo "==> Starting GnoSight API Server on http://127.0.0.1:8888"
(
  cd "${ROOT_DIR}/server"
  GOCACHE="/tmp/gnosight-gocache" "${GO_BIN}" run ./cmd/gnosight-server \
    --addr 127.0.0.1:8888 \
    --gnoprove-dir "${GNOPROVE_DIR}" \
    --gnocast-dir "${GNOCAST_DIR}"
) &
SERVER_PID=$!

cleanup() {
  kill "${SERVER_PID}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

echo "==> Starting GnoSight Web Dev Server on http://127.0.0.1:5174"
cd "${ROOT_DIR}/web"
PATH="/opt/homebrew/bin:$PATH" "${NPM_BIN}" run dev
