#!/usr/bin/env bash
# Dev mode: run the backend (127.0.0.1:8787) + traffic proxy (127.0.0.1:8788) together with the frontend next dev (:3000).
# The frontend reverse-proxies /api to the backend; Ctrl-C exits everything.
#
# For the single-binary mode (frontend embedded), see the "Single binary" section of the README; it does not use this script.
set -euo pipefail
cd "$(dirname "$0")"

# On exit, kill all child processes in this process group (backend + frontend).
cleanup() { kill 0 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# Allow local Next dev origins for WebSocket & CORS while keeping production strict.
export ARTEX_ALLOWED_ORIGINS="${ARTEX_ALLOWED_ORIGINS:-http://localhost:3000,http://127.0.0.1:3000}"

# Backend (plain go run, frontend not embedded); the concurrent work agent count is configured under "System Settings".
go run ./cmd/artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 &

# Frontend hot reload (Next.js dev server, /api reverse-proxied to 127.0.0.1:8787).
( cd web && npm run dev ) &

echo "[dev] backend 127.0.0.1:8787 / proxy 127.0.0.1:8788 / frontend http://localhost:3000  (Ctrl-C to exit)"
wait
