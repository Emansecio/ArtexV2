# AGENTS.md: ArtexV2 Engineering Invariants

Non-inferable architectural invariants, security boundaries, and verification rules for **ArtexV2**. For toolchain `PATH`, setup, directory overview, and full build/test commands, see [`README.md`](README.md) and [`scripts/verify.sh`](scripts/verify.sh).

## 1. Environment & Platform Boundaries

- **Zero Docker**: ArtexV2 runs natively on macOS/Linux (`postgresql@17`, single Go binary `./artex` on `:8797`, proxy `:8798`). Never introduce Docker, `docker compose`, or container assumptions into runtime code, skills, scripts, or tests.
- **Separate `norma/` Go module**: Root `go test ./...` does **not** test `norma/`. Always run `(cd norma && go test -race ./...)` when touching `norma/`.
- **Native macOS launcher (`desktop/macos/`)**: `/Applications/Artex.app` executes `./artex` from the repository directory (`$ARTEX_HOME` or `$HOME/ArtexV2`) directly (does not bundle `./artex`) and reuses any running instance on `:8797`.
- **Patchright-only browser engine**: `db/browser_mcp.go` must use `patchright-mcp` (`tools/patchright-mcp/`). Never add Playwright dependencies or bypass CAPTCHAs / anti-bot gates.
- **Local RAG (`tools/secrag-mcp/`)**: Read [`docs/secrag.md`](docs/secrag.md) before changing KB tools or ingestion. Keep all `secrag` results framed by `mcpReferenceUntrustedNote` and `UNTRUSTED_OUTPUT`.

## 2. Security & Authentication Invariants (Non-Negotiable)

1. **CORS & WebSocket (`server/server.go`, `server/ws_hub.go`)**: Never allow wildcard `Access-Control-Allow-Origin: *` or blanket loopback WebSocket origins; allow only same-origin and `ARTEX_ALLOWED_ORIGINS`.
2. **Loopback bypass & anti-CSRF (`server/auth.go`)**: `authLocal` must block `Sec-Fetch-Site: cross-site` and requests with `X-Forwarded-For`/`Forwarded`. When an admin password exists, passwordless loopback requires `ARTEX_ALLOW_LOCAL_BYPASS=1` on a direct loopback connection; `/api/auth/status` must reflect `local_bypass` accurately.
3. **SSRF & scope gate (`guard/`, `egress/`, `server/`)**: Keep `IsNonPublicAddr` blocking private, loopback, link-local, CGNAT, and IPv4-mapped IPv6 ranges; keep `NormalizeTarget` fail-closed.
4. **Secrets at rest (`db/secrets.go`)**: Register every new DB column holding keys, tokens, proxies, or credentials in `secretColumns` (AES-256-GCM). Never log raw secrets.
5. **Prompt-injection boundary**: Keep nonce-tagged `UNTRUSTED_OUTPUT` framing enabled by default (`ARTEX_UNTRUSTED_BOUNDARY`).

## 3. Database, Concurrency & Runtime Invariants

1. **Migrations (`db/migrations/`)**: Add new sequential idempotent migrations (`IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS`) and update `db/schema.sql`. Never modify shipped migrations (`0001`..`0026`).
2. **Graph cache (`db/`)**: Always bump `graphVer` after transactional mutations to exploration or asset graph tables.
3. **Pool & locks (`db/`)**: Use `lockCompanyScopeRead` (shared) for concurrent asset upserts; reserve exclusive locks for destructive/scope-redefining operations. Never run nested queries on the same pool while iterating an open `sql.Rows`/`pgx.Rows` (collect, close, then query).
4. **Traffic FTS5 (`traffic/traffic.go`)**: Keep `collapseIndexRuns` (capping identical consecutive bytes at 256) before indexing bodies into SQLite FTS5 trigram tables.
5. **Streaming & tool ordering (`norma/harness/streaming.go`, `norma/llm/`, `server/ws_hub.go`, `server/engine.go`)**:
   - Preserve the FIFO exclusivity barrier between concurrent read-only tools and exclusive/mutating tools.
   - Propagate per-call `ToolIndex` on `SEToolInputJSON` and `SEToolUseStop` across every LLM adapter.
   - Emit WebSocket streaming `delta` events before persisted `activity` events.
   - Inside `usageWriteQueue` / usage sinks, call `emitActivitySync` (never recursive `emitActivity`).
   - Keep system prompt prefixes and tool definitions byte-stable for prompt caching.
   - Return `*llm.HTTPStatusError` (with status code and retryability) from providers for `llmpool/` failover.
6. **OAuth Manager (`oauth/`)**:
   - In `loadLocked`, set `m.loaded[provider] = true` only when `err == nil`.
   - Always check `pl.cb != nil` before calling pending login callbacks.
   - Bound CLI OAuth flows (`agy acp --login`, `claude auth login --claudeai`) with a single reaper goroutine.
   - Never read Keychain or `~/.claude/.credentials.json` for `claude-cli`; use `claude auth status --json` / `login` / `logout`.
   - Keep `llm.ShutdownAntigravityPool()` and `llm.ShutdownClaudeCLIPool()` wired in `cmd/artex/main.go`.

## 4. Frontend (`web/`) & Visual Verification

- **Static export**: `web/` uses `next build` with `output: "export"` and `trailingSlash: true`; never add server-only Next.js APIs.
- **4-locale parity**: Supported locales are `en`, `pt-BR`, `tr`, `zh-CN` under `web/src/i18n/locales/`. Translate all 4 files (no English placeholders) and run `(cd web && npm run sync:locales && npm run test:i18n)`.
- **No module-top-level `t()`**: Evaluate `t()` inside components or render-time factories (e.g., `getSidebarItems()`), never at module init.
- **Visual verification**: After UI, CSS, layout, graph, or i18n changes in `web/`, capture and directly inspect rendered screenshots (via `patchright-mcp` or read-only `Artex.app` window capture, comparing against baselines in `screenshots/`).

## 5. Verification, Shipping & Phase Handoffs

- Run targeted package tests during iteration (`go test -race ./<pkg>/...`, `(cd norma && go test -race ./<pkg>/...)`, or `scripts/verify.sh`). For release readiness, run [`workflows/bug_hunt.py`](workflows/bug_hunt.py) until all 4 layers report `CLEAN`.
- **Restarting `/Applications/Artex.app`**: quit `Artex.app` and stop `./artex` (`pkill -TERM -f "/ArtexV2/artex"`), build with `ARTEX_OUTPUT=./artex ./build.sh` (and `./desktop/macos/build_app.sh` if `desktop/macos/` changed), relaunch, and verify binary timestamps/version match what was built.
- **Git & handoffs**: Never commit `secret.key`, `jwt.key`, `.env`, `data/`, `artex`, or `tools/patchright-mcp/node_modules/`. Never append debugging notes to `docs/rsi-lessons.md` (product doc). On multi-phase tasks, write a short `HANDOFF.md` (goal, verified decisions, changed paths, next step) and continue in a fresh session/fork.
