# Local Cybersecurity RAG MCP (`tools/secrag-mcp/`)

Isolated `uv` Python 3.12 MCP server (`secrag-mcp` / `secrag-ingest`, symlinked to `~/.local/bin/`) backed by SQLite FTS5 + USearch HNSW (`data/secrag/`).

## Tool Exposure & Runtime Wiring

- **Eager tactical tools** (`kb_search`, `kb_read_section` with `offset`/`max_chars` pagination, `kb_lookup_cve`, `kb_check_package`) are exposed non-deferred on assessment and planning roles (`planner`, `worker`, `pentest`, `retester`) via `isEagerMCPTool(...)` in `server/assembly.go`.
- **Deferred tools** (`kb_stats`, `auto`) stay behind `SearchExtraTools`.
- Paired with `<knowledge-base-guidance>` in `agent/deferred.go`, per-session Go read dedup (`agent/kb_dedup.go`), optional planner `kb_refs` handoff in `add_intent`, and embedded skill `skills/cybersec-kb/SKILL.md`.
- Read-only task KB telemetry is exposed at `GET /api/tasks/{id}/kb-telemetry`.

## Playbooks & Sources

- Opt-in fail-closed sanitized playbooks (`artex-playbooks`):
  - `POST /api/exploration/findings/{id}/export-playbook` (dry-run preview/edit/status guard)
  - `DELETE /api/exploration/findings/{id}/export-playbook`
  - `POST /api/exploration/findings/bulk-export-playbooks`
  - CLI: `secrag-ingest --add-playbook` / `--add-playbooks-batch` / `--delete-playbook` (protected by `.ingest.lock`)
- Inline EPSS probability table (`cve_epss`) surfaced on CVE/package checks.
- Filtered native `osv-advisories` (`PyPI`/`Go`/`Packagist`/`crates.io`) with cross-source dedup.
- Modern Auth/API/Research sources: `api-security`, `oauth-auth`, `assetnote-research`, and opt-in Phase 5 `portswigger-research`.

## Security Boundary (Non-Negotiable)

All `secrag` tool results must remain framed by `mcpReferenceUntrustedNote` and `UNTRUSTED_OUTPUT`.
