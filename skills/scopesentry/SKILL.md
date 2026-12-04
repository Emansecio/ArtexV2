---
name: scopesentry
description: "Manage the security scanning platform (projects, tasks, templates, assets, nodes) through the ScopeSentry MCP. Invoke this skill when creating scans, querying assets, or reading scan results."
mcps: ScopeSentry
---

# ScopeSentry MCP Playbook

ScopeSentry tools are exposed as deferred MCP tools (`mcp__ScopeSentry__<tool>`). Load this skill, inspect exact parameter schemas via `SearchExtraTools` (e.g. `select:mcp__ScopeSentry__list_projects,mcp__ScopeSentry__list_assets`), and invoke via `ExecuteExtraTool`. Connection settings (`http(s)://<host>/mcp`, `X-API-Key: ssk_...` or Bearer token) live in ArtexV2 **Settings -> MCP**.

## Non-Obvious API & Query Invariants

1. **IDs vs display names**:
   - `filter.project` and `create_scan_task.project` require the project **ObjectID** (`id` / `children[].value` from `list_projects` or `list_projects_data`), never the display name.
   - `create_scan_task.template` requires the template **ObjectID** (`list_scan_templates` / `create_scan_template`), never the template name.
   - `create_scan_task.node` takes online node **names** (`list_nodes`).
   - `task` filters (`search` or `filter.task`) take the task **name** (`list_tasks`).
2. **`project` cannot go in `search`**: putting `project` inside `search` is invalid or fails with `&&`. Always pass it via `filter.project` when you have a project constraint (and the `asset_type` supports it).
3. **Search DSL index rules (not SQL)**:
   - Operators: `==` (exact), `=` (regex fuzzy), `!=` (exclude), `&&` (AND), `||` (OR).
   - Indexed fields (`domain`, `ip`, `port`, `title`, etc.) **only use the index** with `==` exact equality or `^` prefix matching (e.g. `domain=^example.com`). Plain `=` triggers unindexed regex scans and stalls on large tables; avoid or pair with `filter.project`.
   - Common search fields across all asset types: `tag`, `task`, `rootDomain`.
4. **Filter object semantics**: in `filter` JSON, multiple values under one key mean **OR**; separate keys mean **AND**. `search` and `filter` can be combined.
5. **Counting without paging**: call `count_assets` (same `asset_type`, `search`, `filter` as `list_assets`) to get `{ "total": N }` instead of paginating `list_assets`.
6. **Type-specific quirks**:
   - `sort` (e.g. `{"length": "ascending"}`) only works on `UrlScan` and `DirScanResult`; other types ignore it.
   - HTTP status filtering: `UrlScan` uses `filter.status`; `DirScanResult` supports `statuscode==200` in `search` or `filter.status`; `asset` uses `statuscode`.
   - `SensitiveResult` rule filtering uses `sname` in `search`/`filter` (or `sid` parameter).
   - `asset_type` values without `filter.project` support: `UrlScan`, `DirScanResult`, `SensitiveResult`, `PageMonitoring`, `SubdomainTakerResult`.

## Two-Stage Root-Domain Scan Pattern (Recommended)

Distributed scan tasks dispatch per **single target**. Passing a root domain into a full pipeline forces one node to run all downstream modules for every discovered subdomain, causing skew and timeouts. Always split root-domain full recon into two stages:

1. **Stage 1 (subdomain discovery)**: `targetSource: "general"`, newline-separated root domains in `target`, template enabling only `SubdomainScan` + `SubdomainSecurity`. Wait for completion via `get_task`.
2. **Stage 2 (downstream modules)**: `targetSource: "subdomain"`, `search: "task==\"<stage-1-task-name>\""` (plus `project` ObjectID if scoped), template with port/asset/vuln modules (omitting `SubdomainScan`). Each subdomain dispatches independently across nodes.

## Scan Template Module Names

`TargetHandler`, `SubdomainScan`, `SubdomainSecurity`, `PortScanPreparation`, `PortScan`, `PortFingerprint`, `AssetMapping`, `AssetHandle`, `URLScan`, `WebCrawler`, `URLSecurity`, `DirScan`, `VulnerabilityScan`, `PassiveScan`

Create custom templates by listing modules (`list_plugin_modules`), fetching plugin `hash` + defaults (`list_plugins`), and passing `modules` (`module -> [hash...]`) to `create_scan_template`.

## Quick Troubleshooting

| Symptom | Check |
|---|---|
| No MCP tools / 401 / 403 | Verify ScopeSentry URL, running status, and API key in Settings -> MCP |
| Empty asset results | Confirm `filter.project` uses ObjectID (not name) and `project` is not inside `search` |
| Task/template creation fails | Verify `template` is an ObjectID and `node` is an online node name |
| Slow or timed-out query | Add `filter.project`, switch `=` to `==` or `^` prefix, lower `pageSize` |
