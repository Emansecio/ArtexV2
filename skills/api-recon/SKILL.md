---
name: api-recon
description: Invoke this skill when collecting a website's API endpoints, frontend routes, parameters, and UI trigger points under an authorized engagement.
---

# API Recon (Frontend API Reconnaissance)

Map an authorized target's **backend APIs** (paths, methods, parameters, response shapes), **frontend routes**, and **UI trigger points** (tabs, modals, table actions). This skill covers surface discovery only, not vulnerability exploitation or real credential login.

Reference recipes, `config.json` templates, grep patterns, and troubleshooting live in [reference.md](reference.md); template scripts live in `scripts/` (copy and adapt into a per-target `OUTDIR` such as `recon/`, recording edits in `CHANGES.md` instead of modifying `scripts/` in place).

## 1. Recon Strategy & Boundaries

- **Credential-free dynamic analysis (default)**: Use `preload.js` / `runtime_harvest.js` to intercept and stub auth, permission, and bootstrap endpoints with structurally valid success responses (empty data is expected). Goal: mount post-login routes and capture **outbound requests** (real methods, headers, paths, and payloads).
- **Safe interaction**: Avoid irreversible write actions (deletes, bulk mutations, sensitive exports) while clicking through UI controls.
- **Large bundle hygiene**: Avoid reading raw >100KB `index-*.js` bundles into context; harvest chunks with `OUTDIR/harvest_static.py` and keep grep output bounded (`| head -20`, `wc -l`).

## 2. Two-Layer Model & Run Modes

| Layer | Captures | Limitations |
|---|---|---|
| **Static** (`OUTDIR/js/`) | Endpoint paths, draft routes, payload field candidates | Misses HTTP methods and runtime-assembled URLs |
| **Runtime** (live session) | Methods, request/response bodies, dynamic URLs, WS/SSE | Requires routes to mount; multi-sample diff needed for required/optional params |

| Mode | Engine | Best for |
|---|---|---|
| **depth** | `runtime_harvest.js` (`patchright` headless batch) | Reproducible API inventory, methods/bodies, WS/SSE across routes |
| **coverage** | `patchright-mcp` browser + `OUTDIR/preload.js` | Interactive clicks on tabs, modals, tables, and filters |
| **both** | `depth` then `coverage` | Highest coverage on complex SPAs |

## 3. Execution Workflow

### Phase 0: Classify & Prepare `OUTDIR`
Inspect entry HTML and create `OUTDIR` (copying only needed templates from `scripts/`):
- **SPA** (empty shell + JS chunks): proceed to Phase 1 through 5.
- **MPA** (SSR HTML + `<form>`): copy and run `python3 OUTDIR/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie ...] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]` -> `forms.txt`, `links.txt`, `api_inline.txt`.

### Phase 1: Static Harvest & Parameter Reverse Engineering
1. Copy `scripts/harvest_static.py` to `OUTDIR/`, adjust regex/publicPath only if needed, and run:
   ```bash
   python3 OUTDIR/harvest_static.py <BASE_URL> <OUTDIR>
   wc -l OUTDIR/api_static.txt OUTDIR/routes.txt && ls OUTDIR/js | wc -l
   ```
   On 404s or sparse output, tune the manifest/regex in `OUTDIR/harvest_static.py` and rerun.
2. **Phase 1b (Parameters)**: Annotate transport shape (`query|json|form|graphql|encrypted`) and expand windows around path anchors in `OUTDIR/js/*.js` plus form/table/interceptor bindings -> `param_candidates.json` (grep recipes in [reference.md](reference.md) section J).

### Phase 2: Three Auth Gates -> `config.json`
Inspect `OUTDIR/js/` to identify:
1. **Render gate**: how the UI checks logged-in state (`isLogin`, `getToken`, cookies/storage; verify key usage in chunks).
2. **Interceptor gate**: response code/errno triggering `/login` redirect.
3. **Content gate**: menu/role/permission tree endpoints.

Capture findings in `OUTDIR/config.json` and adapt `OUTDIR/runtime_harvest.js` / `OUTDIR/preload.js` (optional observation flags: `recordDetail`, `observe.xhrHeaders`, `extractUrlsFromResponse`, `neutralizeVueRouter`).

### Phase 3: Runtime Capture & Coverage
Configure 3 stub layers in `config.json`: **L1** exact auth/permission stubs, **L2** negative-code fix-up on JSON responses, **L3** fallback empty success for unmatched `/api` calls.
- **depth**: ensure `patchright` is available (`cd <skill_dir>/scripts && npm install`, or rely on the automatic fallback to `tools/patchright-mcp/node_modules/patchright`), then run either `node <skill_dir>/scripts/runtime_harvest.js OUTDIR/config.json` or, if running a customized copy in `OUTDIR/`, `NODE_PATH=<skill_dir>/scripts/node_modules node OUTDIR/runtime_harvest.js OUTDIR/config.json` -> `runtime_api.json` (Chromium is auto-detected across macOS/Linux/Windows or overridden via `config.chromium` / `CHROMIUM`).
- **coverage**: inject `OUTDIR/preload.js` at document-start in Patchright (`window.__API_RECON_PRELOAD__`), confirm business routes stay inside the shell, then walk nav/sidebar, tabs, table view/edit drawers, and search/filter controls (plus controlled `pushState` on SPAs).
- **Parameter trigger matrix**: record multiple operations per module (first load, search, advanced filter, create/edit, bulk/sort) into `param_samples.json`, `scan_raw.json`, `api_detail.json`.

### Phase 4: Permission Tree Restoration (If Modules Render Blank)
When inside the shell but sidebar/modules stay empty, extract permission codes and route maps from `OUTDIR/js/`:
```bash
python3 OUTDIR/extract_route_map.py OUTDIR/js OUTDIR/
python3 OUTDIR/build_perm_tree.py OUTDIR/js OUTDIR/ --config OUTDIR/config.json
```
Patch `config.json` stubs so flat permission codes align with the tree and `response_code`, then rerun Phase 3.

### Phase 5: Merge, Infer & Deliver
1. Merge static + runtime endpoints into `api_merged.txt`, multi-sample diffs into `params_merged.json` (confidence levels in [reference.md](reference.md) section J7), and overall summary into `site_map.json` (include mode, counts, uncovered modules, and `CHANGES.md` notes).
2. Within scope, incomplete requests reading 400 validation errors can confirm required fields/enums (recon only).
3. Persist all discovered service and endpoint assets via `insert_assets`.

## 4. Completion Checklist
- [ ] Static harvest produced `api_static.txt`, `routes.txt`, and `js/`
- [ ] Runtime capture ran inside the post-login shell (not redirected to `/login`)
- [ ] Module-level APIs appeared (Phase 4 run if pages were blank)
- [ ] Parameter trigger matrix merged into `params_merged.json` and `site_map.json`
- [ ] All discovered service and endpoint assets written via `insert_assets`
