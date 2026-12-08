# Especificação Arquitetural: Suíte Ofensiva Autônoma Nativa no ArtexV2

**Status:** Proposta Técnica para Implementação  
**Data:** 2026-12-06  
**Escopo:** Evolução nativa do proxy MITM, engine de tráfego, gestão de sessões, OAST/OOB, fuzzing, race conditions e consciência agêntica no ArtexV2 para operação 100% autônoma (zero intervenção humana).

---

## 1. Visão Geral, Contexto e Diretrizes Arquiteturais

O objetivo desta especificação é transformar a infraestrutura de tráfego já existente no ArtexV2 em uma **suíte ofensiva HTTP/HTTPS/WebSocket/OAST autônoma e nativa**. Ao iniciar o Artex, todo o ecossistema de captura, consulta, replay diferencial, matriz de autorização multi-sessão, OOB/Interactsh, race condition, fuzzing stateful, tamper por task, WebSocket ativo e análise de entropia deve estar disponível imediatamente para os agentes (`worker`, `retester` e `planner`), sem exigir proxy externo (como Caido ou Burp), sem configuração manual de flags ou variáveis de ambiente pelo operador, e sem depender de intervenção humana durante a execução.

### 1.1 Referências Externas Analisadas e Fronteiras de Licença

Esta arquitetura combina os padrões de maior retorno operacional de quatro ecossistemas:

1. **Open Suite** ([github.com/scottsturrock/open-suite](https://github.com/scottsturrock/open-suite)): alternativa open-source ao Burp Suite em Java Swing sobre o motor headless do OWASP ZAP, licenciada sob **GNU AGPL-3.0**, explicitamente sem recursos de IA por design. Traz excelentes modelos de domínio: `AttackEngine` (Sniper, Battering Ram, Pitchfork, Cluster Bomb) com armazenamento headers-only de probes em massa, `SessionManager` + `CookieJar` + `Macro` + `SessionGuard`, `SiteMapDiff`, cliente `Interactsh` nativo (RSA-OAEP SHA-256 + AES-CFB) e `SequencerTool` (entropia de Shannon + bateria FIPS 140-2). **Diretriz de licença (AGPL-3.0):** o ArtexV2 adota apenas os padrões arquiteturais e conceitos funcionais; toda implementação será escrita de forma limpa e nativa em Go nos pacotes `traffic/`, `db/`, `server/` e `agent/`, sem acoplar JVM/ZAP nem reutilizar código AGPL.
2. **Caido** ([docs.caido.io](https://docs.caido.io)): modelo de filtros estruturados estilo HTTPQL/StreamQL, Replay Pipelines (`Last Byte Synchronization` e HTTP/2 `Single Packet Attack`), Automate com extratores regex e Match & Replace.
3. **PortSwigger / Burp Suite** ([portswigger.net](https://portswigger.net) e [github.com/portswigger/mcp-server](https://github.com/portswigger/mcp-server)): `Session Handling Rules`, `Autorize` / `AuthMatrix` / `Auth Analyzer` (Enforcement Detectors) e pesquisa de HTTP/2 Single-Packet Attack (`Turbo Intruder`).
4. **ProjectDiscovery Interactsh** ([github.com/projectdiscovery/interactsh](https://github.com/projectdiscovery/interactsh)) e **Strix** ([github.com/usestrix/strix](https://github.com/usestrix/strix)): protocolo OAST criptografado (DNS/HTTP/SMTP, servidor público ou self-hosted) e lições empíricas de uso agêntico do Strix, especificamente manter a superfície de tools compacta, usar mutações estruturadas com recálculo automático de `Content-Length` (evitando falhas como a issue #1681 do Strix) e manter a documentação das tools estritamente alinhada ao parser/schema (evitando falhas como a issue #1747 do Strix).

### 1.2 Diagnóstico do Estado Atual do ArtexV2 (Base Já Existente)

Uma auditoria direta do repositório confirma que grande parte da fundação já existe no backend em Go, mas permanece isolada em APIs da UI ou subexposta aos agentes:

- **Proxy MITM e Armazenamento (`traffic/traffic.go`, `traffic/stream.go`, `traffic/socks5.go`, `traffic/transparent.go`)**:
  - `go-mitmproxy v1.9.2` (`go.mod:18`, `traffic/traffic.go:161`) escutando por padrão em `127.0.0.1:8788` (`cmd/artex/main.go:114`), gravando em SQLite + FTS5 trigram (`ex_fts`, `minTrigram = 3`, `traffic/traffic.go:63,72`) e blobs content-addressed por SHA-256 (`_blobs/`).
  - Suporte nativo a WebSocket e SSE (`traffic/stream.go:52-74`), SOCKS5 CONNECT/UDP (`traffic/socks5.go`, `traffic/socks5_udp.go`) e TCP transparente no Linux (`traffic/transparent_linux.go`).
  - **Gap de HTTP/2 no MITM:** em erros envolvendo `http2`/`protocol error`, `maybePassthrough` (`traffic/traffic.go:426-459`) coloca o host em passthrough TLS opaco, sem captura ou rewrite.
  - **Gap de ativação default:** `settingTrafficCapture` inicia como `false` em `server/manager.go:521` quando não há valor salvo no Postgres.
- **Consultas de Tráfego (`traffic/traffic.go`)**:
  - `PageQuery` (`traffic/traffic.go:1074-1120`) já suporta filtros de `Method`, `Status` (ex.: `2xx`, `403`), `RespMin`/`RespMax`, `Rewritten` e `Sort`, além das colunas `content_type`, `task_id` e `url_template` já existirem na tabela `exchanges`.
  - Porém, `Tools()` (`traffic/traffic.go:2212-2366`) expõe ao agente apenas `traffic_search` (exigindo `host`, aceitando somente `contains` e `body_contains`, limite máximo de 10 linhas), `traffic_get`, `traffic_blob` e `traffic_messages`.
- **Replay, CSRF e Segurança (`traffic/replay.go`, `traffic/replay_csrf.go`, `traffic/replay_safety.go`)**:
  - `Traffic.Replay` (`traffic/replay.go:147`) já injeta nonces internos para marcar `is_replay=1` e associar `task_id`, com `RefreshReplayCSRF` (`traffic/replay_csrf.go:20`), `ClassifyReplaySafety` (`traffic/replay_safety.go:42`) e `IsAuthStale` (`traffic/replay_safety.go:177`).
  - Tudo isso só é chamado pela UI/API (`server/server.go:4013`) e pelos oracles internos (`server/finding_oracles.go`). O agente não possui uma tool `traffic_replay`.
- **Rewrite Rules e Tamper Hooks VM (`traffic/rewrite/`, `traffic/hookvm/`)**:
  - Motor declarativo de 9 ações (`traffic/rewrite/rule.go:38-83`) e VM Go determinística com 11 pacotes seguros e sem I/O (`traffic/hookvm/eval.go`, `validate.go`, `stdlib.go`).
  - Ambos têm escopo global (`db/migrations/0005_traffic_rewrite_rules.sql`, `db/migrations/0011_traffic_tamper_hooks.sql`), sem `task_id`, sem cobertura WebSocket e sem tools para o agente.
- **Analisador Passivo (`traffic/analyzer/`, `server/passive_intel.go`, `db/passive_signals.go`)**:
  - Engine em tempo real (`traffic/analyzer/engine.go`) detectando secrets, stack traces, falhas de CORS/OAuth/JWT, campos ocultos HTML, AST de JS/SourceMaps, GraphQL e desvios de OpenAPI, já injetado no `graphOverview` via `passive_signals`.
- **Credenciais, OOB e Oracles (`db/task_credentials.go`, `server/finding_oracles.go`, `server/finding_oracle_oob.go`)**:
  - `TaskCredential` armazena apenas `domain`, `username`, `password` (criptografado via `db/secrets.go`) e `note`. Não há `role`, `CookieJar` estruturado nem re-login automático quando `IsAuthStale` dispara.
  - `runIDOROracle` (`server/finding_oracles.go:699`) apenas remove headers de auth (teste unauth), sem replay diferencial entre Usuário A e Usuário B.
  - `server/finding_oracle_oob.go` possui apenas listener HTTP local com espera fixa de 3 segundos (`oobWaitTimeout`), exige `ARTEX_OOB_CALLBACK_URL`/`ARTEX_OOB_LISTEN_ADDR` manuais para alvos públicos e não expõe tool OOB para o agente.
- **Escopo, Egress e Orçamento (`intercept/`, `egress/`, `agent/budget.go`)**:
  - O Artex já conta com `intercept.PinnedDialer` (`intercept/target_dial.go`), `target_gate` (`intercept/target_gate.go`), `RedirectCheck` (`intercept/target_redirect.go`), `egress.Governor` (`egress/egress.go`) e `BudgetLedger`/`IntentMeter` (`agent/budget.go`).

### 1.3 Resumo Comparativo e Anti-Padrões Descartados

| Capacidade | Open Suite / Caido | ArtexV2 Atual | Decisão para o Artex Autônomo |
| :--- | :--- | :--- | :--- |
| Busca no histórico | HTTPQL / `HistoryFilter` + `SiteMap` | `PageQuery` só na UI; `traffic_search` limitado | Evoluir `traffic_search` + criar `traffic_sitemap` (Eager) |
| Repeater + Diff | `RepeaterTool` + `ComparerTool` / Replay Pipelines | `Traffic.Replay` + `RefreshCSRF` só internos | Criar `traffic_replay` com mutação estruturada + `ReplayDiff` (Eager) |
| Sessões e Auth Matrix | `CookieJar` + `SessionGuard` / `Autorize` / `AuthMatrix` | Só `task_credentials`; IDOR oracle só unauth | Criar `SessionManager` (`traffic_session`) + `traffic_auth_matrix` (Eager) |
| Collaborator / OAST | `Interactsh` nativo (DNS/HTTP/SMTP) | HTTP-only de 3s, sem tool pro agente | Cliente Go `Interactsh` + `traffic_oob` + sync no blackboard (Eager) |
| Race Conditions | Caido HTTP/2 Single Packet + Last-Byte Sync | Inexistente; H2 cai em passthrough | Criar `traffic_race` com motor H2 raw + barreira H1 (Deferred) |
| Intruder / Automate | `AttackEngine` (4 modos) + probes headers-only | Inexistente (depende de shell) | Criar `traffic_fuzz` com clustering + probes headers-only (Deferred) |
| Match & Replace + WS | HTTP/WS Match & Replace + Scripts | Rewrite + HookVM só globais; WS read-only | Escopar por `task_id` (`traffic_rewrite_rule`) + `traffic_ws_send` (Deferred) |
| Sequencer (Entropia) | Shannon + bateria FIPS 140-2 | Inexistente | Criar `traffic_token_entropy` em Go puro (Deferred) |

**Anti-padrões de GUI humana descartados intencionalmente:**
1. **Interceptação manual bloqueante (`InterceptQueue` / `set_proxy_intercept_state`):** trava loops autônomos esperando clique humano.
2. **Exposição 1:1 de 60+ tools de UI:** como observado em `caido-mcp-server`, dezenas de tools espelhando abas, cores e pastas inflam o system prompt e reduzem a precisão de escolha do modelo.
3. **Tools triviais de codec (`base64_encode`, `url_decode`):** consomem turnos inteiros de LLM para operações que o próprio agente ou a engine em Go resolvem inline.
4. **Paginação crua de histórico sem filtragem de estáticos:** inunda a janela de contexto com CSS, fontes, imagens e headers repetitivos (`Date`, `ETag`, `CF-RAY`).

---

## 2. Arquitetura Alvo: Suíte Ofensiva Nativa de 14 Ferramentas (7 Eager + 7 Deferred)

A suíte segue o princípio **14 Tools de Alta Alavancagem com Agregação Server-Side**: as **7 ferramentas Eager** cobrem o ciclo principal de reconhecimento, inspeção, replay, sessão, controle de acesso e callbacks OOB (ficando sempre visíveis no schema inicial do agente); as **7 ferramentas Deferred** ficam registradas via `deferBuiltinTools` (`agent/deferred.go`) e são carregadas sob demanda via `SearchExtraTools`, com custo zero de schema nos turnos rotineiros.

```mermaid
flowchart TD
    P["Planner (graphOverview + traffic_sitemap + oob_interactions)"] -->|Despacha intents| W["Worker / Retester (7 Eager + 7 Deferred)"]
    W -->|"Eager: search, sitemap, get, replay, session, auth_matrix, oob"| TS["Traffic Suite Engine (Go)"]
    W -->|"Deferred: blob, messages, race, fuzz, rewrite_rule, ws_send, token_entropy"| TS
    TS --> SM["Task SessionManager (CookieJar + RefreshSingleflight)"]
    TS --> OOB["OAST / Interactsh Manager + Poller"]
    TS --> RW["Task-Scoped Rewrite + HookVM Overlay"]
    TS --> NET["egress.Governor + intercept.PinnedDialer + target_gate"]
    B["Browser MCP (Chromium)"] -->|HTTP_PROXY marcado com task_id| PROXY["MITM Proxy (traffic.go + stream.go)"]
    SHELL["Bash / Tools"] -->|HTTP_PROXY marcado com task_id| PROXY
    NET --> TARGET["Alvo Autorizado"]
    PROXY --> TARGET
    PROXY --> PA["Passive Analyzer (secrets, JS, GraphQL, OpenAPI)"]
    PROXY --> SQLITE[("SQLite + FTS5 + _blobs/")]
    TS --> SQLITE
    SM --> PG[("Postgres (task_auth_profiles, oob_*, passive_signals, findings)")]
    OOB --> PG
    PA --> PG
    PG -->|"graphOverviewData()"| P
    PG -->|"graphOverviewData() + resumeSync"| W
```

### Matriz Mestra das 14 Ferramentas

| # | Tool Name | Tier | Inspiração Principal | Agentes Visíveis | IntentMode Gate | Bloqueada no Wrap-Up? | MicroCompact? | Arquivos Principais |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `traffic_search` | **Eager** | Caido HTTPQL + `PageQuery` | `worker`, `retester` | Todos (RO) | Não | Sim | `traffic/tools_search.go`, `traffic/traffic.go` |
| 2 | `traffic_sitemap` | **Eager** | Open Suite `SiteMap` + `SiteMapDiff` | `worker`, `retester`, `planner` | Todos (RO) | Não | Sim | `traffic/tools_sitemap.go`, `traffic/traffic.go` |
| 3 | `traffic_get` | **Eager** | Caido View + `grep` server-side | `worker`, `retester` | Todos (RO) | Não | Sim | `traffic/tools_get.go`, `traffic/traffic.go` |
| 4 | `traffic_replay` | **Eager** | Open Suite `Repeater` + `Comparer` | `worker`, `retester` | Ativo | **Sim** | Não | `traffic/tools_replay.go`, `traffic/replay.go` |
| 5 | `traffic_session` | **Eager** | Open Suite `SessionManager` + `SessionGuard` | `worker`, `retester` | Ativo | **Sim** (write) | Não | `server/session_manager.go`, `db/traffic_sessions.go` |
| 6 | `traffic_auth_matrix` | **Eager** | `Autorize` / `AuthMatrix` + `SiteMapDiff` | `worker`, `retester` | Ativo | **Sim** | Não | `server/auth_matrix.go`, `server/finding_oracles.go` |
| 7 | `traffic_oob` | **Eager** | Open Suite `Interactsh` + Correlator | `worker`, `retester`, `planner` (`poll`) | `poll`: Todos / `mint`: Ativo | **Sim** (`mint`) | Sim (`poll`) | `server/oob_manager.go`, `traffic/interactsh.go` |
| 8 | `traffic_blob` | **Deferred** | ArtexV2 (existente) | `worker`, `retester` | Todos (RO) | Não | Sim | `traffic/traffic.go` |
| 9 | `traffic_messages` | **Deferred** | ArtexV2 + Caido StreamQL (existente) | `worker`, `retester` | Todos (RO) | Não | Sim | `traffic/traffic.go`, `traffic/stream.go` |
| 10 | `traffic_race` | **Deferred** | Caido / Turbo Intruder Single-Packet | `worker`, `retester` | Ativo | **Sim** | Não | `traffic/race.go`, `traffic/tools_race.go` |
| 11 | `traffic_fuzz` | **Deferred** | Open Suite `AttackEngine` + Caido Automate | `worker`, `retester` | Ativo | **Sim** | Não | `traffic/fuzz.go`, `traffic/tools_fuzz.go` |
| 12 | `traffic_rewrite_rule` | **Deferred** | Caido Match & Replace + Artex `hookvm` | `worker`, `retester` | Ativo | **Sim** | Não | `server/task_rewrites.go`, `traffic/rewrite_flow.go` |
| 13 | `traffic_ws_send` | **Deferred** | Open Suite `WebSocket` + Caido WS Replay | `worker`, `retester` | Ativo | **Sim** | Não | `traffic/ws_replay.go`, `traffic/tools_ws.go` |
| 14 | `traffic_token_entropy` | **Deferred** | Open Suite `SequencerTool` (Shannon + FIPS 140-2) | `worker`, `retester` | Ativo | **Sim** | Sim | `traffic/entropy.go`, `traffic/tools_entropy.go` |

---

## 3. Especificação Detalhada das 14 Ferramentas

Para preservar compatibilidade limpa com `server/manager.go`, `Traffic.Tools(opts ...ToolOption)` passará a receber dependências de contexto da task (`TaskID`, `SessionResolver`, `OOBClient`, `TaskRewriteOverlay`, `DialContext`, `RedirectCheck`, `Pacer`), mantendo `traffic.SeedToolMetas()` funcional para o bootstrap de schemas no Postgres.

---

### 3.1 `traffic_search` (Eager | Evolução)

- **Inspiração:** Caido HTTPQL (`docs.caido.io`) e `Open Suite HistoryFilter`, aproveitando os campos que o `PageQuery` de [traffic.go](file:///Users/thiagomacbookpro/ArtexV2/traffic/traffic.go#L1074-L1120) já implementa.
- **O que muda e qual capacidade o modelo ganha:** hoje o agente só filtra por `host`, `contains` e `body_contains` (limite 10). Com a evolução, passa a filtrar em uma única consulta por `method`, `status` (`"403"`, `"5xx"`, `"2xx,302"`), `content_type`, `resp_min`/`resp_max`, `rewritten`, `source_tool`, `task_only` e `exclude_static` (default `true`, ocultando imagens/CSS/fontes). O agente encontra endpoints vulneráveis, respostas anômalas e leaks sem poluir o contexto.
- **Onde implementar:**
  - Modificar `traffic/traffic.go` (`PageQuery`, `pageWhere`, `query` e `Tools`).
  - Criar `traffic/tools_search.go` (isolando builders/handlers das tools de busca).
  - Atualizar upgrade flag em `server/finding_workflow.go` (`traffic_suite_tools_v1`).

**Input Schema (JSON Schema):**
```json
{
  "type": "object",
  "properties": {
    "host": { "type": "string", "description": "Host or host:port or URL (required unless task_only=true)" },
    "method": { "type": "string", "description": "GET, POST, PUT, DELETE, PATCH, OPTIONS" },
    "contains": { "type": "string", "description": "Substring in URL or url_template" },
    "body_contains": { "type": "string", "description": "FTS5 trigram search (>=3 chars) across headers/bodies" },
    "status": { "type": "string", "description": "Exact code ('403'), class ('5xx'), or comma list ('200,201,302')" },
    "content_type": { "type": "string", "description": "Substring filter, e.g. 'json', 'html', 'xml'" },
    "resp_min": { "type": "integer", "description": "Minimum response bytes" },
    "resp_max": { "type": "integer", "description": "Maximum response bytes" },
    "rewritten": { "type": "string", "enum": ["rewritten", "original"] },
    "exclude_static": { "type": "boolean", "description": "Skip css/images/fonts/media (default true)" },
    "task_only": { "type": "boolean", "description": "Filter exchanges tagged with current task_id (default false)" },
    "sort": { "type": "string", "enum": ["ts", "status", "resp_len"] },
    "order": { "type": "string", "enum": ["desc", "asc"] },
    "limit": { "type": "integer", "description": "Default 10, max 25" },
    "page": { "type": "integer", "description": "Zero-based page index" }
  }
}
```

**Output Schema (JSON compacto):**
```json
{
  "total_matched": 42,
  "page": 0,
  "rows": [
    { "id": "ex_91a", "method": "POST", "url": "https://api.acme.test/v1/orders/18/refund", "status": 403, "ct": "application/json", "len": 148, "ms_ts": 1796599100, "src": "proxy" }
  ]
}
```

**Contratos Go:**
```go
// traffic/tools_search.go
type SearchFilter struct {
	Host          string `json:"host"`
	Method        string `json:"method"`
	Contains      string `json:"contains"`
	BodyContains  string `json:"body_contains"`
	Status        string `json:"status"`
	ContentType   string `json:"content_type"`
	RespMin       int64  `json:"resp_min"`
	RespMax       int64  `json:"resp_max"`
	Rewritten     string `json:"rewritten"`
	ExcludeStatic *bool  `json:"exclude_static"` // default true
	TaskOnly      bool   `json:"task_only"`
	TaskID        string `json:"-"`              // injected server-side
	Sort          string `json:"sort"`
	Order         string `json:"order"`
	Limit         int    `json:"limit"`          // clamped [1..25], default 10
	Page          int    `json:"page"`
}

func (t *Traffic) SearchExchanges(f SearchFilter) ([]ExchangeMeta, int, error)
```

---

### 3.2 `traffic_sitemap` (Eager | Nova)

- **Inspiração:** Open Suite `SiteMap` e `SiteMapDiff` (`src/opensuite/target/SiteMapDiff.java`).
- **O que muda e qual capacidade o modelo ganha:** hoje, se uma página dispara 300 chamadas a `/api/users/1`, `/api/users/2`, etc., `traffic_search` devolve registros repetitivos e gasta turnos do agente para descobrir o mapa de ataque. `traffic_sitemap` agrupa por `(host, method, url_template)` direto no SQLite, retornando a superfície deduplicada com status observados, `sample_id` mais recente, presença de auth (`Cookie`/`Authorization`) e parâmetros observados. Permite ainda comparar hosts/roles quando combinado com `source_tool`.
- **Onde implementar:**
  - Criar `traffic/tools_sitemap.go`.
  - Adicionar índice `idx_exchanges_task_template` no schema SQLite em `traffic/traffic.go`.
  - Expor em `Traffic.Tools` e liberar read-only também para o `planner` em `server/assembly.go`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "host": { "type": "string", "description": "Host filter (optional if task_only=true)" },
    "path_prefix": { "type": "string", "description": "Filter url_template prefix, e.g. '/api/v2'" },
    "methods": { "type": "array", "items": { "type": "string" } },
    "exclude_static": { "type": "boolean", "description": "Default true" },
    "task_only": { "type": "boolean", "description": "Default false" },
    "limit": { "type": "integer", "description": "Unique endpoints returned, default 40, max 100" },
    "offset": { "type": "integer" }
  }
}
```

**Output Schema:**
```json
{
  "total_unique_routes": 28,
  "routes": [
    {
      "host": "api.acme.test",
      "method": "PUT",
      "url_template": "/api/v1/users/{id}/role",
      "statuses": [200, 403],
      "hits": 14,
      "min_len": 48,
      "max_len": 512,
      "sample_id": "ex_77b",
      "ct": "application/json"
    }
  ]
}
```

**Contratos Go:**
```go
// traffic/tools_sitemap.go
type SiteMapQuery struct {
	Host          string   `json:"host"`
	PathPrefix    string   `json:"path_prefix"`
	Methods       []string `json:"methods"`
	ExcludeStatic *bool    `json:"exclude_static"`
	TaskOnly      bool     `json:"task_only"`
	TaskID        string   `json:"-"`
	Limit         int      `json:"limit"`  // default 40, max 100
	Offset        int      `json:"offset"`
}

type SiteMapRoute struct {
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	Statuses    []int  `json:"statuses"`
	Hits        int    `json:"hits"`
	MinLen      int    `json:"min_len"`
	MaxLen      int    `json:"max_len"`
	SampleID    string `json:"sample_id"`
	ContentType string `json:"ct,omitempty"`
}

func (t *Traffic) QuerySiteMap(q SiteMapQuery) ([]SiteMapRoute, int, error)
```

---

### 3.3 `traffic_get` (Eager | Evolução)

- **Inspiração:** Caido Request/Response Viewer com modos de compressão orientados por fase (Recon vs Exploit).
- **O que muda e qual capacidade o modelo ganha:** hoje `traffic_get` corta o request em 1.500 bytes e o response em 2.700 bytes indiscriminadamente (`traffic/traffic.go:2278`), o que desperdiça espaço com headers de CDN (`CF-RAY`, `Date`, `ETag`, `Server-Timing`) e muitas vezes corta justamente a stack trace ou o payload refletido no fim do HTML. O novo `traffic_get` oferece:
  - `view="compact"` (default): remove headers ruidosos de infra preservando headers de segurança/sessão (`Authorization`, `Cookie`, `Set-Cookie`, `Location`, `Content-Type`, `CSP`, `Access-Control-*`, `X-CSRF-*`) e colapsa arrays JSON repetitivos para esquema + primeiro item.
  - `view="full"`: entrega até o teto seguro do tool output (~8 KB por seção, com link `@blob` se exceder) para verificação rigorosa de exploit.
  - `view="headers_only"`: devolve só request line, status e headers.
  - `grep_regex` + `context_chars`: extrai do corpo completo (mesmo em blobs grandes) apenas os trechos onde há match, economizando milhares de tokens.
- **Onde implementar:** criar `traffic/tools_get.go`, atualizar `Traffic.Tools` em `traffic/traffic.go` e flag `traffic_suite_tools_v1` em `server/finding_workflow.go`.

**Input Schema:**
```json
{
  "type": "object",
  "required": ["id"],
  "properties": {
    "id": { "type": "string" },
    "view": { "type": "string", "enum": ["compact", "full", "headers_only"], "description": "Default 'compact'" },
    "grep_regex": { "type": "string", "description": "Optional regex applied server-side against full request+response before clipping" },
    "context_chars": { "type": "integer", "description": "Snippet radius around grep matches (default 180, max 600)" }
  }
}
```

**Contratos Go:**
```go
// traffic/tools_get.go
type GetViewMode string

const (
	GetViewCompact     GetViewMode = "compact"
	GetViewFull        GetViewMode = "full"
	GetViewHeadersOnly GetViewMode = "headers_only"
)

type GetOptions struct {
	ID           string      `json:"id"`
	View         GetViewMode `json:"view"`
	GrepRegex    string      `json:"grep_regex"`
	ContextChars int         `json:"context_chars"`
}

func RenderExchangeView(reqRaw, respRaw string, opts GetOptions) (string, error)
```

---

### 3.4 `traffic_replay` (Eager | Nova)

- **Inspiração:** Open Suite `RepeaterTool` + `ComparerTool` + `RequestDiff`, Caido Replay e `usestrix/strix` (`repeat_request` estruturado evitando bug de `Content-Length` da issue #1681).
- **O que muda e qual capacidade o modelo ganha:** hoje o agente precisa reescrever `curl` ou scripts Python no shell para testar qualquer hipótese, frequentemente errando cookies, headers de sessão, encoding ou CSRF. Com `traffic_replay`, o agente parte de um `from_id` real capturado, aplica patches estruturados (headers, query, JSON path, form, body ou substituição de substring) com recálculo automático de `Content-Length`, refresh automático de CSRF (`RefreshReplayCSRF`), detecção de sessão expirada (`IsAuthStale`) com tentativa automática de refresh via `SessionManager` (máximo 1 retry), grava o novo `traffic_id` pronto para `traffic_refs` e já recebe um **diff estruturado** contra o request original (`status_delta`, `len_delta`, `rtt_ms`, `header_diff`, `json_diff`, `reflected_tokens`, `error_signatures`). Inclui `preserve_raw_framing` + `raw_body` para testes avançados de HTTP smuggling/desync.
- **Onde implementar:**
  - Criar `traffic/replay_diff.go` e `traffic/tools_replay.go`.
  - Evoluir `traffic/replay.go` para suportar `PreserveRawFraming` quando necessário e retornar o `ExchangeID` recém-gravado diretamente em `ReplayResult.ExchangeID`.
  - Integrar `SessionManager` (Onda 2) e `intercept.PinnedDialer` / `target_gate`.

**Input Schema:**
```json
{
  "type": "object",
  "required": ["from_id"],
  "properties": {
    "from_id": { "type": "string", "description": "Baseline exchange id from traffic_search or traffic_sitemap" },
    "profile": { "type": "string", "description": "Optional traffic_session profile name to inject auth headers/cookies" },
    "method": { "type": "string" },
    "url": { "type": "string", "description": "Full URL override (optional)" },
    "set_query": { "type": "object", "additionalProperties": { "type": "string" } },
    "drop_query": { "type": "array", "items": { "type": "string" } },
    "set_headers": { "type": "object", "additionalProperties": { "type": "string" } },
    "drop_headers": { "type": "array", "items": { "type": "string" } },
    "json_patch": { "type": "object", "description": "Dot-path or top-level JSON key overrides on JSON request body" },
    "form_patch": { "type": "object", "additionalProperties": { "type": "string" } },
    "body_replace": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["find", "replace"],
        "properties": { "find": { "type": "string" }, "replace": { "type": "string" } }
      }
    },
    "raw_body": { "type": "string", "description": "Full body replacement; Content-Length recalculated unless preserve_raw_framing=true" },
    "preserve_raw_framing": { "type": "boolean", "description": "Advanced: keep explicit Content-Length / Transfer-Encoding for smuggling tests" },
    "refresh_csrf": { "type": "boolean", "description": "Auto-fetch and patch CSRF token using traffic/replay_csrf.go (default false)" },
    "apply_rules": { "type": "boolean", "description": "Apply active rewrite rules (default false)" },
    "enforce_safety": { "type": "boolean", "description": "Run ClassifyReplaySafety guard (default false for explicit agent replay)" },
    "probe_tokens": { "type": "array", "items": { "type": "string" }, "description": "Optional canary strings to check reflection/encoding in response" }
  }
}
```

**Output Schema:**
```json
{
  "traffic_id": "ex_99c",
  "baseline_id": "ex_91a",
  "recorded": true,
  "auth_stale": false,
  "auto_refreshed": false,
  "status": 200,
  "baseline_status": 403,
  "len": 842,
  "len_delta": 694,
  "duration_ms": 112,
  "baseline_ms": 45,
  "diff": {
    "headers_added": ["X-Debug-Role: admin"],
    "headers_changed": ["Content-Type"],
    "json_keys_added": ["data.secret_key", "data.owner_email"],
    "json_keys_removed": ["error"],
    "reflected": [{ "token": "artex77", "contexts": ["body_raw", "header:X-Echo"] }],
    "error_markers": ["SQLSTATE[42000]"]
  },
  "response_preview": "{\"data\":{\"secret_key\":\"sk_live_...\"}}"
}
```

**Contratos Go:**
```go
// traffic/replay_diff.go
type BodyReplaceOp struct {
	Find    string `json:"find"`
	Replace string `json:"replace"`
}

type StructuredReplayInput struct {
	FromID             string            `json:"from_id"`
	Profile            string            `json:"profile,omitempty"`
	Method             string            `json:"method,omitempty"`
	URL                string            `json:"url,omitempty"`
	SetQuery           map[string]string `json:"set_query,omitempty"`
	DropQuery          []string          `json:"drop_query,omitempty"`
	SetHeaders         map[string]string `json:"set_headers,omitempty"`
	DropHeaders        []string          `json:"drop_headers,omitempty"`
	JSONPatch          map[string]any    `json:"json_patch,omitempty"`
	FormPatch          map[string]string `json:"form_patch,omitempty"`
	BodyReplace        []BodyReplaceOp   `json:"body_replace,omitempty"`
	RawBody            *string           `json:"raw_body,omitempty"`
	PreserveRawFraming bool              `json:"preserve_raw_framing,omitempty"`
	RefreshCSRF        bool              `json:"refresh_csrf,omitempty"`
	ApplyRules         bool              `json:"apply_rules,omitempty"`
	EnforceSafety      bool              `json:"enforce_safety,omitempty"`
	ProbeTokens        []string          `json:"probe_tokens,omitempty"`
}

type ReflectionHit struct {
	Token    string   `json:"token"`
	Contexts []string `json:"contexts"` // e.g. body_raw, body_html_escaped, header:<name>
}

type ReplayDiff struct {
	HeadersAdded    []string        `json:"headers_added,omitempty"`
	HeadersRemoved  []string        `json:"headers_removed,omitempty"`
	HeadersChanged  []string        `json:"headers_changed,omitempty"`
	JSONKeysAdded   []string        `json:"json_keys_added,omitempty"`
	JSONKeysRemoved []string        `json:"json_keys_removed,omitempty"`
	JSONKeysChanged []string        `json:"json_keys_changed,omitempty"`
	Reflected       []ReflectionHit `json:"reflected,omitempty"`
	ErrorMarkers    []string        `json:"error_markers,omitempty"`
	LineSimilarity  float64         `json:"line_similarity"`
}

func ComputeReplayDiff(baseReq, baseResp, newResp ExchangeSnapshot, probes []string) ReplayDiff
```

---

### 3.5 `traffic_session` (Eager | Nova)

- **Inspiração:** Open Suite `SessionManager` + `CookieJar` + `Macro` + `SessionGuard` (`src/opensuite/session/`, `src/opensuite/engine/SessionGuard.java`).
- **O que muda e qual capacidade o modelo ganha:** hoje os agentes perdem dezenas de turnos quando um JWT/cookie expira ou quando precisam gerenciar duas contas manualmente via `Bash`. `traffic_session` cria um **gerenciador de sessões autônomo por task** com perfis nomeados (`unauth`, `user_a`, `user_b`, `admin`), armazenamento criptografado de cookies/headers no Postgres (`task_auth_profiles`), oráculo de validade (`ValidityOracle`) e receita de renovação automática (`RefreshRecipe`: macro HTTP com extração regex/JSON de token ou captura automática a partir de um `from_id` de login bem-sucedido no proxy). Quando qualquer ferramenta (`traffic_replay`, `traffic_auth_matrix`, `traffic_fuzz`) detecta `IsAuthStale` ou o oráculo falha, o `SessionManager` executa a renovação com singleflight mutex (zero thundering herd entre workers paralelos) e atualiza o perfil sem parar a task.
- **Onde implementar:**
  - Nova migration `db/migrations/0029_traffic_sessions.sql`.
  - Novo arquivo `db/traffic_sessions.go` (CRUD + criptografia via `sealSecret`/`openSecret`).
  - Novo arquivo `server/session_manager.go` (`SessionManager`, `BeforeSend`, `AfterResponse`, `RefreshProfile` com singleflight).
  - Tool handler em `server/tools_session.go`.

**Input Schema:**
```json
{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["list", "upsert", "capture_from_traffic", "verify", "refresh", "delete"] },
    "name": { "type": "string", "description": "Profile name: 'user_a', 'user_b', 'admin', 'unauth'" },
    "role": { "type": "string", "enum": ["unauth", "user", "staff", "admin", "service"] },
    "domain": { "type": "string" },
    "from_id": { "type": "string", "description": "For capture_from_traffic: extract Cookie/Authorization/CSRF headers from a captured exchange" },
    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "e.g. Authorization, X-API-Key" },
    "cookies": { "type": "object", "additionalProperties": { "type": "string" } },
    "validity_oracle": {
      "type": "object",
      "properties": {
        "check_url": { "type": "string" },
        "method": { "type": "string" },
        "expect_status": { "type": "array", "items": { "type": "integer" } },
        "logged_in_regex": { "type": "string" },
        "logged_out_regex": { "type": "string" }
      }
    },
    "refresh_recipe": {
      "type": "object",
      "properties": {
        "login_from_id": { "type": "string", "description": "Replay this captured login exchange to obtain fresh cookies/JWT" },
        "override_json": { "type": "object", "description": "Optional credential placeholders referencing task_credentials username/password" },
        "extract_token_json_path": { "type": "string", "description": "e.g. 'data.access_token' -> injected as Bearer" },
        "extract_header": { "type": "string" }
      }
    }
  }
}
```

**Contratos Go:**
```go
// server/session_manager.go
type ValidityOracle struct {
	CheckURL       string `json:"check_url,omitempty"`
	Method         string `json:"method,omitempty"`
	ExpectStatus   []int  `json:"expect_status,omitempty"`
	LoggedInRegex  string `json:"logged_in_regex,omitempty"`
	LoggedOutRegex string `json:"logged_out_regex,omitempty"`
}

type RefreshRecipe struct {
	LoginFromID          string            `json:"login_from_id,omitempty"`
	CredentialDomain     string            `json:"credential_domain,omitempty"`
	CredentialUsername   string            `json:"credential_username,omitempty"`
	OverrideJSON         map[string]any    `json:"override_json,omitempty"`
	OverrideHeaders      map[string]string `json:"override_headers,omitempty"`
	ExtractTokenJSONPath string            `json:"extract_token_json_path,omitempty"`
	ExtractHeader        string            `json:"extract_header,omitempty"`
	InjectHeaderName     string            `json:"inject_header_name,omitempty"` // default "Authorization"
	InjectPrefix         string            `json:"inject_prefix,omitempty"`      // default "Bearer "
}

type SessionManager struct {
	pg          *db.DB
	tr          *traffic.Traffic
	interceptor *intercept.Interceptor
	mu          sync.Mutex
	inFlight    map[string]*refreshCall // key: "<taskID>:<profileName>"
	lastRefresh map[string]time.Time    // 15s anti-loop cooldown
}

func (m *SessionManager) ApplyProfile(ctx context.Context, taskID int64, profileName string, req *traffic.ReplayRequest) error
func (m *SessionManager) RefreshIfStale(ctx context.Context, taskID int64, profileName string, respStatus int, respHeaders []traffic.ReplayHeader, respBody []byte) (refreshed bool, err error)
```

---

### 3.6 `traffic_auth_matrix` (Eager | Nova)

- **Inspiração:** Burp `Autorize`, `AuthMatrix`, `Auth Analyzer` (Enforcement Detectors) e Open Suite `SiteMapDiff`.
- **O que muda e qual capacidade o modelo ganha:** IDOR, BOLA e BFLA são as classes mais rentáveis de vulnerabilidade lógica e as que mais consomem turnos quando testadas manualmente. `traffic_auth_matrix` recebe até 20 `traffic_id`s de um perfil proprietário/privilegiado (`owner_profile`, ex.: `admin` ou `user_a`) e os reexecuta contra perfis de menor privilégio (`test_profiles`, ex.: `["unauth", "user_b"]`), opcionalmente trocando IDs de objeto entre usuários (`object_id_swaps`). Um **Enforcement Detector** classifica cada combinação usando status code, similaridade estrutural contra a resposta original, comparação contra uma resposta conhecida de negação (`denied_baseline_id`), presença de chaves JSON sensíveis/PII e regexes de negação (`"unauthorized"`, `"forbidden"`, `"access denied"`). O agente recebe **apenas os candidatos suspeitos/bypassados** com `traffic_id` já gravado para confirmar semanticamente e reportar.
- **Onde implementar:**
  - Criar `server/auth_matrix.go`.
  - Evoluir `runIDOROracle` em `server/finding_oracles.go:699` para consultar `SessionManager` quando houver múltiplos perfis na task (não ficar restrito a teste unauth).

**Input Schema:**
```json
{
  "type": "object",
  "required": ["request_ids", "test_profiles"],
  "properties": {
    "request_ids": { "type": "array", "items": { "type": "string" }, "description": "Up to 20 captured exchange IDs" },
    "owner_profile": { "type": "string", "description": "Optional baseline profile name" },
    "test_profiles": { "type": "array", "items": { "type": "string" }, "description": "e.g. ['unauth', 'user_b']" },
    "object_id_swaps": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Replace owner IDs with test profile IDs or vice-versa" },
    "safe_methods_only": { "type": "boolean", "description": "Skip POST/PUT/PATCH/DELETE unless true=false (default true)" },
    "denied_baseline_id": { "type": "string", "description": "Optional known 403/login response ID for soft-200 detection" },
    "allow_regex": { "type": "string" },
    "deny_regex": { "type": "string" },
    "max_candidates": { "type": "integer", "description": "Max anomalous rows returned (default 15)" }
  }
}
```

**Output Schema:**
```json
{
  "tested_pairs": 24,
  "enforced_count": 21,
  "anomalous_candidates": [
    {
      "base_id": "ex_102",
      "replay_id": "ex_188",
      "method": "GET",
      "url": "https://api.acme.test/v1/invoices/9001",
      "profile": "user_b",
      "verdict": "likely_bypass",
      "base_status": 200,
      "test_status": 200,
      "similarity": 0.94,
      "shared_json_keys": ["invoice_id", "customer_ssn", "total"],
      "rationale": "200 OK with 94% structural match and sensitive payload keys under lower-priv profile"
    }
  ],
  "artifact_path": "<runDir>/tool-output/auth-matrix-123.json"
}
```

**Contratos Go:**
```go
// server/auth_matrix.go
type AuthVerdict string

const (
	VerdictEnforced     AuthVerdict = "enforced"
	VerdictLikelyBypass AuthVerdict = "likely_bypass"
	VerdictUncertain    AuthVerdict = "uncertain"
	VerdictAuthStale    AuthVerdict = "auth_stale"
)

type AuthMatrixSpec struct {
	RequestIDs       []string          `json:"request_ids"`
	OwnerProfile     string            `json:"owner_profile"`
	TestProfiles     []string          `json:"test_profiles"`
	ObjectIDSwaps    map[string]string `json:"object_id_swaps"`
	SafeMethodsOnly  *bool             `json:"safe_methods_only"` // default true
	DeniedBaselineID string            `json:"denied_baseline_id"`
	AllowRegex       string            `json:"allow_regex"`
	DenyRegex        string            `json:"deny_regex"`
	MaxCandidates    int               `json:"max_candidates"` // default 15
}

func (s *Server) RunAuthMatrix(ctx context.Context, taskID int64, spec AuthMatrixSpec) (AuthMatrixReport, error)
```

> **Invariante crítica de ordenação:** quando `safe_methods_only=false` é habilitado explicitamente pelo agente para testar endpoints mutáveis (`DELETE`/`PATCH`), o executor ordena sempre `unauth` e perfis menos privilegiados **antes** do `owner_profile`, evitando falsos negativos causados pela deleção prematura do recurso pelo dono.

---

### 3.7 `traffic_oob` (Eager | Nova)

- **Inspiração:** Open Suite `Interactsh.java` (`src/opensuite/oast/Interactsh.java`), ProjectDiscovery Interactsh (RSA-2048 OAEP SHA-256 + AES-256-CFB) e `server/finding_oracle_oob.go`.
- **O que muda e qual capacidade o modelo ganha:** hoje `server/finding_oracle_oob.go` escuta apenas HTTP em loopback e exige configuração manual de túnel via variáveis de ambiente (`ARTEX_OOB_CALLBACK_URL`), com janela de apenas 3 segundos. Com `traffic_oob`, o Artex sobe automaticamente um cliente Interactsh em Go puro (suportando DNS, HTTP e SMTP) conectado a `oast.pro` (ou instância self-hosted via `ARTEX_OOB_SERVER`), com fallback automático para o listener HTTP local quando offline/air-gapped. Cada payload emitido (`action="mint"`) registra no Postgres a correlação `(corr_id -> task_id, intent_id, origin_traffic_id, param, vuln_class)`, e um **poller único por task ativa** consulta callbacks continuamente em background, registrando interações tardias (blind XSS/SSRF/XXE/RCE que disparam minutos depois) no `graphOverview` e na resposta de `action="poll"`.
- **Onde implementar:**
  - Criar `traffic/interactsh.go` (cliente criptográfico RSA-OAEP SHA-256 + AES-CFB, sem dependência de binário externo).
  - Nova migration `db/migrations/0030_oob_correlations.sql` + `db/oob.go`.
  - Criar `server/oob_manager.go` (gerenciamento de poller por task ativa, correlação e tool `traffic_oob`).
  - Atualizar `server/finding_oracle_oob.go` para usar o `OOBManager` quando não houver `ARTEX_OOB_CALLBACK_URL` explícito.

**Input Schema:**
```json
{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["mint", "poll", "status"] },
    "tag": { "type": "string", "description": "Short label, e.g. 'ssrf-webhook' or 'blind-xxe'" },
    "origin_traffic_id": { "type": "string", "description": "Exchange ID where payload will be injected" },
    "param": { "type": "string", "description": "Target parameter or header name" },
    "vuln_class": { "type": "string", "description": "e.g. 'ssrf', 'xxe', 'blind_xss', 'rce', 'sqli_oob'" },
    "corr_id": { "type": "string", "description": "Optional filter on poll" },
    "only_unconsumed": { "type": "boolean", "description": "Default true on poll" }
  }
}
```

**Output Schema (`mint` e `poll`):**
```json
{
  "mint": {
    "corr_id": "c9k2m8p4x1q7v3z5n6b0",
    "fqdn": "c9k2m8p4x1q7v3z5n6b0a1b2c.oast.pro",
    "http_url": "http://c9k2m8p4x1q7v3z5n6b0a1b2c.oast.pro",
    "dns_host": "c9k2m8p4x1q7v3z5n6b0a1b2c.oast.pro",
    "backend": "interactsh"
  },
  "poll": {
    "new_hits": [
      {
        "corr_id": "c9k2m8p4x1q7v3z5n6b0",
        "protocol": "dns",
        "remote_addr": "54.210.12.9",
        "origin_traffic_id": "ex_102",
        "param": "callback_url",
        "vuln_class": "ssrf",
        "summary": "DNS A query for c9k2m8p4...oast.pro from 54.210.12.9",
        "received_at": "2026-12-06T20:41:12Z"
      }
    ]
  }
}
```

**Contratos Go:**
```go
// traffic/interactsh.go
type OOBBackend interface {
	Mint(ctx context.Context, tag string) (corrID, fqdn string, err error)
	Poll(ctx context.Context) ([]RawOOBInteraction, error)
	Close() error
}

type InteractshClient struct {
	serverURL     string // default "https://oast.pro", override ARTEX_OOB_SERVER
	token         string // optional ARTEX_OOB_TOKEN
	correlationID string // 20 chars
	secretKey     string
	privKey       *rsa.PrivateKey
	pubKeyPEM     string
	httpClient    *http.Client // uses direct/unproxied dialer or ARTEX_OOB_PROXY
}
```

---

### 3.8 `traffic_blob` (Deferred | Existente)

- **Referência:** Já implementado em [traffic.go](file:///Users/thiagomacbookpro/ArtexV2/traffic/traffic.go#L2280-L2316) e já configurado em `workerDeferredBuiltins` ([worker.go](file:///Users/thiagomacbookpro/ArtexV2/agent/worker.go#L301)).
- **Evolução recomendada:** manter exatamente como Deferred tool para leitura paginada de blobs SHA-256 maiores que o threshold inline (JS bundles, dumps JSON, arquivos vazados), apenas adicionando hint na resposta quando `grep_regex` no `traffic_get` já resolver a busca sem precisar paginar o blob inteiro.

---

### 3.9 `traffic_messages` (Deferred | Existente)

- **Referência:** Já implementado em [traffic.go](file:///Users/thiagomacbookpro/ArtexV2/traffic/traffic.go#L2317-L2364) e [stream.go](file:///Users/thiagomacbookpro/ArtexV2/traffic/stream.go), e listado em `workerDeferredBuiltins`.
- **Evolução recomendada:** adicionar filtro opcional `contains` (substring/regex server-side no payload das mensagens WebSocket/SSE) para evitar que o agente precise paginar dezenas de heartbeats `ping`/`pong` até achar a mensagem de negócio relevante.

---

### 3.10 `traffic_race` (Deferred | Nova)

- **Inspiração:** Caido Replay Pipelines (`Single Packet Attack` e `Last Byte Synchronization`) e PortSwigger `Turbo Intruder`.
- **O que muda e qual capacidade o modelo ganha:** LLMs praticamente sempre erram ao tentar escrever exploits de HTTP/2 Single-Packet Attack ou HTTP/1.1 Last-Byte Sync via scripts Python no shell, gerando jitter de rede e falsos negativos em race conditions (uso duplo de cupom, double-spend de saldo, bypass de rate limit/OTP, TOCTOU em workflows multi-etapa). `traffic_race` implementa em Go nativo:
  1. `single_packet_h2`: abre uma única conexão TLS/ALPN `h2` (`TCP_NODELAY=true`, connection warming com ping), escreve os `HEADERS` e primeiros bytes de `DATA` de todos os N streams (`2..30`), retém o frame final `DATA(END_STREAM=true)` em buffer e dispara todos os frames finais em um único `Write` na conexão TCP.
  2. `last_byte_h1`: abre N conexões paralelas (`PinnedDialer`), envia até `len(req)-1` bytes, sincroniza todas as goroutines em uma barreira e libera o último byte simultaneamente.
  3. `parallel`: fallback para servidores que não aceitam múltiplos streams concorrentes ou pipelining de conexão.
- **Onde implementar:**
  - Criar `traffic/race.go` (usando `golang.org/x/net/http2` já presente em `go.mod:24`, `net.TCPConn.SetNoDelay(true)` e `intercept.PinnedDialer`).
  - Criar `traffic/tools_race.go`.

**Input Schema:**
```json
{
  "type": "object",
  "required": ["requests"],
  "properties": {
    "requests": {
      "type": "array",
      "minItems": 1,
      "maxItems": 30,
      "items": {
        "type": "object",
        "required": ["from_id"],
        "properties": {
          "from_id": { "type": "string" },
          "profile": { "type": "string" },
          "json_patch": { "type": "object" },
          "set_headers": { "type": "object", "additionalProperties": { "type": "string" } },
          "raw_body": { "type": "string" }
        }
      }
    },
    "repeat_single": { "type": "integer", "description": "When requests has 1 item, clone it N times (2..30, default 15)" },
    "strategy": { "type": "string", "enum": ["auto", "single_packet_h2", "last_byte_h1", "parallel"], "description": "Default 'auto' (prefers H2 if ALPN negotiates h2)" },
    "timeout_sec": { "type": "integer", "description": "Default 15, max 30" }
  }
}
```

**Output Schema:**
```json
{
  "strategy_used": "single_packet_h2",
  "total_sent": 20,
  "window_spread_ms": 1.4,
  "clusters": [
    { "status": 200, "len_range": [142, 142], "count": 3, "sample_traffic_id": "ex_401", "preview": "{\"redeemed\":true}" },
    { "status": 409, "len_range": [64, 64], "count": 17, "sample_traffic_id": "ex_404", "preview": "{\"error\":\"already_redeemed\"}" }
  ],
  "race_anomaly_detected": true
}
```

**Contratos Go:**
```go
// traffic/race.go
type RaceStrategy string

const (
	RaceAuto           RaceStrategy = "auto"
	RaceSinglePacketH2 RaceStrategy = "single_packet_h2"
	RaceLastByteH1     RaceStrategy = "last_byte_h1"
	RaceParallel       RaceStrategy = "parallel"
)

type RaceSpec struct {
	Requests     []StructuredReplayInput `json:"requests"`
	RepeatSingle int                     `json:"repeat_single"` // clamped [2..30] when len(Requests)==1
	Strategy     RaceStrategy            `json:"strategy"`
	TimeoutSec   int                     `json:"timeout_sec"` // clamped [5..30]
}

type RaceCluster struct {
	Status          int    `json:"status"`
	LenRange        [2]int `json:"len_range"`
	Count           int    `json:"count"`
	SampleTrafficID string `json:"sample_traffic_id"`
	Preview         string `json:"preview"`
}

func (t *Traffic) RunRace(ctx context.Context, spec RaceSpec, resolver SessionInjector) (RaceReport, error)
```

---

### 3.11 `traffic_fuzz` (Deferred | Nova)

- **Inspiração:** Open Suite `AttackEngine` (`Sniper`, `Battering Ram`, `Pitchfork`, `Cluster Bomb`) + `ResponseGrep` + armazenamento headers-only, e Caido `Automate` (custom extractors).
- **O que muda e qual capacidade o modelo ganha:** quando o endpoint exige sessão autenticada, refresh de CSRF por requisição ou precisa de análise diferencial precisa (fuzzing de IDs, parâmetros ocultos, headers de bypass, SSRF schemes, SSTI probes em JSON aninhado), rodar `ffuf` no shell quebra a sessão ou não correlaciona variáveis. `traffic_fuzz` permite ataques parametrizados stateful (cap rígido de 250 requisições por invocação) integrados ao `SessionManager` e `egress.Governor`, com **clustering automático**: respostas idênticas ao baseline são gravadas no SQLite com `headers_only=1` (preservando o disco) e resumidas em 1 linha, devolvendo ao modelo apenas os outliers e matches de `ResponseGrep`/regex extractors. Para wordlists massivas sem auth (ex.: 10k diretórios), o agente continua usando `ffuf` no `Bash`.
- **Onde implementar:**
  - Criar `traffic/fuzz.go` e `traffic/tools_fuzz.go`.
  - Adicionar colunas `headers_only` e `source_tool` em `traffic/traffic.go`.

**Input Schema:**
```json
{
  "type": "object",
  "required": ["from_id", "mode", "targets", "payload_sets"],
  "properties": {
    "from_id": { "type": "string" },
    "profile": { "type": "string", "description": "Optional SessionManager profile" },
    "mode": { "type": "string", "enum": ["sniper", "battering_ram", "pitchfork", "cluster_bomb"] },
    "targets": {
      "type": "array",
      "description": "Structured locations or '{{FUZZ_N}}' markers in url/header/body",
      "items": { "type": "string" }
    },
    "payload_sets": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "type": { "type": "string", "enum": ["list", "int_range", "preset"] },
          "values": { "type": "array", "items": { "type": "string" } },
          "from": { "type": "integer" },
          "to": { "type": "integer" },
          "preset": { "type": "string", "enum": ["sqli_fast", "ssti_polyglot", "ssrf_schemes", "path_traversal", "auth_bypass_headers"] }
        }
      }
    },
    "grep_regex": { "type": "string", "description": "Extract matching snippets into outlier results" },
    "refresh_csrf": { "type": "boolean" },
    "concurrency": { "type": "integer", "description": "Default 4, max 10 (paced by egress.Governor)" },
    "max_requests": { "type": "integer", "description": "Default 100, hard cap 250" }
  }
}
```

**Contratos Go:**
```go
// traffic/fuzz.go
const (
	FuzzHardMaxRequests   = 250
	FuzzHardMaxConcurrency = 10
	FuzzCircuitErrorStreak = 5
)

type FuzzClusterKey struct {
	Status     int
	LenBucket  int // rounded to nearest 64 bytes
	WordBucket int // rounded to nearest 8 words
	GrepHit    bool
}

type FuzzOutlier struct {
	TrafficID  string   `json:"traffic_id"`
	Payloads   []string `json:"payloads"`
	Status     int      `json:"status"`
	RespLen    int      `json:"len"`
	DurationMS int64    `json:"ms"`
	GrepMatch  string   `json:"grep_match,omitempty"`
	Reason     string   `json:"reason"` // e.g. "unique_status", "len_outlier", "grep_match", "timing_spike"
}
```

---

### 3.12 `traffic_rewrite_rule` (Deferred | Nova)

- **Inspiração:** Caido Match & Replace / Workflows + infraestrutura já pronta em `traffic/rewrite/` e `traffic/hookvm/`.
- **O que muda e qual capacidade o modelo ganha:** o Artex já possui o motor `traffic/rewrite/` (9 ações) e a VM segura `traffic/hookvm/` (sandbox Go de 11 pacotes sem I/O), mas hoje são globais e o agente não pode usá-los. Com `traffic_rewrite_rule`, um worker que está dirigindo o `browser` MCP ou ferramentas de CLI consegue injetar persistentemente headers de auth, sobrescrever flags client-side em respostas JS (`"isAdmin":false` -> `"isAdmin":true`), remover headers `Content-Security-Policy` para teste de XSS em browser, ou injetar canários OOB em todas as requisições da **sua própria task** (`task_id`), com limpeza automática no fim da task.
- **Onde implementar:**
  - Nova migration `db/migrations/0031_task_scoped_rewrites.sql`.
  - Atualizar `db/traffic_rewrite.go`, `db/traffic_tamper_hooks.go` e `traffic/rewrite_flow.go` para indexar overlays por `task_id` (lendo o `task_id` embutido nas proxy credentials por `egress.MarkProxyURLForTask` ou header/contexto).
  - Criar `server/task_rewrites.go` (tool `traffic_rewrite_rule` + hook de limpeza em `Engine.StopTask` e ao encerrar/arquivar task).

**Input Schema:**
```json
{
  "type": "object",
  "required": ["action"],
  "properties": {
    "action": { "type": "string", "enum": ["list", "create_rule", "create_hook", "toggle", "delete", "dry_run"] },
    "id": { "type": "integer" },
    "name": { "type": "string" },
    "phase": { "type": "string", "enum": ["request", "response"] },
    "matchers": { "type": "object", "description": "Same rewrite.Matchers structure (host, methods, url_regex, body_regex, status)" },
    "actions": { "type": "array", "description": "For create_rule: rewrite.Action list (set_header, replace_body, etc.)" },
    "hook_source": { "type": "string", "description": "For create_hook: constrained Go snippet for traffic/hookvm" },
    "sample_traffic_id": { "type": "string", "description": "For dry_run: validate against a real captured exchange before enabling" },
    "enabled": { "type": "boolean" }
  }
}
```

**Contratos Go:**
```go
// traffic/rewrite_flow.go (extensão task-scoped)
type TaskRewriteOverlay struct {
	TaskID int64
	Rules  *rewrite.CompiledSet
	Hooks  []CompiledTaskHook
}

func (t *Traffic) SetTaskRewriteOverlay(taskID int64, rules []rewrite.Rule, hooks []TamperHookSpec) error
func (t *Traffic) ClearTaskRewriteOverlay(taskID int64)
```

---

### 3.13 `traffic_ws_send` (Deferred | Nova)

- **Inspiração:** Open Suite `WebSocketConnection` / `WsMatchReplace` e Caido WebSocket Replay.
- **O que muda e qual capacidade o modelo ganha:** aplicações modernas (chats, dashboards em tempo real, trading, GraphQL subscriptions) trafegam ações críticas via WebSockets. Hoje o Artex captura frames passivamente (`traffic_messages`), mas não permite ao agente reenviar ou mutar um frame autenticado. `traffic_ws_send` abre a conexão WebSocket usando o handshake original (`from_id` status 101) com cookies/headers atualizados pelo `SessionManager`, passa pelo `PinnedDialer` + `target_gate`, envia os frames mutados (em sequência), captura as respostas por uma janela configurável (`read_timeout_ms`, max 5.000 ms), grava o novo stream no SQLite e retorna o diff dos frames recebidos.
- **Onde implementar:**
  - Criar `traffic/ws_replay.go` e `traffic/tools_ws.go` (usando `github.com/gorilla/websocket v1.5.3`, já presente em `go.mod:15`).

**Input Schema:**
```json
{
  "type": "object",
  "required": ["from_id", "frames"],
  "properties": {
    "from_id": { "type": "string", "description": "Captured WebSocket handshake exchange id (status 101)" },
    "profile": { "type": "string", "description": "Optional SessionManager profile for handshake headers/cookies" },
    "frames": {
      "type": "array",
      "minItems": 1,
      "maxItems": 20,
      "items": {
        "type": "object",
        "required": ["payload"],
        "properties": {
          "type": { "type": "string", "enum": ["text", "binary"], "description": "Default 'text'" },
          "payload": { "type": "string" }
        }
      }
    },
    "read_timeout_ms": { "type": "integer", "description": "Wait window for server replies (default 1500, max 5000)" }
  }
}
```

**Contratos Go:**
```go
// traffic/ws_replay.go
type WSFrameSpec struct {
	Type    string `json:"type"` // "text" | "binary"
	Payload string `json:"payload"`
}

type WSSendSpec struct {
	FromID        string        `json:"from_id"`
	Profile       string        `json:"profile,omitempty"`
	Frames        []WSFrameSpec `json:"frames"`
	ReadTimeoutMS int           `json:"read_timeout_ms"` // clamped [200..5000]
}

func (t *Traffic) SendWebSocketFrames(ctx context.Context, spec WSSendSpec, resolver SessionInjector) (WSReplayResult, error)
```

---

### 3.14 `traffic_token_entropy` (Deferred | Nova)

- **Inspiração:** Open Suite `SequencerTool` (`src/opensuite/sequencer/SequencerTool.java`).
- **O que muda e qual capacidade o modelo ganha:** LLMs não conseguem avaliar aleatoriedade real apenas "olhando" para dois ou três tokens de reset de senha, convites ou session IDs. `traffic_token_entropy` coleta `N` amostras (de 20 a 500, default 100) repetindo o request `from_id` (ou analisando uma lista `samples` já coletada), extrai o token via `extract_regex` (grupo 1), cookie ou JSON path, e calcula em Go puro: entropia de Shannon por posição de caractere, taxa de colisão/unicidade, detecção de monotonicidade/timestamp e a bateria de testes de bits FIPS 140-2 (monobit, poker, runs, long-run, chi-square e razão de compressão zlib). Devolve um veredito estatístico pronto para servir como evidência objetiva em `report_finding`.
- **Onde implementar:**
  - Criar `traffic/entropy.go` e `traffic/tools_entropy.go`.

**Input Schema:**
```json
{
  "type": "object",
  "properties": {
    "from_id": { "type": "string", "description": "Exchange ID to replay repeatedly to harvest tokens" },
    "extract_from": { "type": "string", "enum": ["cookie", "header", "body_regex", "json_path"] },
    "extract_key": { "type": "string", "description": "Cookie name, header name, regex with 1 capture group, or JSON path" },
    "sample_count": { "type": "integer", "description": "Default 64, min 20, max 500 (paced by egress.Governor)" },
    "samples": { "type": "array", "items": { "type": "string" }, "description": "Optional pre-collected tokens (skips HTTP requests)" }
  }
}
```

**Output Schema:**
```json
{
  "collected": 64,
  "unique_count": 64,
  "avg_length": 16,
  "effective_entropy_bits": 18.4,
  "shannon_bits_per_char": 2.1,
  "fips_140_2": { "monobit_pass": true, "poker_pass": false, "runs_pass": false, "long_run_pass": true, "chi_square_pass": false },
  "patterns_detected": ["monotonic_counter_prefix", "low_variance_positions:[0,1,2,3,4,5]"],
  "verdict": "weak_entropy",
  "sample_traffic_ids": ["ex_501", "ex_502", "ex_503"]
}
```

**Contratos Go:**
```go
// traffic/entropy.go
type EntropyVerdict string

const (
	EntropyStrong     EntropyVerdict = "cryptographically_strong"
	EntropyModerate   EntropyVerdict = "moderate_acceptable"
	EntropyWeak       EntropyVerdict = "weak_entropy"
	EntropySequential EntropyVerdict = "predictable_sequential"
)

type EntropyReport struct {
	Collected           int             `json:"collected"`
	UniqueCount         int             `json:"unique_count"`
	EffectiveBits       float64         `json:"effective_entropy_bits"`
	ShannonBitsPerChar  float64         `json:"shannon_bits_per_char"`
	FIPS                FIPS140Result   `json:"fips_140_2"`
	PatternsDetected    []string        `json:"patterns_detected,omitempty"`
	Verdict             EntropyVerdict  `json:"verdict"`
	SampleTrafficIDs    []string        `json:"sample_traffic_ids,omitempty"`
}

func AnalyzeTokenEntropy(tokens []string) EntropyReport
```

---

## 4. Migrações de Banco de Dados (Postgres + SQLite) e Criptografia

Seguindo a numeração sequencial verificada em `db/migrations/` (última existente: `0028_task_reference_dirs.sql`) e o padrão de criptografia AES-256-GCM de `db/secrets.go` (`sealSecret` / `openSecret`), serão adicionadas três migrações Postgres e uma migração aditiva no SQLite de tráfego.

### 4.1 `db/migrations/0029_traffic_sessions.sql`

```sql
CREATE TABLE IF NOT EXISTS task_auth_profiles (
    id                 BIGSERIAL PRIMARY KEY,
    task_id            BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    role               TEXT NOT NULL DEFAULT 'user', -- unauth | user | staff | admin | service
    domain             TEXT NOT NULL DEFAULT '',
    cookies_enc        TEXT NOT NULL DEFAULT '',     -- sealSecret("task_auth_profiles.cookies_enc", json)
    headers_enc        TEXT NOT NULL DEFAULT '',     -- sealSecret("task_auth_profiles.headers_enc", json)
    validity_oracle    JSONB NOT NULL DEFAULT '{}'::jsonb,
    refresh_recipe_enc TEXT NOT NULL DEFAULT '',     -- sealSecret("task_auth_profiles.refresh_recipe_enc", json)
    status             TEXT NOT NULL DEFAULT 'unverified', -- unverified | valid | stale | refreshing | failed
    last_verified_at   TIMESTAMPTZ,
    expires_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, name)
);

CREATE INDEX IF NOT EXISTS idx_task_auth_profiles_task
    ON task_auth_profiles (task_id, status);
```

### 4.2 `db/migrations/0030_oob_correlations.sql`

```sql
CREATE TABLE IF NOT EXISTS oob_correlations (
    id                BIGSERIAL PRIMARY KEY,
    task_id           BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    intent_id         BIGINT,
    corr_id           TEXT NOT NULL,
    fqdn              TEXT NOT NULL,
    origin_traffic_id TEXT NOT NULL DEFAULT '',
    param             TEXT NOT NULL DEFAULT '',
    vuln_class        TEXT NOT NULL DEFAULT '',
    tag               TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, corr_id)
);

CREATE TABLE IF NOT EXISTS oob_interactions (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    corr_id         TEXT NOT NULL,
    protocol        TEXT NOT NULL, -- dns | http | smtp
    remote_addr     TEXT NOT NULL DEFAULT '',
    raw_request_enc TEXT NOT NULL DEFAULT '', -- sealSecret("oob_interactions.raw_request_enc", raw)
    summary         TEXT NOT NULL DEFAULT '',
    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    consumed_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_oob_interactions_unconsumed
    ON oob_interactions (task_id, received_at DESC)
    WHERE consumed_at IS NULL;
```

### 4.3 `db/migrations/0031_task_scoped_rewrites.sql`

```sql
ALTER TABLE traffic_rewrite_rules
    ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT 'user',
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

ALTER TABLE traffic_tamper_hooks
    ADD COLUMN IF NOT EXISTS task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS created_by TEXT NOT NULL DEFAULT 'user',
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_traffic_rewrite_rules_task
    ON traffic_rewrite_rules (task_id)
    WHERE task_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_traffic_tamper_hooks_task
    ON traffic_tamper_hooks (task_id)
    WHERE task_id IS NOT NULL;
```

*(Observação: linhas antigas criadas na UI ficam com `task_id IS NULL` e `created_by = 'user'`, preservando 100% de retrocompatibilidade.)*

### 4.4 Migração Aditiva no SQLite (`traffic/traffic.go`)

No boot de `traffic.Open`, via `PRAGMA table_info(exchanges)` + `ALTER TABLE` idempotente:
```sql
ALTER TABLE exchanges ADD COLUMN headers_only INTEGER NOT NULL DEFAULT 0;
ALTER TABLE exchanges ADD COLUMN source_tool TEXT NOT NULL DEFAULT 'proxy';
CREATE INDEX IF NOT EXISTS idx_exchanges_task_template
    ON exchanges (task_id, host, method, url_template);
```

---

## 5. Integração Nativa Zero-Human (Ligou o Artex, Já Funciona)

Para que o operador ligue o ArtexV2 e tudo opere nativamente sem configurações manuais:

1. **Captura Ativa por Padrão no Boot (`server/manager.go:521`)**:
   - Alterar `m.trafficOn = pg.GetBool(settingTrafficCapture, true)` (substituindo o default `false`), respeitando explicitamente caso o usuário desative via UI (`PUT /api/settings`) ou via `ARTEX_TRAFFIC_CAPTURE=false`.
   - Com isso, o proxy MITM (`127.0.0.1:8788`), o `passiveIntelBridge`, o `syncBrowserMCPProxy` (`server/manager.go:725`) e `HostTools` nascem ativos desde o primeiro segundo.
2. **Binding Automático por Task (`Manager.HostToolsForTask` + `server/task_llm.go`)**:
   - Criar `func (m *Manager) HostToolsForTask(taskID int64) []actool.CoreTool` ao lado de `HostTools()` (`server/manager.go:790`).
   - Essa função instancia o conjunto das 14 tools já conectado ao `taskID`, `SessionManager`, `OOBManager` (auto-iniciando o cliente Interactsh/OOB da task sob demanda), `TaskRewriteOverlay` e ao `DialContext` protegido por `m.interceptor`.
   - Em `server/task_llm.go`, cada task recebe suas `HostToolsForTask(t.ID)` sem compartilhar estado mutável de sessão ou rewrite com outras tasks paralelas.
3. **Browser MCP Taggeado com `task_id`**:
   - Atualizar `syncBrowserMCPProxy` (`server/manager.go:725`) e o contexto de proxy das tasks para que a navegação do browser MCP trafegue com `ProxyAddrForTask(taskID)`, garantindo que toda requisição do Playwright entre no SQLite já com `task_id` preenchido e respeite as rewrite rules criadas pelo worker daquela task.
4. **Auto-Scoping Sem Configuração Manual**:
   - Todas as novas tools ativas (`traffic_replay`, `traffic_auth_matrix`, `traffic_race`, `traffic_fuzz`, `traffic_ws_send`, `traffic_token_entropy`) usam obrigatoriamente `m.interceptor.DialContext` (`PinnedDialer` em `intercept/target_dial.go`) + `CheckTargets` (`intercept/target_gate.go`) + `RedirectCheck` (`intercept/target_redirect.go`). Assim, elas herdam automaticamente o escopo autorizado da task e as travas de `target_gate`, sem o usuário precisar cadastrar escopo duplicado em um proxy externo.
5. **Upgrade Automático de Schemas na Tabela `tools` (`server/assembly.go` e `server/finding_workflow.go`)**:
   - Em `server/assembly.go:325-328`: registrar as 14 tools em `tools` para `worker`, `retester` e (no caso de `traffic_sitemap` e `traffic_oob` read-only) `planner`.
   - **Armadilha crítica evitada:** `ToolResolve` (`server/assembly.go:330-356`) lê `description` e `schema` da tabela `tools` do Postgres. Em bancos já existentes, `SeedTool` não sobrescreve linhas existentes automaticamente. Portanto, devemos adicionar uma flag idempotente `traffic_suite_tools_v1` (no mesmo padrão de `finding_workflow_tools_v3_host_search_description` em `server/finding_workflow.go:19`) para atualizar as descrições e schemas JSON de `traffic_search` e `traffic_get` no primeiro boot após a atualização e invalidar o cache `listToolsCached`.
6. **Teardown Automático (`server/engine.go:504` `StopTask`)**:
   - Quando uma task é pausada, concluída ou parada em `StopTask`, desativar/remover automaticamente os `TaskRewriteOverlay` em memória (`ClearTaskRewriteOverlay(taskID)`), marcar `expires_at` / limpar regras efêmeras `created_by='agent'` e encerrar a goroutine de poll OOB da task.

---

## 6. Consciência Orgânica do Modelo (Tasks Novas, Retomadas, Reativadas e Compactadas)

Para que o LLM trate essas ferramentas como parte natural do seu próprio "esqueleto" em **qualquer estado de ciclo de vida** (task recém-criada, task pausada e retomada, task encerrada e reativada via `MainAgent` ou `ReopenIntent`, ou após auto-compactação), aplicamos uma arquitetura de consciência em **5 camadas**:

### Camada 1: Esqueleto Estático do Worker/Retester e Preservação de Prompt Cache (`agent/worker.go`, `agent/deferred.go`)

O Artex usa prompt caching de 1 hora (`PromptCacheTTL: "1h"`, `agent/worker.go:1187`, testado em `agent/worker_cache_prefix_test.go`). Toda instrução estática deve ficar dentro de `staticPart`, **antes** do cache boundary.

Evolução proposta para `workerTrafficBlock(recording bool)` (`agent/worker.go:372-377`):
```text
**Native Traffic & Offensive Proxy Suite (always prefer over manual curl/Python HTTP scripts)**:
- Recon & Surface: `traffic_sitemap` (deduplicated endpoints; call first on any web host) -> `traffic_search` (status/method/content_type/FTS filters; excludes static noise by default) -> `traffic_get(id, view="compact"|"full", grep_regex)`.
- Single-Request Hypothesis Testing (IDOR, SQLi, XSS, SSRF, bypass, mass assignment): `traffic_replay(from_id, ...)` auto-handles Content-Length, cookies, `refresh_csrf`, `auth_stale` recovery, returns structured `ReplayDiff`, and records a real `traffic_id` ready for `traffic_refs`.
- Multi-User / Auth Lifecycle: register accounts with `traffic_session(action="upsert"|"capture_from_traffic")` and audit BAC/IDOR/BOLA across roles in batch with `traffic_auth_matrix`.
- Blind / Out-of-Band (SSRF, XXE, blind XSS, async RCE): `traffic_oob(action="mint")` before sending payloads, then `traffic_oob(action="poll")` (late callbacks also surface in `graph_overview`).
- Specialized Deferred Tools (unlock on demand via `SearchExtraTools(query="select:...")` when needed): `traffic_race` (HTTP/2 Single-Packet / H1 Last-Byte race conditions), `traffic_fuzz` (stateful Sniper/ClusterBomb with outlier clustering), `traffic_rewrite_rule` (task-scoped Match&Replace/HookVM for browser/CLI), `traffic_ws_send` (WebSocket frame replay), `traffic_token_entropy` (Shannon + FIPS 140-2 token randomness), `traffic_blob`, `traffic_messages`.
```

E em `agent/deferred.go`, registrar `<traffic-suite-guidance>` seguindo o mesmo padrão enxuto de `knowledgeBaseDeferredGuidanceBlock` (`agent/deferred.go:52-56`), com gatilhos objetivos de ativação.

### Camada 2: Consciência Estratégica do Planner (`agent/planner.go`)

No `plannerDefaultTmpl` (`agent/planner.go:413-456`), adicionar 5 linhas concisas explicando o que os workers conseguem executar nativamente:
- Workers possuem suíte proxy nativa para `traffic_auth_matrix` (IDOR/BOLA multi-usuário), `traffic_oob` (Interactsh DNS/HTTP/SMTP), `traffic_race` (Single-Packet H2), `traffic_fuzz` stateful, `traffic_ws_send` e `traffic_token_entropy`.
- Quando `traffic_sessions` mostrar múltiplos perfis ou `traffic_surface_summary` mostrar rotas autenticadas, o Planner deve despachar intents específicas de matriz de acesso, race em fluxos financeiros/cupons ou OOB em webhooks/parsers, em vez de despachar apenas "verificar endpoints com curl".
- O Planner recebe acesso read-only a `traffic_sitemap` e lê `oob_interactions` diretamente do `graphOverview` anexado ao wake.

### Camada 3: Estado Vivo no `graphOverviewData()` (`agent/tools.go` + `agent/data_envelope.go`)

Em `agent/data_envelope.go:58`, ampliar `overviewDerivedFields` com 4 campos compactos (todos protegidos pelo data envelope contra prompt injection):

```go
overviewDerivedFields = []string{
	"recent_facts", "finding_list", "cold_digests", "related_tasks",
	"passive_signals", "tech_kb_hints", "stagnation_warning", "task_credentials",
	"traffic_surface_summary", "traffic_sessions", "oob_interactions", "active_task_rewrites",
}
```

O que cada campo injeta (mantendo o payload enxuto):
1. `traffic_surface_summary`: hosts capturados, contagem de `url_template` únicos e até 8 rotas de maior interesse ainda sem coverage/teste.
2. `traffic_sessions`: lista `{name, role, domain, status}` (ex.: `user_a (user): valid`, `admin (admin): stale`). **Nunca inclui tokens ou cookies crus.**
3. `oob_interactions`: quantidade e últimos 5 callbacks não consumidos `{corr_id, protocol, origin_traffic_id, param, summary}`.
4. `active_task_rewrites`: `{count, names}` das regras ativas na task atual.

**Por que isso resolve tasks antigas, pausadas e reativadas:** `graphOverviewData()` é recalculado do Postgres + SQLite em **todo wake do Planner** e em **todo novo Worker intent**. Mesmo que uma task tenha sido criada antes deste upgrade e reaberta semanas depois (`MainAgent.set_goals`, `ReopenIntent` ou `POST /api/tasks/{id}/control`), o Planner e os novos Workers enxergam imediatamente o estado vivo do tráfego, sessões e OOB acumulados.

### Camada 4: Despertar Consciente em Workers Retomados (`resumeSession` em `agent/worker.go:1208-1220`)

Hoje, quando um worker é retomado a partir de um transcript salvo (`len(s.Messages()) > 0` e `message == ""`), `agent/worker.go:1217` envia apenas `input = "Continue."`, sem reenviar `overview`. Para garantir que workers retomados (incluindo workers que já estavam pausados antes do upgrade) percebam mudanças críticas sem desperdiçar tokens quando nada mudou, adicionar um helper determinístico `buildResumeTrafficSyncNote`:

```go
// agent/worker.go (junto a resumeSession)
func (w *Worker) buildResumeTrafficSyncNote(taskID int64, msgs []llm.Message) string {
	// 1. Verifica timestamp da última mensagem do transcript.
	// 2. Consulta apenas deltas desde lastTS:
	//    - novos callbacks em oob_interactions não consumidos;
	//    - perfis em task_auth_profiles que ficaram 'stale' ou foram atualizados;
	//    - se o transcript é anterior à versão com traffic_replay/traffic_auth_matrix (primeira retomada pós-upgrade).
	// 3. Se nada mudou, retorna "" (zero tokens extras em retomadas normais).
}
```

### Camada 5: Sobrevivência à Compactação e Gate por `IntentMode` (`agent/compaction_prompt.go`, `agent/worker.go`)

1. **`pentestCompactPrompt` (`agent/compaction_prompt.go:22-23`)**: atualizar a Seção 3 para instruir explicitamente a preservação de: nomes e papéis de `traffic_session`, `corr_id`/FQDN pendentes de `traffic_oob`, IDs de `traffic_rewrite_rule` ativas e `traffic_id`s-chave.
2. **`artexCompactableTools` (`agent/compaction_prompt.go:37`)**: incluir `traffic_sitemap`, `traffic_oob` (outputs de poll), `traffic_token_entropy` para que o `MicroCompact` possa limpar saídas antigas re-consultáveis sem perder raciocínio.
3. **Gate por `IntentMode` (`agent/worker.go:1087,1180`)**:
   - Em `IntentModePassiveDiscovery` e `IntentModeReporting`: filtrar fora as tools ativas de mutação (`traffic_replay`, `traffic_auth_matrix`, `traffic_race`, `traffic_fuzz`, `traffic_rewrite_rule`, `traffic_ws_send`, `traffic_token_entropy`, e `traffic_oob` `mint`), mantendo `traffic_search`, `traffic_sitemap`, `traffic_get`, `traffic_blob`, `traffic_messages` e `traffic_oob` (`poll`/`status`).
   - Nos modos ativos de execução e verificação (`retester`), liberar toda a suíte.

---

## 7. Engenharia Anti-Gargalo, Anti-Travamento (Deadlock/Stall) e Segurança Operacional

Toda ferramenta autônoma em Go precisa de guardas rígidos para nunca travar uma goroutine, nunca loopar em retry de login e nunca violar o orçamento de tempo da intent.

### 7.1 Tabela de Tetos Rígidos (Hard Caps) por Ferramenta

| Ferramenta | Max Itens / Probes | Concorrência Máx | Timeout / Req | Wall-Clock Hard Cap da Call | Comportamento ao Estourar |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `traffic_search` / `sitemap` | 25 / 100 linhas | Sync SQLite | N/A | 3s (`context.WithTimeout`) | Retorna erro claro + sugestão de filtro |
| `traffic_replay` | 1 (+1 retry se `auth_stale`) | 1 | 15s | 20s | Aborta com erro estruturado + latência |
| `traffic_auth_matrix` | 20 `request_ids` x 5 perfis (100 reqs) | 4 (via `egress`) | 10s | 45s | Retorna candidatos coletados até o corte (`partial: true`) |
| `traffic_oob` (`mint`/`poll`) | 1 mint / 50 hits por poll | 1 | 5s | 6s | Usa fallback local HTTP se upstream offline |
| `traffic_race` | 30 requests por burst | Burst único | 15s | 30s | Fecha conexões via `defer` e retorna clusters obtidos |
| `traffic_fuzz` | **250 requests** | **10** (via `egress`) | 8s | 45s | Para via Circuit Breaker ou deadline e devolve outliers parciais |
| `traffic_ws_send` | 20 frames enviados | 1 conexão | 5s read | 12s | Fecha socket graciosamente e devolve frames capturados |
| `traffic_token_entropy` | **500 amostras** (default 64) | 4 (via `egress`) | 8s | 35s | Analisa amostra parcial se >= 20 tokens coletados |

### 7.2 Mecanismos Concretos de Proteção

1. **Deadline Clamping com o Orçamento da Intent (`agent/budget.go`, `taskClockFrom`)**:
   Antes de iniciar ferramentas em lote (`traffic_auth_matrix`, `traffic_fuzz`, `traffic_race`, `traffic_token_entropy`), calcular:
   ```go
   effectiveTimeout := min(toolHardCap, time.Until(deadlineFromCtx(ctx)) - 5*time.Second)
   if effectiveTimeout < 5*time.Second {
       return actool.Text(`{"status":"budget_insufficient","hint":"wrap up and persist collected facts/findings"}`), nil
   }
   runCtx, cancel := context.WithTimeout(ctx, effectiveTimeout)
   defer cancel()
   ```
2. **Bloqueio no Wrap-Up (`workerWrapupDisabledTools` em `agent/worker.go:310-315`)**:
   Adicionar ao slice `workerWrapupDisabledTools`: `"traffic_replay"`, `"traffic_auth_matrix"`, `"traffic_race"`, `"traffic_fuzz"`, `"traffic_rewrite_rule"`, `"traffic_ws_send"`, `"traffic_token_entropy"`, `"traffic_session"` (quando em escrita) e bloquear `action="mint"` de `traffic_oob`. Assim, quando o worker entra na fase de encerramento (`wrapUp`), ele não consegue disparar novos testes de rede e concentra os últimos turnos em `record_fact` e `report_finding`.
3. **Circuit Breaker Anti-WAF / Anti-Rate-Limit**:
   Em `traffic_fuzz`, `traffic_auth_matrix` e `traffic_token_entropy`, manter um contador atômico de falhas consecutivas de infraestrutura/WAF (`HTTP 429`, `HTTP 503`, bloqueio Cloudflare/Akamai detectado ou `net.Error` timeout). Ao atingir **5 falhas consecutivas** ou **> 40% de erro após 10 probes**, cancelar `runCtx` imediatamente, devolver o que foi coletado e incluir `"aborted_reason": "rate_limited_or_waf_circuit_open"`.
4. **Singleflight Refresh + Cooldown Anti-Loop no `SessionManager`**:
   Se 4 goroutines da `traffic_auth_matrix` receberem `401` simultaneamente para o perfil `user_b`, apenas **uma** goroutine executa a `RefreshRecipe` (singleflight keyed by `taskID:profileName`), enquanto as outras aguardam o mesmo resultado. Se o último refresh ocorreu há menos de **15 segundos** (`lastRefresh`), não tenta re-autenticar novamente e marca `status="failed"` + `auth_stale=true` para evitar loop infinito `401 -> login -> 401`.
5. **Isolamento do Poller OOB Assíncrono**:
   Um único poller por task ativa (iniciado de forma lazy no primeiro `mint` e encerrado em `StopTask`), nunca uma goroutine por tool call. Em erro do servidor Interactsh, aplica backoff exponencial (`2s -> 5s -> 15s -> 30s`) sem bloquear o worker.
6. **Guarda de Destrutividade (`ClassifyReplaySafety`) e Escopo (`PinnedDialer`)**:
   - `traffic_auth_matrix` usa `safe_methods_only: true` por padrão.
   - `traffic_fuzz` recusa automaticamente endpoints classificados como destrutivos/logout por `ClassifyReplaySafety` (`traffic/replay_safety.go:42`), salvo override explícito `force_unsafe: true`.
   - Todo transporte HTTP/WebSocket/H2 usa `intercept.PinnedDialer` + `target_gate` + `RedirectCheck`, impedindo SSRF interno acidental ou saída de escopo.

---

## 8. Engenharia de Economia de Tokens e Higiene de Armazenamento

O custo em tokens e o risco de estouro de janela vêm principalmente de: (a) schemas grandes injetados em todo turno, (b) despejo de respostas HTML/JSON brutas no contexto e (c) repetição de resultados redundantes em fuzzing/matrizes.

1. **Orçamento de Schemas (7 Eager vs 7 Deferred):**
   - Manter apenas 7 schemas enxutos como Eager (estimativa de ~1.100 a 1.400 tokens no total) e mover as 7 ferramentas especializadas para Deferred economiza ~6.000+ tokens por turno de raciocínio em comparação com servidores MCP de proxy que expõem 60 a 80 tools.
2. **Compressão Orientada por Fase (Recon vs Exploit):**
   - `traffic_sitemap` e `traffic_search` filtram estáticos por padrão (`exclude_static: true`) e agrupam rotas parametrizadas por `url_template`, eliminando 70% a 90% das linhas ruidosas de SPA/CDN antes mesmo de entrar no contexto do modelo.
   - `traffic_get(view="compact")` remove headers de telemetria/cache (`Date`, `ETag`, `Via`, `X-Request-Id`, `CF-RAY`, `Server-Timing`) e resume arrays JSON grandes para `{ "array_len": 120, "sample_item": {...} }`, mantendo headers de autenticação e segurança intactos. Quando precisa validar um payload refletido ou stack trace completo, o agente alterna para `view="full"` ou usa `grep_regex`.
3. **Agregação Server-Side e Saída Orientada a Anomalias (Outlier-Only):**
   - `traffic_replay` devolve um `ReplayDiff` compacto em vez de repetir o request e response completos do baseline.
   - `traffic_auth_matrix` filtra server-side todas as combinações `enforced` (`401`/`403` ou match com `denied_baseline_id`) e devolve ao LLM **no máximo 15 candidatos anômalos** (`max_candidates: 15`), gravando a matriz completa em `<runDir>/tool-output/`.
   - `traffic_fuzz` e `traffic_race` agrupam centenas de respostas em poucos **clusters** `(status, len_bucket, word_bucket)`, devolvendo apenas as contagens por cluster e os outliers com seus `traffic_id`s representativos.
4. **Spill-to-Disk + `MicroCompact`:**
   - Saídas que ultrapassem o teto de tool output do `worker` são automaticamente gravadas em `TaskToolOutputDir` (`agent/worker.go:1171`), retornando resumo + caminho para consulta seletiva.
   - Todas as tools puramente de leitura ou consulta (`traffic_search`, `traffic_sitemap`, `traffic_get`, `traffic_blob`, `traffic_messages`, `traffic_oob` poll, `traffic_token_entropy`) ficam registradas em `artexCompactableTools` (`agent/compaction_prompt.go:37`), permitindo que o `MicroCompact` limpe resultados antigos da janela sem perda de estado.
5. **Higiene do SQLite (`headers_only = 1` em Probes de Fuzzing):**
   - Inspirado diretamente no `open-suite`, durante `traffic_fuzz`, requisições que caem no cluster baseline/normal são gravadas na tabela `exchanges` com `headers_only = 1` (sem armazenar bodies nem blobs SHA-256), enquanto outliers, `traffic_replay`, `traffic_auth_matrix` anômalos, `traffic_race` representativos e todo o tráfego de navegação mantêm request/response completos. Isso evita que uma única campanha de fuzzing infle o banco SQLite em centenas de megabytes.

---

## 9. Mapa Consolidado de Arquivos (Novos vs. Modificados)

| Arquivo | Ação | Pacote | Onda | Responsabilidade |
| :--- | :--- | :--- | :--- | :--- |
| `traffic/tools_search.go` | **Criar** | `traffic` | Onda 1 | Handler e `SearchFilter` evoluído do `traffic_search` |
| `traffic/tools_sitemap.go` | **Criar** | `traffic` | Onda 1 | `traffic_sitemap` agrupado por `url_template` |
| `traffic/tools_get.go` | **Criar** | `traffic` | Onda 1 | Modos `compact`/`full`/`headers_only` + `grep_regex` server-side |
| `traffic/replay_diff.go` | **Criar** | `traffic` | Onda 1 | `StructuredReplayInput` + `ComputeReplayDiff` (JSON, headers, reflexão, erros) |
| `traffic/tools_replay.go` | **Criar** | `traffic` | Onda 1 | Handler da tool `traffic_replay` |
| `traffic/traffic.go` | **Modificar** | `traffic` | Onda 1/3 | `Tools(opts...)`, `SeedToolMetas`, migração aditiva SQLite (`headers_only`, `source_tool`, índice) |
| `traffic/replay.go` | **Modificar** | `traffic` | Onda 1 | Retornar `ExchangeID` em `ReplayResult` + suporte a `PreserveRawFraming` |
| `server/manager.go` | **Modificar** | `server` | Onda 1/2 | `settingTrafficCapture` default `true`, `HostToolsForTask`, `syncBrowserMCPProxy` com `task_id` |
| `server/assembly.go` | **Modificar** | `server` | Onda 1/2/3 | Seed das 14 tools para `worker`, `retester` e `planner` |
| `server/finding_workflow.go` | **Modificar** | `server` | Onda 1 | Upgrade idempotente `traffic_suite_tools_v1` na tabela `tools` |
| `server/task_llm.go` | **Modificar** | `server` | Onda 1 | Injetar `HostToolsForTask(t.ID)` nos agentes da task |
| `agent/worker.go` | **Modificar** | `agent` | Onda 1/2/3 | `workerTrafficBlock` (cache-safe), `workerDeferredBuiltins`, `workerWrapupDisabledTools`, `IntentMode` gate, `buildResumeTrafficSyncNote` |
| `agent/planner.go` | **Modificar** | `agent` | Onda 1/2 | Bloco de consciência da suíte em `plannerDefaultTmpl` |
| `agent/deferred.go` | **Modificar** | `agent` | Onda 1 | `<traffic-suite-guidance>` para triggers de tools deferred |
| `agent/data_envelope.go` | **Modificar** | `agent` | Onda 1/2 | Novos campos derivados em `overviewDerivedFields` |
| `agent/tools.go` | **Modificar** | `agent` | Onda 1/2 | Popular `traffic_surface_summary`, `traffic_sessions`, `oob_interactions`, `active_task_rewrites` em `graphOverviewData()` |
| `agent/compaction_prompt.go` | **Modificar** | `agent` | Onda 1 | Atualizar `pentestCompactPrompt` (Seção 3) e `artexCompactableTools` |
| `db/migrations/0029_traffic_sessions.sql` | **Criar** | `db` | Onda 2 | Tabela `task_auth_profiles` com segredos criptografados |
| `db/traffic_sessions.go` | **Criar** | `db` | Onda 2 | Store de perfis de sessão (`sealSecret`/`openSecret`) |
| `server/session_manager.go` | **Criar** | `server` | Onda 2 | `SessionManager` com singleflight refresh, cooldown e `ValidityOracle` |
| `server/tools_session.go` | **Criar** | `server` | Onda 2 | Handler da tool `traffic_session` |
| `server/auth_matrix.go` | **Criar** | `server` | Onda 2 | Engine multi-sessão `traffic_auth_matrix` + `EnforcementDetector` |
| `server/finding_oracles.go` | **Modificar** | `server` | Onda 2 | Integrar `runIDOROracle` ao `SessionManager` quando houver perfis ativos |
| `db/migrations/0030_oob_correlations.sql` | **Criar** | `db` | Onda 2 | Tabelas `oob_correlations` e `oob_interactions` |
| `db/oob.go` | **Criar** | `db` | Onda 2 | Persistência de correlações e callbacks OOB |
| `traffic/interactsh.go` | **Criar** | `traffic` | Onda 2 | Cliente nativo Go Interactsh (RSA-OAEP SHA-256 + AES-CFB) |
| `server/oob_manager.go` | **Criar** | `server` | Onda 2 | `OOBManager` (poller por task, fallback HTTP local, tool `traffic_oob`) |
| `server/finding_oracle_oob.go` | **Modificar** | `server` | Onda 2 | Usar `OOBManager` nativo antes de exigir `ARTEX_OOB_*` manual |
| `traffic/race.go` & `traffic/tools_race.go` | **Criar** | `traffic` | Onda 2 | Motor HTTP/2 Single-Packet Attack + HTTP/1.1 Last-Byte Sync (`traffic_race`) |
| `traffic/fuzz.go` & `traffic/tools_fuzz.go` | **Criar** | `traffic` | Onda 3 | Fuzzer stateful, clustering, circuit breaker e `headers_only` (`traffic_fuzz`) |
| `db/migrations/0031_task_scoped_rewrites.sql` | **Criar** | `db` | Onda 3 | Colunas `task_id`, `created_by`, `expires_at` em rewrite rules e tamper hooks |
| `db/traffic_rewrite.go` & `db/traffic_tamper_hooks.go` | **Modificar** | `db` | Onda 3 | Queries filtradas por `task_id` |
| `traffic/rewrite_flow.go` | **Modificar** | `traffic` | Onda 3 | Overlay por `task_id` no fluxo do proxy |
| `server/task_rewrites.go` | **Criar** | `server` | Onda 3 | Tool `traffic_rewrite_rule` + teardown automático |
| `server/engine.go` | **Modificar** | `server` | Onda 2/3 | Cancelar poller OOB e limpar rewrites efêmeros no `StopTask` |
| `traffic/ws_replay.go` & `traffic/tools_ws.go` | **Criar** | `traffic` | Onda 3 | Replay ativo de frames WebSocket (`traffic_ws_send`) |
| `traffic/entropy.go` & `traffic/tools_entropy.go` | **Criar** | `traffic` | Onda 3 | Coletor + Shannon + bateria FIPS 140-2 (`traffic_token_entropy`) |
| `traffic/stream.go` | **Modificar** | `traffic` | Onda 3 | Filtro `contains` em `traffic_messages` |

---

## 10. Plano de Implementação em 3 Ondas

### Onda 1: Fundação e Quick Wins Imediatos (Base já existe no repo)
- **Entregas:**
  1. Ativar `settingTrafficCapture` por padrão (`true`) em `server/manager.go` e ligar `HostToolsForTask(t.ID)`.
  2. Migração aditiva SQLite (`headers_only`, `source_tool`, índice por `url_template`).
  3. Evolução de `traffic_search` + `traffic_get` (modos `compact`/`full`/`headers_only` + `grep_regex`) e criação de `traffic_sitemap` e `traffic_replay` (`ReplayDiff` + `RefreshReplayCSRF` + `ExchangeID`).
  4. Upgrade idempotente `traffic_suite_tools_v1` na tabela `tools`, além de atualizar `workerTrafficBlock`, `plannerDefaultTmpl`, `workerWrapupDisabledTools`, `artexCompactableTools` e `traffic_surface_summary` no `graphOverviewData()`.
- **Critério de aceite:** em uma task web nova ou retomada, o worker consulta a superfície via `traffic_sitemap`, testa variações com `traffic_replay` sem recorrer a `curl`, e gera `traffic_refs` válidos preservando o prompt cache (`worker_cache_prefix_test.go` verde).

### Onda 2: Saltos Reais em Descoberta Crítica (Sessões, Auth Matrix, OAST e Race)
- **Entregas:**
  1. Migration `0029_traffic_sessions.sql` + `SessionManager` (singleflight refresh + cooldown) + tool `traffic_session` + engine `traffic_auth_matrix` + integração ao `runIDOROracle`.
  2. Migration `0030_oob_correlations.sql` + cliente Go `Interactsh` + `OOBManager` com poller por task + tool `traffic_oob` + integração ao `finding_oracle_oob.go`.
  3. Motor `traffic_race` (HTTP/2 Single-Packet Attack + HTTP/1.1 Last-Byte Sync).
  4. Atualização de `graphOverviewData()` (`traffic_sessions`, `oob_interactions`) e `buildResumeTrafficSyncNote` em `resumeSession`.
- **Critério de aceite:** o agente mantém sessões autenticadas renovadas sem intervenção humana, detecta IDOR/BOLA entre Usuário A e Usuário B automaticamente via `traffic_auth_matrix`, captura callbacks DNS/HTTP tardios via `traffic_oob` (inclusive após retomada da task) e detecta race conditions em endpoints concorrentes via `traffic_race`.

### Onda 3: Cobertura Profunda e Automação Avançada
- **Entregas:**
  1. `traffic_fuzz` com clustering de outliers, circuit breaker e gravação `headers_only=1` para probes normais.
  2. Migration `0031_task_scoped_rewrites.sql` + overlay por `task_id` + `traffic_rewrite_rule` + teardown automático em `StopTask`.
  3. `traffic_ws_send` + filtro `contains` em `traffic_messages`.
  4. `traffic_token_entropy` (Shannon + FIPS 140-2).
  5. **RFC complementar (opcional pós-Onda 3):** avaliar substituição/fork de `go-mitmproxy` para interceptação MITM nativa de HTTP/2 do browser sem passthrough opaco.
- **Critério de aceite:** workers conseguem modificar tráfego do browser MCP em voo de forma isolada à própria task (sem vazar regras para tasks concorrentes), testar WebSockets ativamente, comprovar tokens fracos estatisticamente e rodar fuzzing stateful sem inchar o SQLite.

---

## 11. Estratégia de Testes, Invariantes e Métricas de Validação

Todo incremento deve passar pela suíte do repositório (`scripts/verify.sh` e `go test -race ./...`), incluindo testes dedicados por onda:

### 11.1 Testes Unitários e de Concorrência (`-race`)
- **`traffic/`**:
  - `tools_search_test.go` e `tools_sitemap_test.go`: validação de filtros `status` (`2xx`, `5xx`, listas), exclusão de estáticos, isolamento por `task_id` e agrupamento por `url_template`.
  - `replay_diff_test.go`: cálculo de `Content-Length` em patches JSON/form, modo `preserve_raw_framing`, `ComputeReplayDiff` (chaves JSON adicionadas/removidas, detecção de reflexão).
  - `race_test.go`: teste contra servidor TLS local HTTP/2 e HTTP/1.1 verificando disparo quase simultâneo (`window_spread_ms`), barreira de último byte e agrupamento de clusters.
  - `fuzz_test.go`: estratégias Sniper/ClusterBomb, disparo do Circuit Breaker após 5 respostas `429` consecutivas e invariante de que probes baseline são persistidos com `headers_only=1`.
  - `entropy_test.go`: vetores determinísticos comparando gerador LCG previsível (`weak_entropy`/`predictable_sequential`) contra `crypto/rand` (`cryptographically_strong`).
  - `interactsh_test.go`: round-trip de criptografia RSA-2048 OAEP SHA-256 + AES-256-CFB com payload sintético criptografado.
- **`server/`**:
  - `session_manager_test.go`: 10 goroutines concorrentes recebendo `401` disparam **exatamente 1** chamada ao endpoint de refresh (singleflight), respeitando cooldown de 15s e nunca vazando segredos em logs/overview.
  - `auth_matrix_test.go`: `safe_methods_only` default, ordenação `unauth`/`low_priv` antes de `owner` em métodos mutáveis, detecção de soft-200 com `denied_baseline_id`.
  - `oob_manager_test.go`: correlação `corr_id -> origin_traffic_id`, poll idempotente (`consumed_at`) e cancelamento limpo do poller no `StopTask`.
  - `task_rewrites_test.go`: isolamento estrito entre `task_id=1` e `task_id=2` no proxy e remoção automática no encerramento da task.
- **`db/` e `agent/`**:
  - `db/migrate_test.go`: aplicar `0029`, `0030` e `0031` do zero e em upgrade incremental.
  - `server/finding_workflow_test.go`: validar que `traffic_suite_tools_v1` atualiza schemas legados na tabela `tools`.
  - `agent/worker_cache_prefix_test.go`, `agent/prompt_test.go`, `agent/data_envelope_test.go`: garantir que o prefixo de prompt cache do worker permanece intacto, que `overviewDerivedFields` envolve todos os novos blocos com nonce e que o resumo em `resumeSession` só injeta delta quando há alteração real.

### 11.2 Métricas Empíricas para Avaliar Ganho Real
Para evitar otimização às cegas (dado que benchmarks públicos como XBEN, CVE-Bench e BountyBench não isolam primitivas individuais de proxy), comparar antes e depois de cada onda em alvos de validação do próprio Artex:
1. **Taxa de descoberta autônoma em classes críticas** (IDOR/BOLA, Blind SSRF/XXE, Race Conditions e tokens fracos).
2. **Taxa de findings confirmados vs falsos positivos** (verificando impacto dos `ReplayDiff` e `EnforcementDetector`).
3. **Turnos e tokens gastos por finding confirmado** (validando o efeito da agregação server-side e da compressão orientada por fase).
4. **Taxa de conclusão sem `ask_operator` por expiração de sessão ou erro de framing HTTP.**
