# Inventário de Pendências do Roadmap Nativo (Pós-Fase A e B1)

Documento consolidado do estado do **ArtexV2** em relação ao [native-verification-and-discovery-roadmap.md](../docs/native-verification-and-discovery-roadmap.md). A **Fase A** (incluindo OOB, CSRF rotativo e fixtures de teste) e a **Fase B1** (incluindo correlação HTML DOM e ganchos `TechHint` para `secrag`) estão concluídas e verificadas; permanecem pendentes a **Fase B2** (`RoleProvenance` + Differential AuthZ multi-sessão) e a **Fase C** (Encadeamento por Fronteira, Segunda Ordem e Race Condition nativa).

---

## 1. Resumo do Estado Atual

| Frente | Estado | O que já funciona em produção (`2.2.8` build `2.2.15`) | O que ainda falta |
| :--- | :--- | :--- | :--- |
| **Fase A (A1 + A2): "No Proof, No Report"** | Concluída | Quarentena `candidate` e `needs_review`, bloqueio de notificações/Stop-Loss em `candidate`, `ClassifyReplaySafety`, `IsAuthStale`, oráculos Open Redirect / XSS DOM (Patchright) / SQLi / IDOR triad / OOB (`finding_oracle_oob.go`), renovação automática de CSRF rotativo (`replay_csrf.go`), verificador `auto_verify` cego, segregação de relatórios e suítes de testes em PostgreSQL 100% verdes. | Nenhuma pendência. |
| **Fase B1: Mineração Passiva no MITM** | Concluída | Atribuição `task_id` e `is_replay` no proxy, barramento `ObservedExchange`, motor Go puro (`traffic/analyzer/`) para JS/SourceMap/OpenAPI/GraphQL/JWT/OAuth/CORS/segredos redatados, mineração HTML DOM (`html_miner.go`) correlacionada com JSON/form/multipart, `passive_signals` (`0026`), gancho `TechHint` -> `secrag` (`tech_kb_hints.go`) e injeção em `ARTEX_DATA` para o Planner. | Nenhuma pendência. |
| **Fase B2: `RoleProvenance` + Differential AuthZ** | Pendente | Fundação da B1 pronta (`task_id`, `is_replay`, `ObservedExchange`, `ClassifyReplaySafety`, `IsAuthStale`, `runIDOROracle`, `enqueueFindingVerification`). | `SessionRegistry` multi-sessão, `AuthBundle` cifrado em repouso, `RoleProvenance` (`crawl` vs `forced`), Object Ownership Graph, oráculo diferencial anti-soft-200 e guardas para verbos mutantes. |
| **Fase C: Fronteira, 2ª Ordem e Race Condition** | Pendente | Índice SQLite FTS5 (`ex_fts`) e `traffic/replay.go` base. | `EscalationFrontier` + hunter pós-worker, canários de 2ª ordem + `value_occurrences(val)` e primitiva single-packet Race Condition. |

---

## 2. Entregas Concluídas da Fase A

### 2.1 Oráculo determinístico OOB (SSRF / Blind XXE / Blind RCE) [Concluído]
- Implementado em [finding_oracle_oob.go](../server/finding_oracle_oob.go) e despachado em [finding_oracles.go](../server/finding_oracles.go) para classes SSRF, Blind XXE, Blind RCE, Blind Command Injection e OOB:
  - Listener HTTP nativo efêmero em Go puro (`127.0.0.1:0`) para alvos internos/loopback sem depender de terceiros.
  - Suporte a URL callback externa configurável via `ARTEX_OOB_CALLBACK_URL` para alvos públicos na internet (retornando `OracleInconclusive` quando ausente em alvo público).
  - Nonce criptográfico `artex-oob-<hex>` correlacionado por requisição recebida dentro da janela de 3s, promovendo `OracleProven` (`PoE: 3`) apenas quando o callback carrega o nonce exato, mantendo guardas `validateOracleURL`, `target_gate` e `ClassifyReplaySafety`.

### 2.2 Resolução fresca de tokens CSRF/nonce rotativos durante replay [Concluído]
- Implementado em [replay_csrf.go](../traffic/replay_csrf.go) e integrado em [replay.go](../traffic/replay.go) (`RefreshCSRF`, `CSRFSourceURL`) e [finding_oracles.go](../server/finding_oracles.go):
  - Busca automática via `GET` em `CSRFSourceURL` (ou fallback para `req.URL`) com timeout de 5s, repassando `Cookie` e `Authorization` e respeitando `ClassifyReplaySafety` (`EnforceSafety`).
  - Extração de tokens em `<input name=... value=...>`, `<meta name=... content=...>` e `Set-Cookie` (`XSRF-TOKEN`, `csrftoken`, `csrf-token`), substituindo cabeçalhos, cookies, corpos `application/x-www-form-urlencoded` e JSON com fail-open se nenhum token novo for obtido.

### 2.3 Dívida técnica de fixtures de testes pré-existentes [Concluído]
Todas as suítes afetadas foram corrigidas e validadas com `go test -race -count=1`:
1. [finding_verification_pipeline_test.go](../db/finding_verification_pipeline_test.go) e [finding_verifier_pipeline_test.go](../server/finding_verifier_pipeline_test.go): consultas e limpezas de `notification_events` alinhadas para as colunas reais `kind` e `finding_id` de [schema.sql](../db/schema.sql#L1550).
2. [finding_recorder_test.go](../agent/finding_recorder_test.go) e [round_regressions_test.go](../agent/round_regressions_test.go): chamadas a `report_finding` atualizadas com `evidence >= 20` caracteres preservando a exigência da Fase A.
3. Isolamento de estado em `server/` contra banco PostgreSQL compartilhado: [finding_workflow_test.go](../server/finding_workflow_test.go), [task_stop_loss_test.go](../server/task_stop_loss_test.go) (colunas reais de `llm_usage` e metas válidas) e [task_role_llm_workers_test.go](../server/task_role_llm_workers_test.go) (`BaseURL` isolado para perfis sem chave).

---

## 3. Complementos da Fase B1 [Concluídos]

Ambos os complementos descritos na seção 4.1 do [roadmap](../docs/native-verification-and-discovery-roadmap.md#L96-L101) foram implementados e verificados:

1. **§3.1 Correlação HTML `hidden`/`readonly` vs payloads JSON/form [Concluído]:** implementado em [html_miner.go](../traffic/analyzer/html_miner.go) e integrado em [engine.go](../traffic/analyzer/engine.go). Usa `golang.org/x/net/html` sobre respostas `text/html` para extrair `<form action method>` (como `DiscoveredRoute`) e campos `type="hidden"`, `readonly` ou `disabled` em store limitado (256 hosts / 512 campos por host), emitindo `html_hidden_field_mass_assignment` (`SeverityMedium`) quando há chaves privilegiadas (`boplaKeys`) no DOM ou quando requisições JSON/form/multipart submetem campos ocultos/somente-leitura previamente observados no host (excluindo tokens anti-CSRF e viewstate).
2. **§3.2 Gancho direto de `TechHint` para o `secrag` [Concluído]:** implementado em [tech_kb_hints.go](../agent/tech_kb_hints.go), [tools.go](../agent/tools.go) e [data_envelope.go](../agent/data_envelope.go). Mapeia de forma determinística tecnologias fingerprinted dos ativos da task (`Next.js`, `Nuxt.js`, `Angular`, `Laravel`, `Django`, `Spring`, `Express`, `Rails`, `GraphQL`, `WordPress`, `PHP`, `Java/Servlet`, `nginx`, `Apache`, `IIS`) para consultas direcionadas (`mcp__secrag__kb_search`, máximo de 8 entradas) em `graph_overview["tech_kb_hints"]`, devidamente isoladas com framing `ARTEX_DATA`.

---

## 4. Fase B2 (Pendente, Próxima Entrega): `RoleProvenance` e Differential AuthZ Multi-Sessão

A **Fase B2** corresponde ao item 3 da seção 4.1 do [roadmap](../docs/native-verification-and-discovery-roadmap.md#L102-L105), mantendo o princípio **100% nativo e zero botões**. Ela se apoia diretamente no barramento `ObservedExchange` (`task_id`, `is_replay`) entregue na B1.

### Bloco B2.1: `SessionRegistry` automático e `AuthBundle` cifrado em repouso
- **Captura passiva multi-identidade:** observar automaticamente no tráfego do MITM e do Patchright headers de autenticação (`Authorization`, `X-API-Key`), cookies de sessão (reaproveitando `sessionCookiePrefixes` de `traffic/replay_safety.go`, descartando analytics/tracking) e tokens CSRF pareados por origem/task.
- **Principal virtual `Unauth`:** sintetizar sempre um papel sem credenciais para testar bypass anônimo sem exigir configuração do operador.
- **Agrupamento de identidade sem duplicar papéis:** extrair claims estruturais de JWT (`sub`, `email`, `role`, `org_id`, `exp`, apenas para bucketing) e, para cookies opacos, correlacionar passivamente respostas de `/me`, `/profile`, `/account` ou GraphQL `viewer`. Renovações/rotações de token do mesmo `sub` atualizam o `Principal` existente em vez de criar papéis duplicados.
- **Persistência cifrada:** armazenar cada `AuthBundle{Headers, Cookies, CSRF, VerifyProbe}` em PostgreSQL (nova coluna/tabela registrada obrigatoriamente em `secretColumns` em [secrets.go](../db/secrets.go) com AES-256-GCM; nunca logar valores crus).
- **Detecção de sessão expirada em 2 camadas:** checar `exp` de JWT antes do envio e, diante de `401` ou redirecionamento para login detectado por `IsAuthStale`, executar o `VerifyProbe` leve do próprio principal. Se falhar, pausar imediatamente a fila de replay daquele papel para impedir falsos positivos e lockouts.

### Bloco B2.2: Inventário Objeto/Função/Papel com `RoleProvenance` e Grafo de Propriedade
- **Schema PostgreSQL (migração `0027`):** registrar por `(task_id, host, method, url_template, principal_id)` a proveniência de descoberta:
  - `crawl`: rota visitada organicamente por usuário/browser/worker sob aquele papel (`is_replay = false`).
  - `forced`: rota alcançada apenas via replay diferencial cruzado (`is_replay = true`).
- **Filtragem determinística de BFLA (zero ruído em rotas públicas/compartilhadas):**
  - Se `Unauth` possui `crawl` na rota -> marcada como pública (ignora BFLA).
  - Se `Admin` e `UserA` possuem ambos `crawl` na rota -> marcada como compartilhada (ignora BFLA, mas mantém elegibilidade para BOLA caso carregue ID de objeto).
  - Candidato real de **BFLA** somente quando há `crawl` exclusivo em papel superior e resposta válida sob acesso `forced` do papel inferior.
- **Grafo passivo de propriedade de objetos (produtor-consumidor):** extrair IDs de path, query, JSON e GraphQL Relay (`base64("Type:ID")`), suportando inteiros, UUIDs, ULIDs e IDs prefixados (`usr_...`, `ord_...`). Quando um ID nasce em resposta de `UserA` (ou aparece pareado com identidade `UserA`) e nunca ocorre no `crawl` de `UserB`/`Unauth`, recebe `owner_subject = UserA`. IDs observados no `crawl` de dois usuários distintos são marcados como recursos compartilhados e excluídos de testes BOLA.

### Bloco B2.3: Oráculo Differential AuthZ Anti-Soft-200 acoplado à Fase A
Superando comparações ingênuas de status HTTP e tamanho de corpo:
1. **Estabilização de campos voláteis:** comparar duas leituras baselines do dono (`Resp_A1` vs `Resp_A2`) para mascarar automaticamente campos dinâmicos (`request_id`, `timestamp`, `nonce`, `etag`, tokens CSRF).
2. **Controle negativo com preservação de formato (`Req_B(id_neg)`):** sintetizar um identificador inexistente no mesmo formato do alvo (`UUIDv4` aleatório, inteiro fora de faixa, Relay ID inexistente) para capturar a assinatura exata de negação ou shell soft-200 daquela rota.
3. **Score estrutural + `CanaryOverlap`:** calcular similaridade Jaccard dos caminhos JSON tipados ($J_{\text{pos}}$ entre `Resp_B` e `Resp_A1`; $J_{\text{neg}}$ entre `Resp_B` e `Resp_Neg`) e verificar a interseção de valores únicos do proprietário:
   $$C_A = V(\text{Resp}_{A1}) \setminus \big(V(\text{Resp}_{\text{Neg}}) \cup V(\text{Crawl}_B) \cup V(\text{Crawl}_{\text{Unauth}})\big)$$
   - `Resp_B` estruturalmente próxima de `Resp_Neg` ($J_{\text{neg}} \ge J_{\text{pos}}$) ou vazia -> descartada como **Soft-200**.
   - `Resp_B` retornando os dados do próprio `UserB` (caso `/me` que ignora o ID da URL) -> $J_{\text{pos}} \approx 1.0$, porém `CanaryOverlap = 0` -> descartado como falso positivo.
   - Vazamento confirmado por `CanaryOverlap > 0` -> cria achado `candidate` no pipeline da Fase A com os 3 snapshots vinculados (`baseline`, `proof`, `negative_control`) e dispara `enqueueFindingVerification`.

### Bloco B2.4: Guardas de Segurança, Ritmo e Verbos Mutantes
- Toda requisição ativa passa por `validateOracleURL`, respeito integral ao `target_gate` e `ClassifyReplaySafety`.
- **Denylist absoluta:** nunca disparar replay automático contra caminhos compatíveis com `/logout`, `/revoke`, `/password`, `/mfa`, `/delete-account`, `/oauth/callback`, `/billing`, `/payment`, `/charge`, `/refund`, `/transfer`, `/send-email`, `/invite`, `/purge`.
- **Bloqueio de `GET` mutante não-RESTful:** impedir replay em `GET` com parâmetros/caminhos indicando efeito colateral (`delete`, `remove`, `revoke`, `unsubscribe`, `logout`, `callback`).
- **Controle de carga:** teto de 2 a 4 replays simultâneos por origem com backoff adaptativo em `429`/`503` e circuit breaker diante de pico de `5xx` ou timeout.
- **Entrega faseada de verbos:**
  - **B2 inicial (mais segura):** replay automático apenas em operações de leitura (`GET`, `HEAD`, GraphQL `query`) e emissão de hipóteses priorizadas no Planner (via tabela dedicada em `ARTEX_DATA`, sem `hint` urgente) para verbos mutantes (`POST`, `PUT`, `PATCH`, `DELETE`).
  - **B2.5 (Write-BOLA com canários):** testes ativos de mutação restritos estritamente a objetos canário criados pelo próprio agente naquela sessão, exigindo oráculo **read-back** (leitura posterior pelo dono confirmando alteração real de estado, não apenas `200 OK`) e remoção/limpeza garantida ao final.

---

## 5. Fase C (Pendente): Encadeamento por Fronteira, Segunda Ordem e Race Condition Nativa

Corresponde integralmente à seção 5 do [roadmap](../docs/native-verification-and-discovery-roadmap.md#L114-L133):

### 5.1 `EscalationFrontier` em código + Hunter pós-worker
- Estruturar primitivos descobertos (UUIDs internos expostos, SSRF parcial, CORS credenciado, upload restrito, JWT fraco, Open Redirect, tokens em `Referer`) em uma fronteira de escalonamento gerenciada em Go.
- Deduplicar caminhos de encadeamento já tentados, ranquear combinações de maior impacto potencial (encadeando múltiplos endpoints) e respeitar o orçamento nativo do `Stop-Loss` já existente no engine.
- Acionar uma fase hunter transversal após a conclusão da varredura inicial por intent isolado.

### 5.2 Canários de Segunda Ordem + `value_occurrences(val)` sobre FTS5
- Permitir que workers injetem canários únicos rastreáveis (Stored XSS, SSTI como expressão avaliável, marcadores correlacionáveis) enquanto o analisador passivo no proxy vigia respostas subsequentes em qualquer rota (ignorando eco imediato na própria troca) para detectar execução ou renderização tardia em painéis administrativos, relatórios ou exportações.
- Implementar ferramenta/consulta determinística `value_occurrences(val)` sobre o índice SQLite FTS5 (`ex_fts`) para rastrear rapidamente onde qualquer segredo, token ou ID capturado em uma resposta reaparece como parâmetro aceito ou vaza em outra rota.

### 5.3 Primitiva Nativa de Race Condition (Single-Packet Attack)
- Adicionar modo dedicado em [replay.go](../traffic/replay.go), desacoplado do governador serializado `MaxPerHost: 1`, com controle rígido de concorrência por rajada e respeito ao `target_gate`.
- Suportar disparo sincronizado sub-milissegundo via multiplexação de frame HTTP/2 único ou alinhamento last-byte em HTTP/1.1.
- Acoplar oráculo pós-rajada sobre endpoints não-idempotentes observados no tráfego (resgate de cupom, transferência, convite, criação limitada por cota), validando divergência real de estado após a rajada antes de registrar achado `candidate`.

---

## 6. Ordem Recomendada de Execução

```mermaid
flowchart TD
    AB1["Fases A + B1 (Entregues e Verificadas v2.2.8 / 2.2.15)\nOraculo OOB, CSRF rotativo, HTML miner, TechHint->secrag, Testes -race"] --> B2A["Fase B2 Inicial (Leitura + RoleProvenance)\nSessionRegistry cifrado, crawl vs forced,\nObject Graph, Diff Anti-Soft-200 GET/GraphQL"]
    B2A --> B2B["Fase B2.5 (Write-BOLA Seguro)\nCanarios criados pelo agente + read-back oracle"]
    B2A --> C["Fase C (Encadeamento & Concorrencia)\nEscalationFrontier, 2a Ordem + value_occurrences,\nSingle-Packet Race Condition"]
    B2B --> C
```

1. **Concluído (`2.2.8` build `2.2.15`):** oráculo OOB (`finding_oracle_oob.go`), renovação automática de CSRF rotativo (`replay_csrf.go`), correção das suítes de testes em PostgreSQL (`db/`, `agent/`, `server/`), correlação HTML `hidden`/`readonly` vs payload (`html_miner.go`) e gancho `TechHint` -> `secrag` (`tech_kb_hints.go`).
2. **Próxima entrega principal (Fase B2 inicial):** `SessionRegistry` cifrado + `RoleProvenance` (`crawl` vs `forced`) + Object Ownership Graph + Differential AuthZ `read-only` acoplado ao verificador da Fase A.
3. **Fase B2.5:** Write-BOLA com canários criados pelo agente, oráculo read-back e reaproveitamento de `AuthBundle` no fluxo multi-sessão.
4. **Fase C:** `EscalationFrontier` + hunter transversal, canários de segunda ordem + `value_occurrences(val)` em FTS5 e primitiva single-packet de Race Condition.
