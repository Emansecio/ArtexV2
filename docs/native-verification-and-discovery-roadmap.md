# Roadmap Nativo de Verificação e Descoberta (Fases A, B e C)

Documento de arquitetura para evoluir a capacidade ofensiva e a precisão de relatórios do **ArtexV2** em 3 fases progressivas, nativas e sempre ativas.

---

## 1. Contexto e Princípios Inegociáveis

1. **Nativo e sempre ativo (zero botões):** nenhum toggle ou flag de interface para habilitar a feature; toda melhoria opera por padrão dentro do núcleo Go, PostgreSQL 17, Patchright MCP e proxy MITM já existentes.
2. **Zero Docker:** execução 100% nativa no host sem dependências de containers para scanners, oráculos ou replay.
3. **Clean-room:** adaptação conceitual e arquitetural sem cópia literal de código ou prompts de projetos com licença incompatível (como a AGPL-3.0 do `CyberStrikeus/CyberStrike`).
4. **Respeito integral às fronteiras de segurança:** manutenção estrita do target/SSRF gate fail-closed (`guard/`, `intercept/`), encriptação de segredos em repouso (`db/secrets.go`), políticas de `target_gate`, isolamento `UNTRUSTED_OUTPUT` com nonce (`agent/data_envelope.go`) e validação semântica contra respostas soft-200.

---

## 2. Diagnóstico Atual do ArtexV2 e Referências Empíricas

### 2.1 Causas raiz de falsos positivos no pipeline atual

| Gargalo | Evidência no código | Efeito prático |
| :--- | :--- | :--- |
| **`report_finding` sem prova obrigatória** | `agent/tools.go:1670-1723` (`ToolSet.addFinding`) exige apenas `vulnclass`, `severity` e `summary` | Todo achado entra direto no banco com `poe_level = 0` e `verification_status = 'unverified'` (`db/schema.sql:1315-1316`). |
| **`agent_traffic_binding` desligado por padrão** | `server/assembly.go:402`, `agent/finding_workflow.go:45-68`, `agent/tools.go:1702-1704` | Remove `traffic_refs` do `report_finding` e ferramentas de tráfego do `reporter`; a verificação S1 nunca marca achados como `verified` na configuração padrão. |
| **Verificação S1 autodeclarada e não bloqueante** | `server/finding_verification.go:26-31, 140-206`, `server/orchestration.go:453-501` | Aceita `poe_level >= 3` declarado pelo próprio agente e apenas checa `strings.Contains` de 8 caracteres no response body; falhar apenas anota downgrade sem rejeitar. |
| **`reporter` apenas formata texto** | `agent/promptcatalog.go:99-134` | Não executa HTTP/comandos, não consulta tráfego por padrão e não tem ferramenta para marcar `false_positive`. |
| **`retester` manual e sem veredito de FP** | `server/finding_retests.go:172-225`, `db/finding_retests.go:407-408` | Só roda por ação manual e aceita apenas `reproduced \| fixed \| inconclusive`; `report/findings.go:38-146` exporta achados `unverified` junto aos válidos. |

### 2.2 Gargalos atuais de descoberta de vulnerabilidades

- **Silo de 1 intent por worker (`agent/worker.go:326-330`):** encadeamentos multi-endpoint (OAuth redirect com leak de token, SSRF para serviço interno com RCE, Stored XSS em área administrativa) se fragmentam entre sessões isoladas ligadas apenas por texto livre em `record_fact`.
- **Tráfego MITM sem inteligência passiva (`traffic/`, `enrich/`):** HTTP e bundles JS já passam pelo proxy Go, mas nenhum módulo extrai automaticamente rotas shadow, parâmetros ocultos, operações GraphQL, segredos ou falhas JWT para alimentar hipóteses.
- **Ausência de harness diferencial multi-sessão:** workers montam `curl` manualmente por endpoint em vez de cruzar identidades (`UserA`, `UserB`, `Unauth`) sobre os objetos observados no tráfego.
- **Ausência de primitiva de Race Condition (`traffic/replay.go`, `traffic/pace.go`):** `MaxPerHost: 1` serializa requisições por host sem modo controlado de rajada sincronizada para bugs TOCTOU.

### 2.3 Referências de mercado (2025–2026)

- **XBOW** e **Keygraph Shannon** (`96,15%` no benchmark de 104 desafios): separação entre explorador e validador isolado sob regra dura *"No exploit, no report"*, com oráculos determinísticos por classe em vez de julgamento livre por LLM.
- **Stanford/CMU ARTEMIS** (`arXiv:2512.09882`): auto-triager cortou taxa de inválidos em mais de 2,5x frente a scaffolds sem triagem (reduzindo de até `45%` para `18%`), evidenciando que LLMs sem oráculo determinístico continuam deixando falsos positivos residuais.
- **Padrões clean-room do `CyberStrikeus/CyberStrike`:** motor determinístico fora do hot path de LLM (`Vortex`), `RoleProvenance` (`crawl` vs `forced`) para zerar ruído em BFLA, `replaySafety` para proteger sessões vivas, canários de segunda ordem e `EscalationFrontier` controlada em código.

---

## 3. Fase A: Pipeline Nativo "No Proof, No Report"

**Objetivo:** eliminar falsos positivos na origem e parar de gastar tokens gerando relatórios para achados não reproduzidos.

```mermaid
flowchart LR
    W["Worker (report_finding)"] --> Q["Quarentena: candidate\n(evidence + repro)"]
    Q --> R["replaySafety + isAuthStale\n(protege sessao viva)"]
    R --> O["Oraculo Deterministico em Go\n(DOM XSS / Diff AuthZ / SQLi / Redirect / OOB)"]
    O -->|"Prova deterministica ok"| V["Verificador Adversarial Cego\n(sem raciocinio persuasivo do worker)"]
    O -->|"Falha dura de prova"| FP["Auto-rejeitado:\nfalse_positive (com motivo)"]
    V -->|"verified"| RP["Reporter + Export + Notificacao\n(apenas PoE>=3 + evidencia vinculada)"]
    V -->|"false_positive / duplicate"| FP
    V -->|"inconclusive"| NR["needs_review\n(separado dos confirmados)"]
```

### 3.1 Componentes da Fase A

1. **Vínculo de evidência e quarentena sempre ativos (`candidate`):**
   - Ativar captura e vínculo automático de snapshots HTTP sempre que houver tráfego gravado pelo proxy.
   - `report_finding` passa a exigir `evidence` não-vazio e um reprodutor concreto (`traffic_refs`, comando reproduzível ou sequência Patchright).
   - Novos achados entram inicialmente em quarentena (`verification_status = 'candidate'`), fora das contagens de sucesso, notificações externas e exportações principais.
2. **Guarda `replaySafety` e `isAuthStale` (`traffic/replay.go`):**
   - Classificador pré-envio bloqueia replay automático em endpoints de troca de autenticação, respostas que rotacionam cookies de sessão ou parâmetros single-use (OAuth authorization code, PKCE, `refresh_token`), impedindo que testes derrubem a sessão autenticada ativa.
   - Substitui automaticamente tokens CSRF/nonce rotativos via resolução fresca e sinaliza `isAuthStale` diante de `401` ou redirecionamento para login.
3. **Oráculos determinísticos nativos por classe (em Go, antes do LLM):**
   - **XSS:** executa o payload no contexto autenticado real via Patchright e exige prova de execução efetiva de JS no DOM (evento/callback), rejeitando mera reflexão em HTML/JSON.
   - **SQLi (boolean e time-based):** mede baseline de corpo e latência sobre controle negativo e valida pares diferenciais repetíveis (`true` vs `false`, `SLEEP` vs controle) acima da variância normal de rede.
   - **IDOR / BOLA / Broken AuthZ:** executa a tríade `Req_A(R)` (dono) vs `Req_B(R)` (outro papel/anônimo) vs controle negativo `Req_B(R_inexistente)`, exigindo diff estrutural real para filtrar páginas soft-200 de SPA e dados públicos.
   - **Open Redirect:** segue a cadeia completa de redirecionamentos e valida navegação efetiva até origem externa controlada pelo teste.
   - **SSRF / Blind XXE / Blind RCE:** exige correlação por callback OOB com nonce único ou alteração de estado verificável.
4. **Verificador Adversarial Cego Automático (evolução do `retester`):**
   - Dispara automaticamente sobre todo candidato que passar pelo oráculo (ou sob demanda para classes lógicas sem oráculo fechado), recebendo apenas a alegação objetiva, o reprodutor e os artefatos brutos (sem o histórico persuasivo do worker).
   - Emite 4 vereditos reais: `verified`, `false_positive`, `duplicate` e `needs_review`.
5. **Gating do `reporter`, notificações e exportação:**
   - O agente `reporter` e os alertas em `notify/` passam a disparar somente após promoção para `verified` (com `poe_level >= 3` e evidência vinculada verificada).
   - Exportações (`report/`) mantêm `needs_review` estritamente segregado de achados confirmados.

### 3.2 Escopo técnico, validação e riscos da Fase A
- **Pacotes impactados:** `agent/` (`tools.go`, `finding_workflow.go`, `promptcatalog.go`), `db/` (`migrations/`, `schema.sql`, `findings.go`, `finding_retests.go`), `traffic/` (`replay.go`), `server/` (`assembly.go`, `finding_verification.go`, `finding_retests.go`, `orchestration.go`), `report/` (`findings.go`, `quality.go`).
- **Critérios de sucesso:** taxa próxima de zero para FPs triviais (soft-200, XSS refletido sem execução, BFLA em rotas públicas), redução de gasto LLM no `reporter` e promoção automática confiável para `verified`.
- **Riscos e mitigação:** oráculos muito restritivos podem jogar vulnerabilidades sutis para `false_positive`; mitigar roteando casos ambíguos com indício parcial para `needs_review` com motivo explícito, reservando auto-rejeição apenas para falhas determinísticas claras.

---

## 4. Fase B: Inteligência Passiva no MITM e Differential AuthZ Multi-Sessão

**Objetivo:** descobrir muito mais vulnerabilidades reais (IDOR/BOLA/BFLA, APIs ocultas, mass assignment, segredos) aproveitando o fluxo HTTP/JS já capturado pelo proxy Go, sem gastar tokens em varredura cega.

### 4.1 Componentes da Fase B

1. **Motor passivo determinístico no proxy MITM (`traffic/analyzer/`):**
   - Processa em Go (fora do hot path de LLM, com debounce por lote) todas as trocas HTTP/HTTPS e respostas JS capturadas pelo MITM e Patchright.
   - **Gating por volume:** sinais `low` e `info` alimentam apenas o contexto passivo no grafo; somente sinais `medium+` criam hipóteses acionáveis para Planner/Workers; detecções de tecnologia (`technology`) apenas etiquetam o endpoint para injetar playbooks do `secrag`.
2. **Mineração automática de superfície JS / OpenAPI / GraphQL:**
   - **Bundles JS e sourcemaps:** extrai rotas shadow/administrativas não visitadas, feature flags, segredos/chaves de API e campos declarados como `hidden`/`readonly` no DOM vs payload JSON (candidatos a mass assignment).
   - **OpenAPI / Swagger:** compara especificação descoberta contra o tráfego observado para apontar endpoints não testados, verbos alternativos e parâmetros ausentes na UI.
   - **GraphQL:** detecta introspecção (e sugestões de campo por erro quando introspecção está fechada) para gerar consultas aninhadas em busca de vazamento em resolvers filhos e mutações sem checagem de escopo.
   - **JWT e tokens:** verifica passivamente algoritmos fracos (`alg:none`), ausência de validação esperada, claims sensíveis e vazamento de tokens em query/referrer.
3. **Inventário Objeto/Função/Papel com `RoleProvenance` + Differential AuthZ:**
   - Indexa objetos e ações observados (`recurso:id`, endpoint, método) atribuindo proveniência por papel de credencial (`crawl` quando navegado organicamente na UI/browser; `forced` quando alcançado apenas por replay).
   - Rotas onde todos os papéis têm proveniência `crawl` são tratadas como compartilhadas por design, evitando falsos positivos de BFLA.
   - Quando a task possui múltiplos usuários ou contraste autenticado vs anônimo, executa automaticamente testes diferenciais de autorização respeitando `replaySafety` e preservando alvos contra mutações destrutivas (`POST`/`DELETE` só com canários seguros e dentro do escopo).

### 4.2 Escopo técnico, validação e riscos da Fase B
- **Pacotes impactados:** `traffic/` (novo subpacote `analyzer/` + integração no stream MITM), `enrich/`, `db/` (tabelas/colunas de inventário de objetos, endpoints descobertos e proveniência por papel), `server/` (acoplamento ao `Manager` e fila de hipóteses do `Engine`).
- **Critérios de sucesso:** descoberta automática de endpoints ocultos em SPAs e identificação sistemática de IDOR/BOLA/BFLA em tasks multi-usuário sem prompts manuais por rota.
- **Riscos e mitigação:** explosão de hipóteses em aplicações muito ruidosas ou replays destrutivos; mitigar com deduplicação por template de rota/classe, limite por severidade (`medium+`) e bloqueio estrito de replay mutante sem salvaguarda.

---

## 5. Fase C: Encadeamento por Fronteira, Segunda Ordem e Race Condition Nativa

**Objetivo:** converter achados isolados Baixos/Médios em cadeias Críticas/Altas e desbloquear classes temporais/assíncronas invisíveis para loops sequenciais.

### 5.1 Componentes da Fase C

1. **`EscalationFrontier` gerenciada em código + Hunter pós-worker:**
   - Rompe o limite de 1 intent por worker sem perder previsibilidade de custo: primitivos descobertos (info leak de UUIDs internos, SSRF parcial, CORS permissivo, upload restrito, JWT fraco, open redirect) são registrados em estrutura própria.
   - Uma fronteira controlada em Go deduplica caminhos já tentados, ordena combinações por impacto potencial, controla orçamento de tentativas e aciona um hunter transversal após a varredura inicial dos endpoints.
2. **Canários de segunda ordem + `value_occurrences(val)` sobre FTS5:**
   - Workers injetam canários únicos e rastreáveis (Stored XSS, SSTI avaliado como `49` para `7*7`), enquanto o motor passivo no proxy vigia todas as respostas futuras (ignorando eco direto no mesmo request) para detectar disparo tardio em áreas administrativas, relatórios ou exportações.
   - Consulta determinística `value_occurrences(val)` sobre o índice FTS5 de tráfego permite que o hunter trace onde um segredo, token ou ID vazado em um endpoint volta a aparecer como entrada aceita em outro.
3. **Primitiva nativa de Race Condition (Single-Packet Attack):**
   - Modo dedicado no `traffic/replay.go` (isolado do pacer serializado `MaxPerHost: 1`, sujeito a escopo e teto rígido de concorrência por rajada) utilizando multiplexação HTTP/2 ou sincronização last-byte em HTTP/1.1.
   - Endpoints não-idempotentes observados no tráfego (cupom, transferência de saldo, resgate, convite, criação limitada por cota) passam a ser testáveis com rajada sub-milissegundo seguida de verificação automática de estado pós-rajada (divergência de saldo, duplicidade de criação ou violação de cota).

### 5.2 Escopo técnico, validação e riscos da Fase C
- **Pacotes impactados:** `traffic/replay.go`, `agent/` (tools `propose_escalation` / `value_occurrences` / `race_burst`), `server/` (fase pós-worker coordenada no `Engine` dentro do orçamento do Stop-Loss já existente), `db/`.
- **Critérios de sucesso:** reprodução automática de bugs TOCTOU e detecção de vulnerabilidades de segunda ordem e cadeias multi-hop sem loop infinito de tokens.
- **Riscos e mitigação:** custo elevado se encadeamento ficar aberto indefinidamente e impacto de carga em rajadas concorrentes; mitigar integrando os limites de orçamento e janela do `Stop-Loss` nativo e restringindo rajadas a pequeno número de conexões por endpoint único.

---

## 6. Sequenciamento, Dependências e Limitações Conhecidas

- **Ordem recomendada de implementação:** **Fase A -> Fase B -> Fase C**.
  - A **Fase A** deve vir primeiro porque `replaySafety`, quarentena `candidate` e os oráculos determinísticos formam a rede de segurança que impede que o aumento de sinais da **Fase B** e do encadeamento da **Fase C** multiplique falsos positivos ou queime relatórios inválidos.
- **Limitações externas:**
  - Provas OOB de SSRF/XXE/RCE cego contra alvos públicos na internet exigem um servidor/domínio callback acessível externamente; em alvos internos/localhost, um listener local do ArtexV2 atende nativamente, mas alvos remotos públicos demandarão endpoint OOB configurável.
  - Em programas de Bug Bounty com regras restritas contra testes de concorrência ou criação de dados em massa, `target_gate` e as guardas existentes continuam como barreira soberana antes de rajadas ou mutações.
