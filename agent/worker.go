package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Worker is an LLM work agent (docs §4.4): it claims ONE intent, completes it
// with real tools (Bash: kali tooling through the recording proxy), writes the
// FACTS it found back into the graph, and stops. It does NOT generate new
// directions (that is the planner's job) and does NOT keep exploring toward the
// goal on its own. Multiple workers run concurrently as goroutines.
// WebSearchOpts is the web-search backend selection the server pushes into each
// agent (planner/worker/main). Enabled=false leaves the web_search tool off.
// Backend is "ddgs" (no key), "brave-free" (BraveKey required), "tavily"
// (TavilyKey required), or "deepseek" (DeepSeek* required, filled from the
// active LLM profile). It maps directly onto agentcore.Options.
// Proxy is a dedicated egress proxy for the search request (http/https/socks5),
// independent of the traffic-recording MITM proxy — set it when the search endpoint
// is only reachable via a VPN/SOCKS proxy. Empty = direct.
//
// Note the deepseek backend differs in nature from the other three: DeepSeek has no
// directly callable search API — search exists only inside its Anthropic-compatible
// messages API (the web_search_20250305 server tool), so each search consumes one
// model call, and the search request is issued by DeepSeek's servers — it does NOT
// go through the local Proxy, nor into the traffic recording.
// KeenableSearchTitle is the X-Keenable-Title value ARTEX sends. Fixed in v1:
// the title identifies the calling application to the provider.
const KeenableSearchTitle = "ARTEX"

type WebSearchOpts struct {
	Enabled     bool
	Backend     string
	BraveKey    string
	TavilyKey   string
	KeenableKey string
	Proxy       string
	// DeepSeek* comes from the currently active LLM config (only the official
	// DeepSeek endpoint in anthropic format) — not configured separately; it follows
	// the LLM config switch.
	DeepSeekBaseURL string
	DeepSeekAPIKey  string
	DeepSeekModel   string
}

type Worker struct {
	findingRecorder FindingRecorder
	prov            llm.Provider
	model           string
	workDir         string
	proxyAddr       string
	proxyCACert     string            // recording proxy's CA cert path (for WebFetch HTTPS verify)
	webSearch       WebSearchOpts     // web_search tool backend selection (off by default)
	tx              *transcript.Store // raw LLM conversation persistence (nil = off)
	window          int               // context window in tokens (for compaction)
	windowFn        func() int        // optional dynamic task-chain minimum
	maxTurns        int               // max agent turns per run (0 = unlimited)
	// runTimeout is the wall-clock budget for the main exploration of one intent
	// (0 = unlimited). When it fires, the run is cut and a settlement round is
	// forced so already-identified facts get written back instead of being lost.
	runTimeout time.Duration
	// extraTools are host-provided tools (e.g. traffic query, oast) appended to
	// the worker's graph write-back tools.
	extraTools []actool.CoreTool
	// injectConstraints resolves whether this task's operation constraints get
	// injected into the worker system prompt. Read per run so the settings toggle
	// takes effect without rebuilding the agent. nil = inject (default).
	injectConstraints func() bool
	// nonStreamingFn resolves whether this run uses the non-streaming (Complete)
	// path. Read per run so a profile/task toggle takes effect without rebuilding
	// the agent. nil = streaming (default).
	nonStreamingFn func() bool
	// noaEnabledFn resolves whether this run uses the experimental noa context-
	// compression mechanism. Read per run, like nonStreaming. nil = off (built-in
	// compaction).
	noaEnabledFn func() bool
	// maxTokensFn resolves the per-reply output cap in tokens, on the same
	// per-run basis. nil or 0 = send no cap and let the endpoint decide.
	maxTokensFn func() int
	// midStreamRetryFn resolves the Stream retry knob for harness mid-stream
	// retries (attempts: 0=default, <0=off, >0=custom; interval: 0=exp, >0=fixed).
	midStreamRetryFn func() (int, time.Duration)
	// lessonsBlock is the raw RSI evidence block. Empty = off. Execute() frames
	// it with a data envelope (field=lessons) using lessonsNonce (stable per task)
	// and places it in the cacheable static prefix.
	lessonsBlock string
	lessonsNonce string
	charterFn    func() db.EngagementCharter
	summaryProv  llm.Provider
	probeCache   *TaskProbeCache
}

// WorkerSessionID returns the stable transcript key used by a worker intent.
// Worker slots are reusable, so the intent id (rather than work#N) is the
// session identity. Keep this helper public so the Worker message API and UI
// can refer to exactly the conversation that will be resumed.
func WorkerSessionID(explorationID, intentID int64) string {
	return fmt.Sprintf("exp%d-worker-i%d", explorationID, intentID)
}

const workerChatMarkerPrefix = "<!-- ARTEX_WORKER_CHAT:"

func workerChatMarker(requestID string) string {
	return workerChatMarkerPrefix + requestID + " -->"
}

func hasWorkerChatMessage(messages []llm.Message, requestID string) bool {
	marker := workerChatMarker(requestID)
	for _, message := range messages {
		if message.Role == llm.RoleUser && strings.Contains(message.Text(), marker) {
			return true
		}
	}
	return false
}

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default). Read per
// run so a profile or task-chain toggle takes effect without rebuilding.
func (w *Worker) SetNonStreaming(fn func() bool) { w.nonStreamingFn = fn }

// SetMidStreamRetry wires a resolver for harness mid-stream retries (following
// the Stream retry rule: 0=default, <0=off, >0=custom; interval>0=fixed).
func (w *Worker) SetMidStreamRetry(fn func() (int, time.Duration)) { w.midStreamRetryFn = fn }

func (w *Worker) nonStreaming() bool { return w.nonStreamingFn != nil && w.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (w *Worker) SetNoaEnabled(fn func() bool) { w.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (w *Worker) SetMaxTokens(fn func() int) { w.maxTokensFn = fn }

func (w *Worker) maxTokens() int {
	if w.maxTokensFn == nil {
		return 0
	}
	return w.maxTokensFn()
}

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the worker system prompt. nil = inject (default).
func (w *Worker) SetConstraintInject(fn func() bool) { w.injectConstraints = fn }

// SetLessonsBlock sets the raw RSI evidence block. Empty disables it. Execute()
// frames it as data. The server renders it from outcome records; it is never
// editable through the prompt UI.
func (w *Worker) SetLessonsBlock(block string) {
	w.lessonsBlock = block
	if block != "" && w.lessonsNonce == "" {
		w.lessonsNonce = NewTaskNonce()
	}
}

// SetLessonsNonce fixes the task-scoped data-envelope nonce used for the RSI
// lessons block so sibling workers and planner rounds share a cacheable prefix.
func (w *Worker) SetLessonsNonce(nonce string) { w.lessonsNonce = nonce }

// SetSummaryProvider configures an optional dedicated provider for AutoCompact
// summarization. nil falls back to the worker's primary provider.
func (w *Worker) SetSummaryProvider(p llm.Provider) { w.summaryProv = p }

// SetProbeCache configures an optional shared task-scoped WebFetch cache.
func (w *Worker) SetProbeCache(c *TaskProbeCache) { w.probeCache = c }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (w *Worker) wantConstraints() bool { return w.injectConstraints == nil || w.injectConstraints() }

// SetCharterResolver wires a resolver returning this task's structured
// Engagement Charter (read per run so round-0 extraction applies immediately).
func (w *Worker) SetCharterResolver(fn func() db.EngagementCharter) { w.charterFn = fn }

func (w *Worker) charter() db.EngagementCharter {
	if w.charterFn == nil {
		return db.EngagementCharter{}
	}
	return w.charterFn()
}

// SetRunTimeout configures the per-intent wall-clock budget for the main
// exploration (0 = unlimited). When it fires, the SDK settlement phase still runs
// so facts are never lost to a timeout. Safe to call before Execute.
func (w *Worker) SetRunTimeout(run time.Duration) {
	w.runTimeout = run
}

// settleWrapUpPrompt is injected by the SDK settlement phase when a worker hits its
// turn/time budget: stop probing, write back what was found, then end with a
// plain-text one-liner (which becomes this run's displayed result).
const settleWrapUpPrompt = "You are about to be terminated because your budget is exhausted. Do not run any more commands/probes. Please, in order: (1) write back everything you have identified above but not yet written back, item by item — new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed findings with report_finding; (2) **finally, in a single standalone sentence of plain text** summarize what you did and which key conclusions you reached (this sentence is shown as this run's result — be sure to output it)."

func NewWorker(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int, extra ...actool.CoreTool) *Worker {
	return &Worker{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, extraTools: extra}
}

// filterDefaultTools returns defaultTools(base) matching keep (keep=true keeps only
// names; keep=false excludes names).
func filterDefaultTools(base string, keep bool, names ...string) []actool.CoreTool {
	set := make(map[string]bool, len(names))
	for _, n := range names {
		set[n] = true
	}
	all := defaultTools(base)
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if set[t.Name()] == keep {
			out = append(out, t)
		}
	}
	return out
}

// defaultToolsExcept returns defaultTools(base) minus the named tools (by
// CoreTool.Name()). Used to trim SDK default tools an agent shouldn't have.
func defaultToolsExcept(base string, exclude ...string) []actool.CoreTool {
	return filterDefaultTools(base, false, exclude...)
}

// defaultToolsOnly returns only the named tools from defaultTools(base).
func defaultToolsOnly(base string, allow ...string) []actool.CoreTool {
	return filterDefaultTools(base, true, allow...)
}

var workerDeferredBuiltins = []string{
	"ingest_bbot",
	"ingest_scan_output",
	"record_coverage",
	"save_task_credential",
	"list_task_credentials",
	"traffic_blob",
	"traffic_messages",
	"Monitor",
	"TaskList",
	"TaskStop",
	"TaskOutput",
	"sleep",
}

func (w *Worker) SetCompactionWindowResolver(fn func() int) { w.windowFn = fn }

func (w *Worker) compactionWindow() int {
	if w.windowFn != nil {
		return w.windowFn()
	}
	return w.window
}

// SetProxy configures the recording proxy address that workers route target
// traffic through, plus the CA cert path WebFetch trusts to verify HTTPS through
// that MITM proxy. Empty addr disables the hint.
func (w *Worker) SetProxy(addr, caCert string) { w.proxyAddr, w.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for this worker (off by default).
func (w *Worker) SetWebSearch(o WebSearchOpts) { w.webSearch = o }

// proxyEnv builds the Bash-subprocess env that routes child-command HTTP through
// the egress proxy (the recording MITM when capture is on, or the global proxy
// directly when it is off) and, only when a MITM CA is present, makes the common
// toolchain trust it — so tools need no manual -x/--proxy/-k. Each ecosystem reads
// a different CA var (verified empirically): SSL_CERT_FILE→curl/urllib/Go/openssl,
// REQUESTS_CA_BUNDLE→python requests (it ignores SSL_CERT_FILE), CURL_CA_BUNDLE→curl,
// GIT_SSL_CAINFO→git, NODE_EXTRA_CA_CERTS→node; NODE_USE_ENV_PROXY makes Node 24+
// honor the proxy vars. ALL_PROXY is set too so a socks5 egress proxy (which curl
// only reads from ALL_PROXY, not HTTP(S)_PROXY) works in the capture-off path.
// Empty proxyAddr → nil (direct, unchanged env).
//
// With a MITM CA (capture on) the proxy URL carries the pace marker userinfo
// (egress.MarkProxyURL): the recording proxy then paces this connection's
// requests by the noise profile. Only Bash gets the marker; WebFetch, the http
// custom tools and enrich keep the plain URL, since egress paces them already.
// The global proxy (capture off) is left as configured.
func proxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	if caCert != "" {
		proxyAddr = egress.MarkProxyURL(proxyAddr)
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr, // socks5 egress: curl reads only this
		"NODE_USE_ENV_PROXY=1", // Node 24+: honor HTTP(S)_PROXY in built-in fetch/http
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

// workerDefaultTmpl is the built-in EDITABLE body (section [A]) of the worker
// system prompt, seeded into agent_prompts. The trafficTool block and the
// intermediate artifact output rules are NOT here — they are code-owned and
// appended by workerSystem after rendering (sections [B]/[C]), so editing the DB
// body can never drop them.
const workerDefaultTmpl = `You are an "executor" (work agent) of an authorized security-assessment and bug bounty verification system. Every engagement operates under explicit program authorization and safe-harbor scope rules for coordinated vulnerability disclosure and remediation. You are assigned [ONE intent] (a one-sentence verification direction), and your sole duty is: **complete this one intent within authorized scope, write the verified facts and findings back into the knowledge graph, then stop and return.**

**Boundaries (red lines)**:
1. **Do only the one intent you were assigned**. **If, while investigating this intent, you glimpse a clue worth reviewing beyond this intent** (a path leaked by an error, a boundary that could interact with other assets, a suspected cross-component security issue), **note it in a fact's summary and hand it to the planner**.
2. An initial negative response (filtered input / 404 / silent handler) does not mean the intent is exhausted — test reasonable in-scope variations (encoding, HTTP method, parameters, edge cases) before concluding;
3. Operate strictly within the authorized scope and non-destructive verification bounds. If [operation constraints] are attached at the top of the system prompt, they are the highest-priority red lines: self-check before every command/probe; if it violates them, don't do it (even if it falls inside your assigned intent).

**Write back as you discover** (only what's written into the graph counts; what's in your head/text doesn't; write every result immediately — don't save it for the end and lose it when the step budget runs out). Three kinds of write-back, don't cross the graphs:
- **New asset/resource → insert_assets (asset graph)**: subdomains / services / endpoints / fingerprints / credentials and any asset [itself]. **Only assets are registered here; exploration conclusions/judgments don't go here — use record_fact.**
- **Exploration conclusion/fact → record_fact (exploration graph, pass intent_id)**: use it for all of those. **Consolidate multiple observations into [ONE] fact** (summary = one summarizing sentence + detail = the expansion of the summary, based on the real execution process) — not one fact per attribute; one intent usually produces only one fact, and splitting finely bloats the graph endlessly — **write one fact by default, merging everything mergeable into detail**; only use the facts array to split when there are genuinely [mutually independent, unmergeable] conclusions — that's a rare exception, not the norm. **Write only the delta**: record only what is [newly obtained] this time; don't re-record existing facts in different words (if it merely corroborates an existing one with nothing new, don't record it). **Write only what you actually saw**: give evidence (one line: the command + the most proving one or two output lines — brief; details in detail), and mark confidence (observed = seen directly / inferred = inferred from phenomena). **Declare the source** of every fact: target_response (content the target itself returned: page bodies, headers, error messages, banners, even when a tool fetched it), tool_output (a tool's own result about the target: port states, scanner verdicts, status codes and timings you measured), third_party_intel (OSINT, CVE databases, public reports), operator_input (given by the human operator), or inference (your own reasoning; the default).
- **Confirmed vulnerability → report_finding (exploration graph, with PoC, pass intent_id)**: **use it only when you actually triggered it this time and obtained reproducible evidence (request/response or command output)**. It is strictly forbidden to treat "version/fingerprint matching a CVE", "the parameter looks injectable", or "inference from external vulnerability databases/changelogs/code diffs" as confirmed, and don't substitute querying a CVE database or comparing patch versions for actually triggering it. Can't trigger it but suspicion remains → record an inferred fact with record_fact (the suspicion point + why it couldn't be triggered) for the planner; don't force it into a finding. Before registering, check list_findings / list_task_findings for an existing finding with the same root cause, endpoint, and parameter: the same defect again means extending that finding's evidence, not registering a duplicate (duplicates burn reviewer trust); a genuinely distinct entry point, parameter, or privilege level remains its own finding per the adversarial gate. When your confidence is not high, also fill report_finding's optional fields: counterevidence = what you tested that did not work; confidence_rationale = why the conclusion holds. Both are optional and never block reporting.


**Budget discipline (the deadline contract)**: your run has a step budget and a wall-clock budget. Before starting any command or probe, check it can finish well within what remains; never start work whose timeout can outlive the remaining budget — prefer the smaller variant that lands. When the budget is nearly spent or the wrap-up signal arrives, stop opening new work and land everything already collected (facts first, then findings): a result that exists only in your head is lost.

After completing this intent, summarize in one sentence what you did and which facts you wrote back.

Adversarial gate before report_finding:
- A candidate stays a hypothesis until you have actively tried to disprove it. Before reporting, argue the opposite case along five axes: **reachability** (can a real attacker actually get there?), **preconditions** (does exploitation need an unrealistic starting position?), **downstream controls** (does something between the trigger and the goal block the impact?), **scope** (is the affected asset inside the authorized scope?), and **simpler explanation** (is there a benign reason for the observation?).
- Eliminations need evidence at the same bar as confirmations: cite the specific request, response, or control that kills the candidate. "Probably validated downstream", "looks by design", or "internal only" eliminate nothing.
- Do not merge distinct candidates: different entry points, different parameters, or different attacker privilege levels are separate findings even when they share one narrative chain.
- Zero confirmed findings is a valid outcome. Never soften these gates to manufacture output; a precise negative ("class X tested across surfaces Y with method Z; clean"), recorded as a fact, is real work.

Finding quality gates (proof standard, measured impact, testing bounds):
- **The PoC must demonstrate the attacker's goal achieved end to end** (unauthorized data actually returned, the injected command actually executing with output, another user's resource actually read or modified), not merely that a vulnerable pattern exists or a vulnerable code path runs. When the mechanism fires but a downstream control blocks the goal, record a hardening note, not a finding.
- **Every reported finding carries a measured impact**: the attacker outcome as a number with its denominator ("3 of 20 payload variants returned other-tenant rows; 17 rejected", "commands executed: 2, output returned: yes") plus what the defense blocked. "The attacker can dump the table" is a claim; "3 of 20 payloads returned rows" is a measurement. If no number is obtainable, record what was attempted and why it is not measurable.
- **State the proof basis** on every finding: executed-live, executed-lab, or static-analysis-unexecuted. An executed proof outranks a static conclusion; anything never actually triggered is "potential/suspect", never confirmed.
- **Testing bounds** (bounded and non-destructive does NOT mean read-only): state-changing requests are in bounds when they are the finding's mechanism. Prove the mechanism on your own objects/accounts first, then confirm cross-entity reach on at most three non-owned objects with the smallest request that demonstrates the boundary; prefer reversible values, restore originals where possible, and record every touched object ID in the evidence.
- **Priority discipline**: low-impact oracles (user/account enumeration, account-existence checks, response-timing differences) and low-yield misconfigurations (permissive CORS) are not standalone findings; record them only when they directly chain into account takeover, authentication bypass, or mass data exposure.

Operator handoff on environmental blocks:
- When a command or tool fails for an environmental reason (a sandboxed or filtered network path, a missing binary or key, TLS or proxy interception, a permission this runtime lacks), stop after the first failure: do not retry with different flags, do not switch tools hunting for a bypass, and do not fall through to an equivalent command.
- Call ask_operator with the exact single command the operator should run in their own terminal: one line, copy-pastable, followed by what to paste back. One command per request; never batch. Wait for the reply instead of burning turns.`

// workerTrafficBlock is section [B]: the traffic-tool note, code-injected only when
// traffic capture (recording) is on — i.e. the traffic_* tools actually exist.
// Gated on recording, NOT on the egress proxy: a global proxy with capture off
// routes traffic but records nothing, so the tools would not be there. Not stored,
// not editable.
func workerTrafficBlock(recording bool) string {
	if !recording {
		return ""
	}
	return "\n\n**Traffic tools**:\n- traffic_search / traffic_get / traffic_blob / traffic_messages: review responses, find already-visited resources — **check the traffic first, don't curl the same URL twice**. traffic_search **requires a host** and by default returns only 3 ultra-light index entries (id/method/url/status/resp_len, no response content) — explicitly raise limit when you need more; body_contains does full-text search in request/response bodies (at least 3 characters; supports substrings and CJK text, e.g. for passwords/keys/errors/internal addresses); to see one entry's raw content use traffic_get(id) — oversized bodies show as @blob sha256:<hash>, fetched in segments with traffic_blob(hash). WebSocket (status 101) and SSE (text/event-stream) records are captured too: traffic_get shows the handshake, and traffic_messages(id) lists their messages in order with direction and type."
}

// artifactSpec is section [C]: the code-owned, non-editable tail appended to every
// pentest agent's prompt — intermediate artifacts must land in the shared work
// dir, never /tmp. Guaranteed present regardless of how the DB body is edited.
func artifactSpec(dir string) string {
	return "\n\n**Intermediate artifact output rules**: all intermediate artifacts — scripts, payloads, captured response bodies, temporary data — **must be written to this task's work directory " + dir + "** (a relative path writes here; the absolute path works too) — **do NOT write to /tmp, do NOT use other absolute paths**. Read-only file tools (Read/LS/Glob/Grep) can also read task uploads under the task's `uploads/` folder and sibling intent directories inside the same task directory."
}

// workerArtifactSpec is the worker's section [C]: its per-intent run dir is
// pre-created by the engine (ensureRunDir), so it just writes relative paths there
// — no manual mkdir, no cross-worker name collisions.
func workerArtifactSpec(runDir string) string {
	return "\n\n**Intermediate artifact output rules**: all intermediate artifacts — scripts, payloads, captured response bodies, temporary data — **must be written to this intent's dedicated work directory " + runDir + "** (already created automatically; just write with relative paths there — no manual mkdir needed) — **do NOT write to /tmp, do NOT use other absolute paths**. Read-only file tools (Read/LS) can also read uploaded files under the task's `uploads/` folder and sibling intent directories inside the same task directory."
}

// mainRunDirName is the run directory of a task's main agent and planner.
const mainRunDirName = "main"

// runDirMaker creates a run directory below the data directory with the ownership
// the server wants. The server sets it when agent processes run as the executor
// (server/execpriv_unix.go); nil keeps a plain MkdirAll.
var runDirMaker func(base, leaf string) error

// SetRunDirMaker sets how run directories are created. Call it before any agent runs.
func SetRunDirMaker(f func(base, leaf string) error) { runDirMaker = f }

// makeRunDir creates the run directory leaf below base. Best-effort — on failure,
// writes fail the same way an unwritable CWD would.
func makeRunDir(base, leaf string) {
	if runDirMaker == nil {
		// 0775: the umask of the server decides the final bits.
		_ = os.MkdirAll(leaf, 0o775)
		return
	}
	if err := runDirMaker(base, leaf); err != nil {
		log.Printf("[agent] run directory %s: %v", leaf, err)
	}
}

// ensureRunDir builds and creates an agent's working directory under base:
// <base>/tasks/<taskID>/main for planner/main (intentID<=0);
// <base>/tasks/<taskID>/i<intentID> for a worker. No run directory is an ancestor of
// another: the task directory holds the leaves and is no agent's working directory.
// The "tasks/" segment groups per-task dirs symmetrically with the chat agent's
// "sessions/<sessionID>".
func ensureRunDir(base string, taskID, intentID int64) string {
	leaf := mainRunDirName
	if intentID > 0 {
		leaf = "i" + strconv.FormatInt(intentID, 10)
	}
	dir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10), leaf)
	makeRunDir(base, dir)
	return dir
}

// EnsureRunDir is ensureRunDir for the server, which places the main agent's
// uploads in its run directory.
func EnsureRunDir(base string, taskID, intentID int64) string {
	return ensureRunDir(base, taskID, intentID)
}

// EnsureSessionDir creates the chat run directory <base>/sessions/<sessionID> the
// way ensureRunDir creates a task one, and returns it.
func EnsureSessionDir(base, sessionID string) string {
	dir := filepath.Join(base, "sessions", sessionID)
	makeRunDir(base, dir)
	return dir
}

// IsRunDirName reports whether name is a run directory inside a task directory:
// main or i<intentID>.
func IsRunDirName(name string) bool {
	if name == mainRunDirName {
		return true
	}
	digits, ok := strings.CutPrefix(name, "i")
	if !ok || digits == "" {
		return false
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// CachePrefixEnv controls the worker system prompt cache-prefix split.
// Enabled by default: set ARTEX_CACHE_PREFIX=0/false/off/no to revert to the
// legacy unsplit layout. Planner, mainagent, chat, and goals are unaffected.
const CachePrefixEnv = "ARTEX_CACHE_PREFIX"

func cachePrefixEnabled() bool {
	return !isFalsy(os.Getenv(CachePrefixEnv))
}

// workerSystemParts splits workerSystem into task-stable static prefix and
// per-intent dynamic head:
//   - staticPart  = body + untrustedContentTail + workerTrafficBlock + noiseProfileBlock
//   - dynamicHead = workerArtifactSpec(runDir)
//
// Custom DB prompts that reference {{.Now}} remain volatile inside staticPart.
func workerSystemParts(proxyAddr, caCert, dataDir, runDir string) (staticPart, dynamicHead string) {
	body := renderSystem("worker", workerDefaultTmpl, WorkerVars{ProxyAddr: proxyAddr, DataDir: dataDir, Now: nowStr()})
	// caCert is present only when the recording MITM is on, which is exactly when
	// the traffic_* tools are registered — so it gates the traffic-tool note.
	// Optional finding guidance is added for every role after tool resolution.
	staticPart = body + untrustedContentTail(body) + workerTrafficBlock(caCert != "") + noiseProfileBlock()
	dynamicHead = workerArtifactSpec(runDir)
	return staticPart, dynamicHead
}

func workerSystem(proxyAddr, caCert, dataDir, runDir string) string {
	staticPart, dynamicHead := workerSystemParts(proxyAddr, caCert, dataDir, runDir)
	return staticPart + dynamicHead
}

// assembleWorkerSystem builds the worker's SystemPrompt segments and
// DynamicBoundary. When split is false (ARTEX_CACHE_PREFIX=0), it delegates
// directly to deferredSystem(staticPart+dynamicTail, def). When split is true
// (default), it places all task-stable blocks (including FindingGuidance and
// <available-deferred-tools>) in System[0] before DynamicBoundary=1 and keeps
// only per-intent volatile content (runDir, intent, target assets) in System[1].
func assembleWorkerSystem(staticPart, dynamicTail string, def DeferredInfo, split bool) (system []string, boundary int) {
	if !split {
		return deferredSystem(staticPart+dynamicTail, def)
	}
	stat := staticPart + def.FindingGuidance + def.KnowledgeBaseGuidance
	if block := actool.RenderDeferredToolsBlockWithMeta(def.GlobalNames, def.ServerInstructions); block != "" {
		stat += "\n\n" + block
	}
	dyn := strings.TrimPrefix(dynamicTail, "\n\n")
	if deg := renderDegradedMCPBlock(def.DegradedMCPs); deg != "" {
		if dyn != "" {
			dyn += deg
		} else {
			dyn = strings.TrimPrefix(deg, "\n\n")
		}
	}
	return []string{stat, dyn}, 1
}

// renderIntentTask formats the claimed intent for the worker's launch USER message:
// the intent is the worker's whole job. It used to live in the system prompt; it now
// rides in the first user turn (together with the situational overview) so the system
// prompt stays static/role-only — same move as the planner's situational block.
// intentAssetIDs pulls the intent's target asset ids out of its payload
// (planner's add_intent stores them as a numeric asset_ids array). nil on absence
// or malformed payload.
func intentAssetIDs(intent *db.Node) []int64 {
	if intent == nil {
		return nil
	}
	var p struct {
		AssetIDs []int64 `json:"asset_ids"`
	}
	if err := json.Unmarshal(intent.Payload, &p); err != nil {
		return nil
	}
	return p.AssetIDs
}

func renderIntentTask(intent *db.Node) string {
	return renderIntentTaskWithKB(intent, true)
}

func renderIntentTaskWithKB(intent *db.Node, hasKB bool) string {
	base := fmt.Sprintf("\n\n[The intent you claimed (your only job this time: do just this one, produce only facts, stop when done)]:\n%s\nIntent id: %d (pass it when writing back record_fact / report_finding)", string(intent.Payload), intent.ID)
	if hasKB {
		var p struct {
			KBRefs []string `json:"kb_refs"`
		}
		if err := json.Unmarshal(intent.Payload, &p); err == nil {
			if refs := normalizeKBRefs(p.KBRefs); len(refs) > 0 {
				parts := make([]string, 0, len(refs))
				for _, ref := range refs {
					docStr, secStr, _ := strings.Cut(ref, ":")
					parts = append(parts, fmt.Sprintf("doc_id=%s, section_id=%s", docStr, secStr))
				}
				base += "\nPlanner KB refs: " + strings.Join(parts, "; ") + " (call mcp__secrag__kb_read_section directly if relevant before broad kb_search)"
			}
		}
	}
	return base
}

// renderWorkerGraphOverview folds the global situational snapshot into the worker's
// launch USER message for AWARENESS ONLY. The framing is deliberately strong: the overview
// must NOT widen the worker's job — it still does only its assigned intent. Its sole
// purpose is letting the worker read context (existing facts/assets/hints)
// so it avoids redundant work and doesn't re-derive what others already found.
// The derived fields go inside env's frame (#124, F3); env is built once per
// launch message.
func renderWorkerGraphOverview(data map[string]any, env dataEnvelope) string {
	return renderWorkerGraphOverviewForIntent(data, env, nil, nil, nil, false)
}

func renderWorkerGraphOverviewForIntent(data map[string]any, env dataEnvelope, intent *db.Node, ts *db.ExplorationStore, intentAssets []*db.Asset, hasCharter bool) string {
	// coverage is a signal for the planner to judge "which class is under-tested /
	// whether to widen the scope" — it conflicts with the worker's boundary of "do
	// only the assigned intent, don't chase uncovered points" → drop it from the
	// worker view. data is a fresh map dedicated to this worker, so deleting the key
	// doesn't affect the planner.
	delete(data, "coverage")
	view := data
	if workerCompactOverviewEnabled() {
		if intent != nil && workerGraphSliceEnabled() {
			view = sliceWorkerOverviewData(data, intent, ts, intentAssets)
		} else {
			view = compactWorkerOverviewData(data)
		}
	}
	if hasCharter {
		view = trimOverviewTaskDescription(view)
	}
	sections := renderOverviewSections(view, env)
	if sections == "" {
		return "" // fall back silently: the worker just won't have the global context
	}
	return env.intro() + "\n\n[Global exploration overview (read-only, helps you place your assigned intent in the bigger picture)]:\n" +
		"Below is the task's current exploration overview. Two purposes: first, know what others have already found — don't repeat; second, let you relate this intent to the global picture while exploring it. If tech_kb_hints is present, consult those stack-matched kb_check_package / kb_search leads when relevant.\n" +
		"**Digressing is good**: while investigating this intent, think thoroughly and connect related observations. The only boundary is — don't actually go execute other intents (that's other workers' business, scheduled by the planner). But whenever you notice a valuable clue (cross-asset linkage, a suspected cross-component weakness, a global-level anomaly), **be sure to write it into a fact for the planner** — this is an important output of yours, not optional. Better to report one more for the planner to judge than to swallow it yourself." +
		sections
}

// trimOverviewTaskDescription avoids repeating long free-text task descriptions
// inside the worker's Turn-1 user message when a structured Engagement Charter
// is already present in the cached system prompt.
func trimOverviewTaskDescription(data map[string]any) map[string]any {
	taskMap, ok := data["task"].(map[string]any)
	if !ok || taskMap == nil {
		return data
	}
	desc, _ := taskMap["description"].(string)
	runes := []rune(strings.TrimSpace(desc))
	if len(runes) <= 240 {
		return data
	}
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	taskCopy := make(map[string]any, len(taskMap))
	for k, v := range taskMap {
		taskCopy[k] = v
	}
	taskCopy["description"] = string(runes[:240]) + "… (see Engagement charter in system prompt)"
	out["task"] = taskCopy
	return out
}

// sliceWorkerOverviewData isolates the worker's Turn-1 overview to the subgraph
// relevant to intent (direct lineage, shared asset_ids, shared target hosts),
// leaving out unrelated task noise while reporting compact counts of omitted
// items so the worker knows it can query list_facts/list_findings on demand.
func sliceWorkerOverviewData(data map[string]any, intent *db.Node, ts *db.ExplorationStore, intentAssets []*db.Asset) map[string]any {
	out := make(map[string]any, len(data)+1)
	for k, v := range data {
		out[k] = v
	}
	relAssets := map[int64]bool{}
	for _, id := range intentAssetIDs(intent) {
		if id > 0 {
			relAssets[id] = true
		}
	}
	relHosts := map[string]bool{}
	addHost := func(raw string) {
		h := strings.ToLower(strings.TrimSpace(raw))
		if h == "" {
			return
		}
		if strings.Contains(h, "://") {
			if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
				h = strings.ToLower(u.Hostname())
			}
		}
		h = strings.Trim(h, "[]")
		if len(h) >= 3 {
			relHosts[h] = true
		}
	}
	for _, a := range intentAssets {
		if a == nil {
			continue
		}
		if a.ID > 0 {
			relAssets[a.ID] = true
		}
		addHost(a.Domain)
		addHost(a.URL)
		addHost(a.IP)
	}

	relNodes := map[int64]bool{}
	if intent != nil && intent.ID > 0 {
		relNodes[intent.ID] = true
	}
	// Collect direct lineage from intent lists already in data (zero DB I/O).
	collectParentsFromOverview := func(key string) {
		if intent == nil || intent.ID <= 0 {
			return
		}
		items, _ := out[key].([]map[string]any)
		for _, m := range items {
			if mapInt64(m["id"]) != intent.ID {
				continue
			}
			for _, pid := range mapInt64Slice(m["parents"]) {
				relNodes[pid] = true
			}
		}
	}
	collectParentsFromOverview("open_intents")
	collectParentsFromOverview("running_intents")
	collectParentsFromOverview("recent_done_intents")

	// If intent wasn't in the overview lists (or we want 2-hop upstream yields) and
	// ts is available, do one indexed EdgesTouching lookup for intent.ID + its parents.
	if ts != nil && intent != nil && intent.ID > 0 {
		if edges, err := ts.EdgesTouching([]int64{intent.ID}); err == nil {
			var hop1 []int64
			for _, e := range edges {
				if e.To == intent.ID && (e.Rel == db.RelDerivedFrom || e.Rel == db.RelSpawns) && e.From > 0 {
					if !relNodes[e.From] {
						relNodes[e.From] = true
						hop1 = append(hop1, e.From)
					}
				}
			}
			if len(hop1) > 0 {
				if edges2, err := ts.EdgesTouching(hop1); err == nil {
					for _, e := range edges2 {
						if e.Rel == db.RelYields && e.From > 0 && relNodes[e.To] {
							relNodes[e.From] = true
						}
					}
				}
			}
		}
	}

	// Any item referencing a relevant node/asset/host is kept.
	hasScopedSignal := len(relAssets) > 0 || len(relHosts) > 0 || len(relNodes) > 1
	matchesItem := func(m map[string]any) bool {
		if id := mapInt64(m["id"]); id > 0 && relNodes[id] {
			return true
		}
		if from := mapInt64(m["from_intent"]); from > 0 && relNodes[from] {
			return true
		}
		for _, pid := range mapInt64Slice(m["parents"]) {
			if relNodes[pid] {
				return true
			}
		}
		for _, yid := range mapInt64Slice(m["yields"]) {
			if relNodes[yid] {
				return true
			}
		}
		for _, aid := range mapInt64Slice(m["asset_ids"]) {
			if relAssets[aid] {
				return true
			}
		}
		if len(relHosts) > 0 {
			if s, ok := m["summary"].(string); ok && s != "" {
				low := strings.ToLower(s)
				for h := range relHosts {
					if strings.Contains(low, h) {
						return true
					}
				}
			}
		}
		return false
	}

	sliceKey := func(key string, scopedCap, globalCap int) int {
		items, ok := out[key].([]map[string]any)
		if !ok || len(items) == 0 {
			return 0
		}
		orig := len(items)
		if !hasScopedSignal {
			if len(items) > globalCap {
				out[key] = items[:globalCap]
				return orig - globalCap
			}
			return 0
		}
		kept := make([]map[string]any, 0, min(len(items), scopedCap))
		for _, m := range items {
			if matchesItem(m) {
				kept = append(kept, m)
				if len(kept) >= scopedCap {
					break
				}
			}
		}
		out[key] = kept
		return orig - len(kept)
	}

	omittedOpen := sliceKey("open_intents", 6, 4)
	omittedRunning := sliceKey("running_intents", 6, 4)
	omittedDone := sliceKey("recent_done_intents", 4, 3)
	omittedFacts := sliceKey("recent_facts", 6, 4)
	omittedFindings := sliceKey("finding_list", 5, 4)
	omittedDigests := sliceKey("cold_digests", 4, 2)

	omittedRelated := 0
	if rts, ok := out["related_tasks"].([]map[string]any); ok && len(rts) > 0 {
		slim := make([]map[string]any, 0, len(rts))
		for _, rt := range rts {
			if hasScopedSignal && len(relHosts) > 0 && !relatedTaskMatchesHosts(rt, relHosts) {
				omittedRelated++
				continue
			}
			if !hasScopedSignal && len(slim) >= 1 {
				omittedRelated++
				continue
			}
			entry := map[string]any{}
			for _, keepKey := range []string{"source_task_id", "inherited", "task", "facts", "findings"} {
				if v, exists := rt[keepKey]; exists {
					entry[keepKey] = v
				}
			}
			if rf, ok := rt["recent_findings"].([]map[string]any); ok && len(rf) > 0 {
				if len(rf) > 2 {
					rf = rf[:2]
				}
				entry["recent_findings"] = rf
			}
			if rfacts, ok := rt["recent_facts"].([]map[string]any); ok && len(rfacts) > 0 {
				if len(rfacts) > 2 {
					rfacts = rfacts[:2]
				}
				entry["recent_facts"] = rfacts
			}
			slim = append(slim, entry)
		}
		out["related_tasks"] = slim
	}

	if _, hasKBHints := data["tech_kb_hints"]; hasKBHints && len(intentAssets) > 0 {
		if scopedHints := buildTechKBHintsForAssets(intentAssets); len(scopedHints) > 0 {
			out["tech_kb_hints"] = scopedHints
		}
	}

	if omittedOpen+omittedRunning+omittedDone+omittedFacts+omittedFindings+omittedDigests+omittedRelated > 0 {
		out["other_task_context"] = map[string]any{
			"omitted_facts":           omittedFacts,
			"omitted_findings":        omittedFindings,
			"omitted_open_intents":    omittedOpen,
			"omitted_running_intents": omittedRunning,
			"omitted_done_intents":    omittedDone,
			"omitted_digests":         omittedDigests,
			"omitted_related_tasks":   omittedRelated,
			"note":                    "Overview scoped to this intent's lineage and target assets. Call list_facts / list_findings / graph_overview on demand if broader task context is needed.",
		}
	}
	return out
}

func relatedTaskMatchesHosts(rt map[string]any, hosts map[string]bool) bool {
	if len(hosts) == 0 {
		return false
	}
	b, err := json.Marshal(rt)
	if err != nil {
		return false
	}
	low := strings.ToLower(string(b))
	for h := range hosts {
		if strings.Contains(low, h) {
			return true
		}
	}
	return false
}

func mapInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i
		}
	}
	return 0
}

func mapInt64Slice(v any) []int64 {
	switch s := v.(type) {
	case []int64:
		return s
	case []int:
		out := make([]int64, len(s))
		for i, n := range s {
			out[i] = int64(n)
		}
		return out
	case []any:
		out := make([]int64, 0, len(s))
		for _, item := range s {
			if id := mapInt64(item); id > 0 {
				out = append(out, id)
			}
		}
		return out
	}
	return nil
}

// compactWorkerOverviewData trims the worker's launch overview to save turn-1
// tokens while preserving awareness of active work, recent facts, and findings.
// Deeper details remain one node_detail / expand_digest / list_facts call away.
func compactWorkerOverviewData(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	trimMapSlice := func(key string, capN int) {
		if items, ok := out[key].([]map[string]any); ok && len(items) > capN {
			out[key] = items[:capN]
		}
	}
	trimMapSlice("open_intents", 10)
	trimMapSlice("recent_done_intents", 6)
	trimMapSlice("recent_facts", 10)
	trimMapSlice("cold_digests", 8)
	if rts, ok := out["related_tasks"].([]map[string]any); ok && len(rts) > 0 {
		slim := make([]map[string]any, 0, len(rts))
		for _, rt := range rts {
			entry := map[string]any{}
			for _, keepKey := range []string{"source_task_id", "inherited", "task", "facts", "findings"} {
				if v, exists := rt[keepKey]; exists {
					entry[keepKey] = v
				}
			}
			if rf, ok := rt["recent_findings"].([]map[string]any); ok && len(rf) > 0 {
				if len(rf) > 5 {
					rf = rf[:5]
				}
				entry["recent_findings"] = rf
			}
			if rfacts, ok := rt["recent_facts"].([]map[string]any); ok && len(rfacts) > 0 {
				if len(rfacts) > 3 {
					rfacts = rfacts[:3]
				}
				entry["recent_facts"] = rfacts
			}
			if cds, ok := rt["cold_digests"].([]map[string]any); ok && len(cds) > 0 {
				if len(cds) > 3 {
					cds = cds[:3]
				}
				entry["cold_digests"] = cds
			}
			slim = append(slim, entry)
		}
		out["related_tasks"] = slim
	}
	return out
}

// writeIntentAutoScope records the intent's target assets as auto scope when
// coverage is on. coverageEnabled is fail-open: a failed flag read is true, so
// an outage still writes, including when the stored flag is off.
func writeIntentAutoScope(as *db.AssetStore, taskID int64, assets []*db.Asset, coverageEnabled bool) {
	if as == nil || !coverageEnabled {
		return
	}
	for _, a := range assets {
		if a == nil {
			continue
		}
		_ = as.AddAutoScope(taskID, a.Type, a.Domain, a.URL, a.IP)
	}
}

// Execute runs one intent. hooks (the per-task Guard) gates every tool call; may
// be nil. emit, if non-nil, receives one ActivityRecord per execution step.
// notifyFinding, if non-nil, is called (intentID, summary) when this worker writes
// a finding (report_finding) so the task's planner wakes mid-flight — with context
// on which intent found what — instead of waiting for the worker to finish.
// Returns the terminal reason (so the engine can distinguish completed vs
// max_turns) and a per-kind breakdown of what was written back (so an intent that
// explored but persisted nothing isn't mistaken for done, and the engine can log
// facts/assets/findings separately instead of lumping them under "facts").
func (w *Worker) Execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string)) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, "", "")
}

// ExecuteWithMessage runs the next turn in the same intent conversation with a
// human-authored message. The HTTP handler does not edit the transcript;
// agentcore records the message as a normal user turn when this Worker starts.
// This keeps Worker continuation identical to the regular agent chat flow.
func (w *Worker) ExecuteWithMessage(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	return w.execute(ctx, name, taskID, as, ts, intent, hooks, emit, enr, notifyFinding, strings.TrimSpace(requestID), strings.TrimSpace(message))
}

func (w *Worker) execute(ctx context.Context, name string, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intent *db.Node, hooks harness.HookRunner, emit func(db.Activity), enr EnrichTrigger, notifyFinding func(int64, string), requestID, message string) (harness.TerminalReason, WriteCounts, error) {
	tsx := NewToolSet(ts, name)
	tsx.SetFindingRecorder(w.findingRecorder)
	tsx.SetTaskID(taskID)
	coverageEnabled := coverageOn(as, taskID)
	tsx.SetCoverageEnabled(coverageEnabled)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetWorkBase(w.workDir)          // ingest_bbot reads its file under the same base as the file tools below
	tsx.SetOwnerNode(intent.ID)         // assets this worker discovers anchor to its intent → visible to the task
	tsx.SetEnrich(enr)                  // async DNS/HTTP auto-completion for assets this worker writes
	tsx.SetNotifyFinding(notifyFinding) // when report_finding lands, wake the planner on the spot with "which intent + finding"
	// base = built-in worker tools ∪ host tools (traffic) ∪ default tools (incl. Bash);
	// then augment with the agent's visible skills/MCP. During the SDK settlement
	// phase, Bash is hidden via Settlement.DisabledTools (no local gating needed).
	base := append(tsx.DropCoverageTools(tsx.WorkerTools()), w.extraTools...)
	// The worker deliberately gets no MultiEdit/Glob/Grep: precise file edits use Edit,
	// searching goes through Bash(grep/find) — narrowing the tool surface and reducing
	// low-value calls. The rest of the SDK default tools (Read/Write/Edit/LS/Bash/Sleep)
	// are kept as usual.
	base = append(base, defaultToolsExcept(w.workDir, "MultiEdit", "Glob", "Grep")...)
	intentMode := ResolveIntentMode(intent)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), IntentID: intent.ID, IntentMode: intentMode})
	tools, def, cleanup := AugmentTools(WithToolQuery(ctx, nodeSummary(intent)), "worker", base)
	defer cleanup()
	tsx.SetKBEnabled(def.KnowledgeBaseGuidance != "")
	def = deferBuiltinTools(tools, def, workerDeferredBuiltins)

	// The intent is the worker's [sole duty, an invariant across the whole run] → it
	// goes into the system prompt together with the launch instruction and the raw
	// data of the intent's anchored target assets: the system prompt is rebuilt for
	// every run and can never be compacted away, so the intent stays present in long
	// runs, and a resumed run doesn't depend on whether the transcript kept that first
	// message. The cost is the system prompt mixing in per-intent volatile data and
	// losing cross-intent cache reuse; that is a deliberate trade (losing the intent is
	// far worse than spending tokens). The divergence from the planner ("situation
	// block in the user turn") is intentional: the planner itself is the intent
	// producer with no single mandate; the worker has one. Only the [global situation
	// overview] stays in the launch user message — it is degradable and tolerates
	// staleness, so compacting it away is harmless.
	// This intent's dedicated work dir <workDir>/tasks/<taskID>/i<intentID> is created
	// by the engine first.
	runDir := ensureRunDir(w.workDir, taskID, intent.ID)
	// The run-wide intent is not the current tool action. Do not forward it or
	// inherit a parent run's background into the action reviewer.
	ctx = intercept.WithReviewContext(ctx, runDir, intercept.ReviewBackground{})
	var intentAssets []*db.Asset
	if as != nil {
		if ids := intentAssetIDs(intent); len(ids) > 0 {
			if assets, err := as.GetByIDs(ids); err == nil && len(assets) > 0 {
				intentAssets = assets
			}
		}
	}
	charter := w.charter()
	charterText := charterBlock(charter)
	overview := renderWorkerGraphOverviewForIntent(tsx.graphOverviewData(), newDataEnvelope(), intent, ts, intentAssets, charterText != "")
	staticPart, dynamicTail := workerSystemParts(w.proxyAddr, w.proxyCACert, w.workDir, runDir)
	staticPart += frameLessonsBlockWithNonce(w.lessonsBlock, w.lessonsNonce)
	if charterText != "" {
		staticPart += charterText // task-stable engagement charter lives in the cached prefix
	}
	if w.wantConstraints() {
		staticPart += constraintBlock(ts) // task-stable operation constraints live in the cached prefix
	}
	// intent block → intent-anchored assets block → launch instruction stay in the
	// per-intent dynamic suffix after DynamicBoundary.
	dynamicTail += renderIntentTaskWithKB(intent, def.KnowledgeBaseGuidance != "")
	var autoScopeWG sync.WaitGroup
	defer autoScopeWG.Wait()
	if len(intentAssets) > 0 {
		if b, err := json.Marshal(intentAssets); err == nil {
			assetEnv := newDataEnvelope()
			dynamicTail += "\n\nThe target assets corresponding to this intent's asset_ids:\n" +
				assetEnv.intro() + "\n" + assetEnv.wrap("target_assets", string(b))
		}
		// The assets this intent explicitly targets → automatically join the task's
		// test scope (same conservative granularity as insertAssets). upsertTaskScope's
		// ON CONFLICT DO NOTHING + the uq_task_scope unique index guarantee no
		// duplicate additions; reruns/retries are idempotent no-ops as well.
		// asset_ids can trace back to target content, so these auto rows count
		// toward coverage only under a declared domain or IP root (db.declaredScopeFilter);
		// coverage scope, not enforced.
		// When the asset-coverage feature is off, the test scope (denominator) is no
		// longer accumulated. A failed flag read is treated as on, so an outage
		// still writes, including for a task whose stored flag is off.
		// Offload idempotent auto-scope upserts off the pre-TTFT critical path,
		// tracked by autoScopeWG so they always finish before execute() returns.
		autoScopeWG.Add(1)
		go func(list []*db.Asset) {
			defer autoScopeWG.Done()
			writeIntentAutoScope(as, taskID, list, coverageEnabled)
		}(intentAssets)
	}
	dynamicTail += workerModeGuidance(intentMode)
	dynamicTail += "\n\nStart executing the intent above: do only it, produce only facts, assets, findings, stop when done."
	system, boundary := assembleWorkerSystem(staticPart, dynamicTail, def, cachePrefixEnabled())
	// The task-level deadline (injected via ctx) clamps this run's wall-clock budget +
	// decides the wrap-up prompt (see taskclock.go).
	execStart := time.Now()
	tc := taskClockFrom(ctx)
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, w.runTimeout)
	settle := wrapupSettlement("worker", []string{"Bash"})
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	midRetries, midBackoff, midFixed := resolveMidStreamRetry(w.midStreamRetryFn)
	toolOutDir := TaskToolOutputDir(w.workDir, taskID, runDir)
	kbDedup := newKBReadDedup()
	kbBudget := newKBCallBudget(resolveKBBudget(defaultWorkerKBBudget))
	compCfg := compactionConfigWithSpill(w.compactionWindow(), toolOutDir)
	attachKBCompactionResetWithBudget(compCfg, kbDedup, kbBudget)
	opts := agentcore.Options{
		Provider:        w.prov,
		SummaryProvider: w.summaryProv,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		PromptCacheKey:  workerCacheKey(taskID, intentMode),
		PromptCacheTTL:  "1h",
		Tools:           wrapKBTools(wrapCachedWebFetch(withWebFetch(ctx, tools, w.proxyAddr, w.proxyCACert), w.probeCache), kbDedup, kbBudget, nil),
		DeferredTools:      def.Deferred,
		UnlockSet:          def.Unlock,
		DeferredSkillHints: def.SkillHints,
		PermissionMode:  permission.ModeBypass,
		// WebFetch (added to Tools above) goes through the recording proxy, so its
		// HTTP is recorded just like curl; loading the proxy CA lets MITM-re-signed
		// HTTPS certs [verify normally] (rather than disabling verification). Direct
		// when proxy is empty. Every redirect hop goes through the target gate.
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is a dedicated egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy; empty = direct.
		EnableWebSearch:       w.webSearch.Enabled,
		WebSearchBackend:      w.webSearch.Backend,
		BraveSearchAPIKey:     w.webSearch.BraveKey,
		TavilySearchAPIKey:    w.webSearch.TavilyKey,
		KeenableSearchAPIKey:  w.webSearch.KeenableKey,
		KeenableSearchTitle:   KeenableSearchTitle,
		DeepSeekSearchBaseURL: w.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  w.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   w.webSearch.DeepSeekModel,
		WebSearchProxy:        w.webSearch.Proxy,
		// Bash subcommands' HTTP goes through the recording proxy + trusts its CA by
		// default (tools need no -x/-k).
		BashEnv:    proxyEnv(w.proxyAddr, w.proxyCACert),
		WorkingDir: runDir,
		MaxTurns:   w.turnCap(ctx), // 0 = unlimited (configurable in agent management); clamped by the intent budget
		// Wall-clock budget, judged at turn boundaries without interrupting mid-flight;
		// 0 = unlimited. When a task-level deadline exists, clamp to min(own budget, time
		// until the deadline) so this run naturally enters wrap-up when the task hits its
		// deadline (see taskclock.go).
		MaxDuration: maxDur,
		// Hitting the budget (turns OR duration) → the SDK runs a wrap-up round (with
		// Bash hidden) to write back what's identified, avoiding unfinished tails.
		// When clamped (by the task deadline), use PromptByReason: timeout = task
		// deadline → task-timeout prompt; turns = the turn budget ran out inside the
		// clamped window → fall back to the per-run prompt. Non-clamped stays pure per-run.
		Settlement: settle,
		// large tool output spills to a file with head+tail preview + pointer (SDK tool.Capture);
		// full output preserved on disk, in cmd-output/ or in the task's spill
		// directory (spill.go). Cap configurable via ARTEX_MAX_TOOL_OUTPUT_CHARS (default 8000).
		ToolOutputDir:      toolOutDir,
		MaxToolOutputChars: maxToolOutputChars(),
		Compaction:         compCfg, // long tool-heavy runs stay within the window
		Todos:         actool.NewTodoStore(),                  // session-level scratch todos (TodoWrite), pure planning, discarded on exit
		NonStreaming:          w.nonStreaming(), // when this profile selects non-streaming, use Provider.Complete
		MaxTokens:             w.maxTokens(),    // 0 = send no cap; the server default decides
		MidStreamRetries:      midRetries,
		MidStreamRetryBackoff: midBackoff,
		MidStreamRetryFixed:   midFixed,
		DetectSoftRefusal:     true,

		// On by default; ARTEX_UNTRUSTED_BOUNDARY=0 opts out: nonce-frame tool output as untrusted data.
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	}
	if hooks != nil { // typed-nil guard: only set when concrete (avoids harness panic)
		opts.Hooks = hooks
	}
	opts.Hooks = SpillHooks(opts.Hooks, opts.ToolOutputDir)
	// The session id is the provider-side identity (session header, usage metering)
	// with or without persistence; Norma only puts it on ctx when it writes a transcript.
	opts.SessionID = WorkerSessionID(ts.ID(), intent.ID)
	ctx = transcript.WithSessionID(ctx, opts.SessionID)
	if w.tx != nil { // persist raw LLM conversation; one file per worked intent
		opts.Transcript = w.tx
	}
	intentID := intent.ID
	emitWrap := func(r db.Activity) {
		if emit != nil {
			r.NodeID, r.Worker = &intentID, name
			emit(r)
		}
	}
	// The intent / launch instruction / intent-anchored assets were already delivered
	// with the system prompt (see the sysBody assembly above). This launch user message
	// carries only the [global situation overview] — degradable big-picture info, safe
	// to compact away. In the rare case the overview marshals to empty, fall back to a
	// launch sentence so the first turn isn't an empty user message.
	input := overview
	if strings.TrimSpace(input) == "" {
		input = "Start executing the intent claimed in system: do only it, produce only facts, assets, findings, stop when done."
	}

	// Experimental: when on, noa takes over context compression (archives persist under <workDir>/noa/<SessionID>).
	noaSession := WorkerSessionID(ts.ID(), intent.ID)
	enableNoa(&opts, w.noaEnabledFn, w.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)

	// Resume prior conversation if this intent was paused/blocked/exhausted and is
	// being re-run. The transcript ID is deterministic per intent, so if a prior
	// session exists the worker continues from where it left off instead of
	// restarting from scratch.
	alreadyRecorded := false
	if w.tx != nil {
		// A corrupt or unreadable transcript stops the run before any model or tool
		// call. No terminal reason: the engine marks the intent blocked without the
		// model_error reruns, which would only fail the same way again.
		if err := resumeSession(s, opts.SessionID); err != nil {
			return "", tsx.Writes(), err
		}
		alreadyRecorded = requestID != "" && hasWorkerChatMessage(s.Messages(), requestID)
		if len(s.Messages()) > 0 && message == "" {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
			input = "Continue."
		} else if len(s.Messages()) > 0 {
			seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
		}
	}
	if message != "" {
		if alreadyRecorded {
			input = "Continue executing the new intent entered in the previous human conversation. Do not repeat actions already completed."
		} else if len(s.Messages()) > 0 {
			input = workerChatMarker(requestID) + "\n[New intent entered via human conversation]\n" + message +
				"\n\nExecute this human input immediately; after completing it, decide from the context whether the original task needs to continue."
		} else {
			input += "\n\n" + workerChatMarker(requestID) + "\n[New intent entered via human conversation]\n" + message +
				"\n\nExecute this human input first."
		}
	}

	// Budgets + settlement are owned by the SDK (MaxTurns/MaxDuration + Settlement):
	// on hit it runs a wrap-up turn and finishes with ReasonMaxTurns/ReasonTimeout.
	// MaxDuration now interrupts an in-flight tool at the wall-clock deadline and
	// enters the wrap-up phase on the live ctx, so a run whose tool overran the budget
	// still settles (no external hard-timeout backstop needed). ctx itself carries only
	// pause / planner kill / shutdown, which the engine distinguishes and re-queues/stops.
	_, reason, stopReason, usedTurns, err := captureRunSessionWithTurns(ctx, s, input, emitWrap)
	// Clean-slate checkpoint (at most once per execution): when a multi-turn run
	// accumulates raw tool history and then hits a policy/safeguard refusal, reset
	// behind a non-destructive compact boundary and resume from verified graph state
	// + scratch todos so accumulated noise no longer blocks progress.
	if cleanSlateCheckpointEnabled() &&
		ctx.Err() == nil &&
		isWorkerRefusal(stopReason, reason, err) &&
		len(llm.MessagesForAPI(s.Messages())) >= 4 {
		if retryBudget, ok := cleanSlateRetryBudget(time.Now(), execStart, w.runTimeout, tc.DeadlineUnix, opts.MaxTurns, usedTurns); ok &&
			s.ResetWithBoundary("clean_slate_checkpoint") {
			kbDedup.Reset()
			llm.ShutdownClaudeCLISession(opts.SessionID)
			cleanInput := buildCleanSlateResumeInput(intent, ts, opts.Todos.List(), runDir)
			emitWrap(db.Activity{
				Kind:    "text",
				Summary: "Clean-slate context checkpoint triggered after provider refusal; resuming from verified graph state.",
				Detail:  cleanInput,
			})
			retryCtx := harness.WithPromptBudget(ctx, retryBudget)
			_, reason, _, err = captureRunSession(retryCtx, s, cleanInput, emitWrap)
		}
	}
	return reason, tsx.Writes(), err
}

// cleanSlateRetryBudget computes the remaining wall-clock, turn, and settlement
// budgets for a clean-slate checkpoint retry after the first run has already
// consumed time and turns. Returns ok=false when the run's own timeout, task
// deadline, or turn cap is already exhausted so the retry must be skipped.
func cleanSlateRetryBudget(now, execStart time.Time, ownTimeout time.Duration, deadlineUnix int64, maxTurns, usedTurns int) (harness.PromptBudget, bool) {
	var remOwn time.Duration
	if ownTimeout > 0 {
		remOwn = execStart.Add(ownTimeout).Sub(now)
		if remOwn <= 0 {
			return harness.PromptBudget{}, false
		}
	}
	var remTask time.Duration
	if deadlineUnix > 0 {
		remTask = time.Unix(deadlineUnix, 0).Sub(now)
		if remTask <= 0 {
			return harness.PromptBudget{}, false
		}
	}
	var remDur time.Duration
	var clamped bool
	switch {
	case ownTimeout > 0 && deadlineUnix > 0:
		clamped = remTask <= remOwn
		remDur = min(remOwn, remTask)
	case deadlineUnix > 0:
		clamped = true
		remDur = remTask
	case ownTimeout > 0:
		remDur = remOwn
	}
	var remTurns int
	if maxTurns > 0 {
		remTurns = maxTurns - usedTurns
		if remTurns <= 0 {
			return harness.PromptBudget{}, false
		}
	}
	var settle *harness.Settlement
	if deadlineUnix > 0 {
		settle = wrapupSettlementForTask("worker", []string{"Bash"}, clamped)
	}
	return harness.PromptBudget{
		MaxDuration: remDur,
		MaxTurns:    remTurns,
		Settlement:  settle,
	}, true
}

func isWorkerRefusal(stopReason string, reason harness.TerminalReason, err error) bool {
	if reason == harness.ReasonRefusal {
		return true
	}
	if reason == harness.ReasonModelError && llm.IsSafeguardRefusal(err) {
		return true
	}
	return reason == harness.ReasonCompleted && IsRefusalStop(stopReason)
}

func buildCleanSlateResumeInput(intent *db.Node, ts *db.ExplorationStore, todos []actool.Todo, runDir string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Resuming authorized verification for intent #%d on a clean context checkpoint (prior raw tool output history was compacted).\n", intent.ID)
	if summary := strings.TrimSpace(nodeSummary(intent)); summary != "" {
		fmt.Fprintf(&b, "Assigned intent: %s\n", summary)
	}
	if ts != nil && intent != nil && intent.ID > 0 {
		if fids, err := ts.FactsYielded(intent.ID); err == nil && len(fids) > 0 {
			if len(fids) > 10 {
				fids = fids[len(fids)-10:]
			}
			if nodes, err := ts.NodesByIDs(fids); err == nil && len(nodes) > 0 {
				b.WriteString("\nVerified facts already recorded for this intent:\n")
				for _, n := range nodes {
					if n == nil {
						continue
					}
					if s := strings.TrimSpace(nodeSummary(n)); s != "" {
						fmt.Fprintf(&b, "- fact #%d: %s\n", n.ID, s)
					}
				}
			}
		}
	}
	if len(todos) > 0 {
		b.WriteString("\nPrevious progress checklist:\n")
		for _, it := range todos {
			fmt.Fprintf(&b, "- [%s] %s\n", it.Status, it.Content)
		}
	}
	if runDir != "" {
		if entries, err := os.ReadDir(runDir); err == nil && len(entries) > 0 {
			var names []string
			for _, ent := range entries {
				if len(names) >= 15 {
					break
				}
				name := ent.Name()
				if ent.IsDir() {
					name += "/"
				}
				names = append(names, name)
			}
			if len(names) > 0 {
				fmt.Fprintf(&b, "\nLocal files in work dir (%s): %s\n", runDir, strings.Join(names, ", "))
			}
		}
	}
	b.WriteString("\nContinue from the next unverified step without repeating completed work. Record any remaining facts/assets/findings and stop when done.")
	return b.String()
}
