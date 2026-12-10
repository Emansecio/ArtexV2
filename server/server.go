package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/archivestore"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/oauth"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/klauspost/compress/zstd"
)

// BuildVersion is injected via -ldflags and exposed by GET /api/health.
var BuildVersion = "dev"

// Server exposes the ARTEX backend over a JSON HTTP API.
type Server struct {
	m      *Manager
	engine *Engine
	ctx    context.Context
	oauth  *oauth.Manager

	skillDir     string
	dataDir      string
	keyDir       string
	jwtKey       []byte
	scrubSecrets bool
	execPriv     ExecPrivilege

	setupMu        sync.Mutex
	setupToken     string
	pwdVersion     atomic.Int64 // auth.password_version
	pwdState       atomic.Int32 // pwdUnreadable rejects all sessions until re-read
	authHashKey    string
	authVersionKey string

	// Test-only seams for pgListModels / install_skill SSRF checks.
	allowLoopbackModels     bool
	allowLoopbackSkillFetch bool
	modelLookupIP           func(ctx context.Context, host string) ([]netip.Addr, error)
	modelDialContext        func(ctx context.Context, network, addr string) (net.Conn, error)
	modelRootCAs            *x509.CertPool

	loginLimit     *loginLimiter
	pwdLimit       *loginLimiter
	trustedProxies []netip.Prefix

	// concMu serializes concurrency-cap admission, reconciliation, and task deletion.
	concMu    sync.Mutex
	admitting map[string]int

	modelCatalogMu         sync.Mutex
	modelCatalogCache      map[string]cachedModelCatalog
	kbPlaybookMu           sync.Mutex
	secragIngestBin        string
	secragPkgSeen          sync.Map
	secragPkgSeenCount     atomic.Int64
	modelCatalogGen        map[string]uint64
	modelCatalogRefreshing map[string]bool
	modelReg               *modelRegistry
	modelsDevURL           string

	readyPG readyCache

	cfgMu              sync.Mutex
	chatAgent          *agent.ChatAgent
	llmProv            llm.Provider // decorated global provider (recorder + failover chain)
	llmDirect          llm.Provider // concrete global provider before failover pool
	llmCfg             agent.Config
	llmHealthProfileID int64
	llmOn              bool
	llmProf            string

	// chatMu serializes per-task/conversation runs and boot-deferred pending turns.
	chatMu               sync.Mutex
	chatBusy             map[string]bool
	chatCancel           map[string]context.CancelCauseFunc
	deferredPendingTurns map[string]db.PendingChatTurn

	// queueMu guards per-agent P3 trigger queues and concurrency state.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent

	// provCacheMu caches one provider (and rate limiter) per LLM profile id.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64

	// Process-wide circuit-breaker state; survives provider cache rebuilds.
	llmHealth       *llmpool.Registry
	llmHealthSync   *healthSync
	lastRecoverWake atomic.Int64

	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	archiveWake        chan struct{}
	archiveWG          sync.WaitGroup
	archiveStore       *archivestore.Store
	archiveStoreErr    error
	remoteJournalDirty atomic.Bool
	side               *sideQuestionState
	deltaHub           *DeltaHub
	mcpPool            *mcpPool
	scheduler          *Scheduler
	notifier           *Notifier

	txMu    sync.Mutex
	txStore *transcript.Store

	agentCacheMu     sync.Mutex
	agentCache       map[string]cachedAgentEntry
	httpProxyTr      sync.Map // proxyStr+"\x00"+caFile -> *http.Transport
	httpProxyTrCount atomic.Int64

	verifySemOnce           sync.Once
	oracleSem               chan struct{}
	xssDomSem               chan struct{}
	autoVerifySem           chan struct{}
	verifyMu                sync.Mutex
	verifyInFlight          map[int64]bool
	verifyRerun             map[int64][]string
	verifyTaskIDs           map[int64]int64
	verifyCancels           map[int64]context.CancelCauseFunc
	bgWG                    sync.WaitGroup
	bgCancel                context.CancelFunc
	verifyWG                sync.WaitGroup
	retestProbeMu           sync.Mutex
	retestActiveProbes      map[int64]int
	retestEvidenceReads     map[int64]int
	oracleAllowLoopback     bool
	xssOracleScriptOverride string
	oracleNodeBinOverride   string
}

type zstdReadCloser struct {
	*zstd.Decoder
}

func (z zstdReadCloser) Close() error {
	z.Decoder.Close()
	return nil
}

type zstdTranscriptCodec struct{}

func (zstdTranscriptCodec) Ext() string { return ".zst" }

func (zstdTranscriptCodec) NewReader(r io.Reader) (io.ReadCloser, error) {
	dec, err := zstd.NewReader(r)
	if err != nil {
		return nil, err
	}
	return zstdReadCloser{Decoder: dec}, nil
}

func (zstdTranscriptCodec) NewWriter(w io.Writer) (io.WriteCloser, error) {
	return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedBetterCompression), zstd.WithEncoderCRC(true))
}

func (s *Server) sharedTranscriptStore() *transcript.Store {
	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.txStore == nil {
		s.txStore = transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
		s.txStore.SetCodec(zstdTranscriptCodec{})
	}
	return s.txStore
}

func (s *Server) closeTranscriptStore() {
	s.txMu.Lock()
	tx := s.txStore
	s.txStore = nil
	s.txMu.Unlock()
	if tx != nil {
		_ = tx.Close()
	}
}

type cachedAgentEntry struct {
	agent     *db.Agent
	fetchedAt time.Time
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // event body (trigger phrase + tool/args/results etc.); no task description/goal header
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // task description (task-level, same across one task); rendered once when merged
	taskGoal  string // task goal (task-level, same across one task); rendered once when merged
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
	// targetGate: the source task had the target gate on when the event fired; a
	// merged run is gated if any of its fires is. Never carries pins.
	targetGate bool
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string, opts ...Option) *Server {
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	bgCtx, bgCancel := context.WithCancel(ctx)
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, bgCancel: bgCancel, skillDir: skillDir, dataDir: dataDir, keyDir: keyDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, deferredPendingTurns: map[string]db.PendingChatTurn{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		taskAgents:     map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1),
		loginLimit: newLoginLimiter(time.Now), pwdLimit: newLoginLimiter(time.Now),
		deltaHub:   NewDeltaHub(),
		mcpPool:    newMCPPool(ctx),
		agentCache: map[string]cachedAgentEntry{}}
	s.engine.SetDeltaHub(s.deltaHub)
	s.llmHealth, s.llmHealthSync = newLLMHealthRegistry(ctx, m.pg)
	s.engine.SetLLMHealth(s.llmHealth)
	s.engine.SetTaskChainRecovery(func(t *Task) bool {
		return s.recoverTransientExhaustedTaskChain(t, 2*time.Minute)
	})
	s.engine.SetIntentProfileSelector(s.selectIntentTierProfile)
	s.engine.SetGlobalProfileIDResolver(func() int64 {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmHealthProfileID
	})
	s.engine.SetOnTechDiscovered(s.triggerSecragPackageEnrich)
	if m != nil {
		m.SetOnHookCircuitTrip(func(t *Task, notice traffic.HookTripNotice) {
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: notice.Message})
		})
	}
	if m != nil && m.passiveIntel != nil {
		m.passiveIntel.onTechDiscovered = s.triggerSecragPackageEnrich
	}
	s.llmHealth.SetOnRecover(func(_ int64) {
		s.goBG(s.onLLMProviderRecovered)
	})
	if m != nil && m.pg != nil {
		s.mcpPool.onToolsSynced = func(serverID int64, tools []db.MCPTool) {
			if err := m.pg.SaveMCPTools(serverID, tools); err != nil {
				log.Printf("[mcp] failed to sync tools cache for server %d: %v", serverID, err)
			}
		}
		s.mcpPool.onInstructionsSynced = func(serverID int64, instructions string) {
			if err := m.pg.UpdateMCPInstructions(serverID, instructions); err != nil {
				log.Printf("[mcp] failed to sync instructions for server %d: %v", serverID, err)
			}
		}
		s.ensureOAuth().StartProactiveRefresh(ctx)
	} else {
		s.ensureOAuth()
	}
	for _, o := range opts {
		o(s)
	}
	if m != nil {
		m.SetExecPrivilege(s.execPriv)
		m.SetMCPPool(s.mcpPool)
	}
	s.initSetupToken()
	s.loadPasswordVersion()
	s.initSideQuestions()
	// Circuit-breaker thresholds/cooldowns are hot parameters on the failure path; push the global retry policy to the Registry once at startup,
	// and again on every policy save (saveLLMRetryPolicy).
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	if m.pg != nil {
		agent.SetPromptOverride(func(key string) (string, bool) {
			a, err := s.cachedAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			return t, err == nil && t != ""
		})
		agent.SetWrapupOverride(func(key string) (string, bool) {
			a, err := s.cachedAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		})
		agent.SetWrapupMaxTurnsOverride(func(key string) (int, bool) {
			a, err := s.cachedAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		})
		agent.SetWrapupTaskTimeoutOverride(func(key string) (string, bool) {
			a, err := s.cachedAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		})
		agent.SetWrapupTaskTimeoutTurnsOverride(func(key string) (int, bool) {
			a, err := s.cachedAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		})
		s.mcpPool.lookupFn = func(id int64) (*db.MCPServer, bool) {
			srv, err := s.findMCPByID(m.pg, id)
			return srv, err == nil && srv != nil
		}
		wireAgentAugmentWithPool(s.mcpPool, m.pg, s.skillDir, s.hostTools, s.execPriv, s.cachedAgentByKey)
		wireTools(m.pg, buildDomainReg(m.Assets()), s.cachedAgentByKey)
		seedPrompts(m.pg)
		warnBrokenSkills(s.skillDir)
		s.seedOrchestrationTools()
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		if err := m.pg.EnsureSecragMCPDataDir(s.resolveSecragDataDir()); err != nil {
			log.Printf("[secrag] ensure data-dir: %v", err)
		}
		s.reseedSystemPromptsAndToolsHygiene()
		s.goBG(func() { s.evidenceStore().RunGC(bgCtx) })
		s.seedPythonInterpreter()
		s.scheduler = newScheduler(s)
		m.schedWake = s.scheduler.Wake
		s.goBG(func() { s.scheduler.Run(bgCtx) })
		s.notifier = newNotifier(s)
		m.notifyWake = s.notifier.Wake
		s.goBG(func() { s.notifier.Run(bgCtx) })
		logSink.SetDB(ctx, m.pg)
	}
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	s.initTaskArchiveStore()
	// Drop env secrets before restoring runtimes or starting MCP discovery child processes.
	if s.scrubSecrets {
		ScrubSecretEnv()
	}
	s.goBG(func() { s.discoverEmptyMCPsOnStartup(bgCtx) })
	s.restoreTaskRuntimes()
	s.goBG(s.reconcileConcurrency)
	s.startTaskArchiveWorker()
	s.wireInterceptReviewer()
	if m != nil {
		m.SetTranscriptStore(s.sharedTranscriptStore())
		s.goBG(func() { s.runStorageGCLoop(bgCtx) })
		s.goBG(func() { s.runSurfaceMemoryPruneLoop(bgCtx) })
	}
	return s
}

func (s *Server) goBG(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		fn()
	}()
}

func (s *Server) restoreTaskRuntimes() {
	m := s.m
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		if n, err := t.Store.ResetAllRunningIntents(); err != nil {
			log.Printf("[engine] task %s reset leftover running intents: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[engine] task %s reset %d leftover running intents to open", t.ID, n)
		}
		if !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) {
			s.recoverTransientExhaustedTaskChain(t, 0)
			if n, err := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMTransient); err != nil {
				log.Printf("[engine] task %s reopen transient-LLM-blocked intents: %v", t.ID, err)
			} else if n > 0 {
				log.Printf("[engine] task %s reopened %d transient-LLM-blocked intent(s) on boot", t.ID, n)
			}
		}
		if n, err := t.Store.FlushActivityOutbox(); err != nil {
			log.Printf("[activity] task %s outbox: %v", t.ID, err)
		} else if n > 0 {
			log.Printf("[activity] task %s stored %d activities recovered from the outbox", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if lifecycle.Queued || isTerminalStatus(lifecycle.Status) {
			continue
		}
		if lifecycle.Paused {
			s.engine.Run(s.ctx, t)
			continue
		}
		if hasGoal, err := t.Store.HasAnyGoal(); err == nil && !hasGoal {
			if s.taskRuntimeAvailable(t, "goals") {
				if s.engine.beginTaskOperation(t.ID) {
					if done, ok := s.engine.tryBeginBootstrap(t.ID); ok {
						task := t
						go func() {
							defer s.engine.decInflight(task.ID)
							defer s.engine.endBootstrap(task.ID, done)
							s.startTaskEngine(task)
						}()
					} else {
						s.engine.decInflight(t.ID)
					}
				}
			} else {
				s.deferTaskBootstrap(t)
			}
			continue
		}
		s.engine.Run(s.ctx, t)
		t.Notify()
	}
	s.resumePendingChatTurns()
}

func (s *Server) recoverTransientExhaustedTaskChain(t *Task, minAge time.Duration) bool {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	st := t.llmStateSnapshot()
	if len(st.ProfileIDs) == 0 || st.ActiveID != nil {
		return false
	}
	taskNum, err := parseTaskID(t.ID)
	if err != nil {
		return false
	}
	recovered, activeID, err := s.m.pg.RecoverTransientExhaustedTaskChain(taskNum, minAge)
	if err != nil {
		log.Printf("[llm-recovery] task %s chain recovery failed: %v", t.ID, err)
		return false
	}
	if !recovered {
		return false
	}
	if pt, err := s.m.pg.GetTask(taskNum); err == nil && pt != nil {
		s.syncTaskLLMState(pt)
	}
	s.invalidateTaskLLMCaches(t.ID)
	clearTaskLLMFailStreaks(t.ID)
	s.engine.resetAutoRecoverForTask(t.ID)
	var reopened int64
	if t.Store != nil {
		if n, rerr := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota); rerr != nil {
			log.Printf("[llm-recovery] task %s reopen quota-blocked intents: %v", t.ID, rerr)
		} else {
			reopened = n
		}
	}
	summary := fmt.Sprintf("Auto-recovered task LLM chain to %s after transient outage (reopened %d intent(s))", llmAuditProfileLabel(s.llmAuditProfile(activeID)), reopened)
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary})
	log.Printf("[llm-recovery] task %s: %s", t.ID, summary)
	t.WakeWorkers()
	t.Notify()
	s.goBG(s.reconcileConcurrency)
	return true
}

func (s *Server) onLLMProviderRecovered() {
	if s == nil || s.m == nil || s.engine == nil || (s.ctx != nil && s.ctx.Err() != nil) {
		return
	}
	now, prev := time.Now().UnixNano(), s.lastRecoverWake.Load()
	if (prev != 0 && now-prev < int64(5*time.Second)) || !s.lastRecoverWake.CompareAndSwap(prev, now) {
		return
	}
	for _, t := range s.m.List() {
		lc := t.lifecycleSnapshot()
		if lc.Paused || lc.Queued || isTerminalStatus(lc.Status) || s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID) || s.engine.isSettling(t.ID) {
			continue
		}
		recovered := s.recoverTransientExhaustedTaskChain(t, 0)
		if s.engine.reopenTransientBlockedIntentsNow(t) > 0 {
			recovered = true
		}
		if s.engine.reopenQuotaBlockedIntentsNow(t) > 0 {
			recovered = true
		}
		if recovered {
			t.Notify()
		}
	}
	s.wakeRunnableTasks()
}

const deferredBootstrapPollInterval = 2 * time.Second

func (s *Server) deferTaskBootstrap(t *Task) {
	if s == nil || s.engine == nil || t == nil {
		return
	}
	s.engine.deleteMu.RLock()
	if s.engine.IsDeleting(t.ID) {
		s.engine.deleteMu.RUnlock()
		return
	}
	rt := s.engine.registerTaskRoutines(s.ctx, t.ID, 1)
	s.engine.deleteMu.RUnlock()
	if rt == nil {
		return
	}
	runTaskRoutine(rt, func(ctx context.Context) {
		shouldExit := func() bool {
			if ctx.Err() != nil || s.engine.Started(t.ID) || s.engine.isBootstrapping(t.ID) {
				return true
			}
			if cur, ok := s.m.Task(t.ID); !ok || cur != t {
				return true
			}
			lc := t.lifecycleSnapshot()
			if lc.Paused || lc.Queued || isTerminalStatus(lc.Status) || s.engine.IsPausedOutsideDelete(t.ID) {
				return true
			}
			hasGoal, err := t.Store.HasAnyGoal()
			return err == nil && hasGoal
		}
		timer := time.NewTimer(deferredBootstrapPollInterval)
		defer timer.Stop()
		for {
			wakeCh := t.wakeSignal()
			if shouldExit() {
				return
			}
			if !s.engine.IsDeleting(t.ID) && s.taskRuntimeAvailable(t, "goals") {
				s.concMu.Lock()
				if shouldExit() {
					s.concMu.Unlock()
					return
				}
				if !s.engine.IsDeleting(t.ID) && s.taskRuntimeAvailable(t, "goals") {
					if !s.engine.beginTaskOperation(t.ID) {
						deleting := s.engine.IsDeleting(t.ID)
						s.concMu.Unlock()
						if !deleting {
							return
						}
					} else if done, ok := s.engine.tryBeginBootstrap(t.ID); !ok {
						s.engine.decInflight(t.ID)
						s.concMu.Unlock()
						return
					} else {
						s.concMu.Unlock()
						task := t
						go func() {
							defer s.engine.decInflight(task.ID)
							defer s.engine.endBootstrap(task.ID, done)
							s.startTaskEngine(task)
						}()
						return
					}
				} else {
					s.concMu.Unlock()
				}
			}
			resetPlannerTimer(timer, deferredBootstrapPollInterval)
			select {
			case <-ctx.Done():
				return
			case <-wakeCh:
			case <-timer.C:
			}
		}
	})
}

func (s *Server) wakeRunnableTasks() {
	if s == nil || s.m == nil {
		return
	}
	hasQueued := false
	for _, t := range s.m.List() {
		lc := t.lifecycleSnapshot()
		if lc.Paused || isTerminalStatus(lc.Status) || (s.engine != nil && s.engine.IsDeleting(t.ID)) {
			continue
		}
		if lc.Queued {
			hasQueued = true
			continue
		}
		if s.engine != nil && s.engine.IsPaused(t.ID) {
			continue
		}
		t.Notify()
	}
	s.resumeDeferredPendingChatTurns()
	if hasQueued && s.engine != nil && (s.ctx == nil || s.ctx.Err() == nil) {
		s.goBG(s.reconcileConcurrency)
	}
}

func (s *Server) reopenTransientBlockedIntentsOnActiveTasks() {
	if s == nil || s.m == nil {
		return
	}
	for _, t := range s.m.List() {
		lc := t.lifecycleSnapshot()
		if lc.Paused || lc.Queued || isTerminalStatus(lc.Status) {
			continue
		}
		if s.engine != nil && (s.engine.IsDeleting(t.ID) || s.engine.IsPaused(t.ID) || s.engine.isSettling(t.ID)) {
			continue
		}
		if n, err := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMTransient); err == nil && n > 0 {
			log.Printf("[recovery] task %s reopened %d transient-LLM-blocked intent(s) after LLM recovery", t.ID, n)
			if s.engine != nil {
				s.engine.resetAutoRecoverForTask(t.ID)
			}
			t.WakeWorkers()
			t.Notify()
		}
	}
}

const restartResumePrefix = "[System: the server restarted while you were processing the previous request. Continue and finish answering the request below without repeating completed work.]\n\n"

func formatRestartResumeMsg(raw string) string {
	if strings.HasPrefix(raw, restartResumePrefix) {
		return raw
	}
	return restartResumePrefix + raw
}

func shouldKeepPendingTurn(turnCtx, serverCtx context.Context) bool {
	if turnCtx == nil || turnCtx.Err() == nil {
		return false
	}
	cause := context.Cause(turnCtx)
	if errors.Is(cause, agent.AbortShutdown) {
		return true
	}
	if errors.Is(cause, agent.AbortChatStoppedByUser) || errors.Is(cause, agent.AbortChatPausedWithTask) ||
		errors.Is(cause, agent.AbortTaskDeleted) || errors.Is(cause, agent.AbortChatTurnFinished) {
		return false
	}
	return serverCtx != nil && serverCtx.Err() != nil
}

func (s *Server) resumePendingChatTurns() {
	if s == nil || s.m == nil || s.m.pg == nil || (s.ctx != nil && s.ctx.Err() != nil) {
		return
	}
	turns, err := s.m.pg.ListPendingChatTurns()
	if err != nil {
		log.Printf("[recovery] list pending chat turns: %v", err)
		return
	}
	for _, pt := range turns {
		if s.tryResumePendingTurn(pt, false) {
			s.chatMu.Lock()
			if s.deferredPendingTurns == nil {
				s.deferredPendingTurns = map[string]db.PendingChatTurn{}
			}
			busy := (pt.TaskID > 0 && s.chatBusy[strconv.FormatInt(pt.TaskID, 10)]) ||
				(pt.TaskID == 0 && pt.ConvID > 0 && s.chatBusy[s.convBusyKey(pt.ConvID)])
			if !busy {
				s.deferredPendingTurns[pt.ScopeKey] = pt
			}
			s.chatMu.Unlock()
		}
	}
}

func (s *Server) resumeDeferredPendingChatTurns() {
	if s == nil || s.m == nil || s.m.pg == nil || (s.ctx != nil && s.ctx.Err() != nil) {
		return
	}
	s.chatMu.Lock()
	if len(s.deferredPendingTurns) == 0 {
		s.chatMu.Unlock()
		return
	}
	turns := make([]db.PendingChatTurn, 0, len(s.deferredPendingTurns))
	for _, pt := range s.deferredPendingTurns {
		turns = append(turns, pt)
	}
	s.chatMu.Unlock()
	for _, pt := range turns {
		if !s.tryResumePendingTurn(pt, true) {
			s.chatMu.Lock()
			delete(s.deferredPendingTurns, pt.ScopeKey)
			s.chatMu.Unlock()
		}
	}
}

func (s *Server) finishDiscardPendingTurn(scopeKey, busyKey string) {
	defer func() {
		s.chatMu.Lock()
		delete(s.chatBusy, busyKey)
		s.chatMu.Unlock()
	}()
	if s.m != nil && s.m.pg != nil {
		if err := s.m.pg.DeletePendingChatTurn(scopeKey); err != nil {
			log.Printf("[recovery] delete pending turn %s: %v", scopeKey, err)
		}
	}
}

func (s *Server) discardDeferredPendingTurn(scopeKey, busyKey string) {
	s.chatMu.Lock()
	if _, stillDeferred := s.deferredPendingTurns[scopeKey]; !stillDeferred || s.chatBusy[busyKey] {
		s.chatMu.Unlock()
		return
	}
	delete(s.deferredPendingTurns, scopeKey)
	if s.chatBusy == nil {
		s.chatBusy = map[string]bool{}
	}
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.finishDiscardPendingTurn(scopeKey, busyKey)
}

func (s *Server) discardPendingTurn(pt db.PendingChatTurn, busyKey string, fromDeferred bool) {
	if fromDeferred {
		s.discardDeferredPendingTurn(pt.ScopeKey, busyKey)
	} else {
		_ = s.m.pg.DeletePendingChatTurn(pt.ScopeKey)
	}
}

func (s *Server) tryResumePendingTurn(pt db.PendingChatTurn, fromDeferred bool) bool {
	switch {
	case pt.TaskID > 0:
		taskID := strconv.FormatInt(pt.TaskID, 10)
		t, ok := s.m.Task(taskID)
		if !ok {
			s.discardPendingTurn(pt, taskID, fromDeferred)
			return false
		}
		lc := t.lifecycleSnapshot()
		if lc.Paused {
			s.discardPendingTurn(pt, t.ID, fromDeferred)
			return false
		}
		if lc.Queued {
			if fromDeferred {
				return true
			}
			_ = s.m.pg.DeletePendingChatTurn(pt.ScopeKey)
			return false
		}
		if (s.engine != nil && s.engine.IsDeleting(t.ID)) || !s.taskRuntimeAvailable(t, "mainagent") {
			return true
		}
		s.chatMu.Lock()
		if fromDeferred {
			if _, stillDeferred := s.deferredPendingTurns[pt.ScopeKey]; !stillDeferred {
				s.chatMu.Unlock()
				return false
			}
		}
		if s.chatBusy[t.ID] {
			s.chatMu.Unlock()
			return false
		}
		if s.engine != nil && s.engine.IsDeleting(t.ID) {
			s.chatMu.Unlock()
			return true
		}
		lc = t.lifecycleSnapshot()
		if lc.Paused {
			if fromDeferred {
				delete(s.deferredPendingTurns, pt.ScopeKey)
				if s.chatBusy == nil {
					s.chatBusy = map[string]bool{}
				}
				s.chatBusy[t.ID] = true
				s.chatMu.Unlock()
				s.finishDiscardPendingTurn(pt.ScopeKey, t.ID)
			} else {
				s.chatMu.Unlock()
				_ = s.m.pg.DeletePendingChatTurn(pt.ScopeKey)
			}
			return false
		}
		if lc.Queued {
			s.chatMu.Unlock()
			if fromDeferred {
				return true
			}
			_ = s.m.pg.DeletePendingChatTurn(pt.ScopeKey)
			return false
		}
		if fromDeferred {
			delete(s.deferredPendingTurns, pt.ScopeKey)
		}
		ctx, cancel := context.WithCancelCause(s.ctx)
		if s.chatBusy == nil {
			s.chatBusy = map[string]bool{}
		}
		if s.chatCancel == nil {
			s.chatCancel = map[string]context.CancelCauseFunc{}
		}
		s.chatBusy[t.ID], s.chatCancel[t.ID] = true, cancel
		s.chatMu.Unlock()
		log.Printf("[recovery] resuming interrupted main-agent turn for task %s (seg %d)", t.ID, pt.MainSeg)
		s.launchTaskMainChat(t, ctx, cancel, pt.MainSeg, pt.AgentMsg, formatRestartResumeMsg(pt.AgentMsg))
		return false
	case pt.ConvID > 0:
		c, err := s.m.pg.GetConversation(pt.ConvID)
		if err != nil {
			log.Printf("[recovery] load conversation %d: %v", pt.ConvID, err)
			return true
		}
		if c == nil || c.AgentKey == db.FindingRetestAgentKey {
			s.discardPendingTurn(pt, s.convBusyKey(pt.ConvID), fromDeferred)
			return false
		}
		if s.resolveChatAgent(c) == nil {
			return true
		}
		busyKey := s.convBusyKey(c.ID)
		s.chatMu.Lock()
		if fromDeferred {
			if _, stillDeferred := s.deferredPendingTurns[pt.ScopeKey]; !stillDeferred {
				s.chatMu.Unlock()
				return false
			}
		}
		if s.chatBusy[busyKey] {
			s.chatMu.Unlock()
			return false
		}
		if fromDeferred {
			delete(s.deferredPendingTurns, pt.ScopeKey)
		}
		ctx, cancel := s.registerConversationCancelLocked(c.ID, busyKey)
		s.chatMu.Unlock()
		log.Printf("[recovery] resuming interrupted conversation turn for conv %d", c.ID)
		s.runConversationResume(ctx, cancel, c, pt.AgentMsg, formatRestartResumeMsg(pt.AgentMsg), busyKey)
		return false
	default:
		_ = s.m.pg.DeletePendingChatTurn(pt.ScopeKey)
		return false
	}
}

// Wait blocks until the task goroutines snapshotted now, active chat/conversation
// turns, and the archive worker have finished, or until ctx ends. Pooled MCP
// clients and the shared transcript store are always closed before returning.
func (s *Server) Wait(ctx context.Context) error {
	if s == nil {
		return nil
	}
	defer func() {
		s.mcpPool.CloseAll()
		s.closeTranscriptStore()
	}()
	if s.bgCancel != nil {
		s.bgCancel()
	}
	if s.engine != nil {
		if err := s.engine.Wait(ctx); err != nil {
			return err
		}
	}
	if err := waitGroup(ctx, &s.bgWG); err != nil {
		return err
	}
	if err := waitGroup(ctx, &s.verifyWG); err != nil {
		return err
	}
	if err := s.waitChatTurns(ctx); err != nil {
		return err
	}
	if err := s.waitSideQuestions(ctx); err != nil {
		return err
	}
	if err := waitGroup(ctx, &s.archiveWG); err != nil {
		return err
	}
	s.engine.FlushUsageActivities()
	if s.m != nil {
		flushUsageLedger(s.m.pg)
	}
	if err := llmrec.FlushUsageContext(ctx); err != nil {
		log.Printf("[shutdown] llm_usage flush incomplete: %v", err)
	}
	return nil
}

// waitChatTurns waits until all active main-agent, conversation, and triggered
// turns tracked in s.chatBusy / s.triggerActive have finished unwinding, bounded by ctx.
func (s *Server) waitChatTurns(ctx context.Context) error {
	for {
		s.chatMu.Lock()
		busy := len(s.chatBusy)
		s.chatMu.Unlock()
		s.queueMu.Lock()
		for _, n := range s.triggerActive {
			busy += n
		}
		s.queueMu.Unlock()
		if busy == 0 {
			return nil
		}
		timer := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Server) cachedAgentByKey(key string) (*db.Agent, error) {
	if s == nil || s.m == nil || s.m.pg == nil || key == "" {
		return nil, nil
	}
	s.agentCacheMu.Lock()
	if ent, ok := s.agentCache[key]; ok && time.Since(ent.fetchedAt) < 2*time.Second {
		a := ent.agent
		s.agentCacheMu.Unlock()
		return a, nil
	}
	s.agentCacheMu.Unlock()
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil {
		return nil, err
	}
	s.agentCacheMu.Lock()
	if s.agentCache == nil {
		s.agentCache = map[string]cachedAgentEntry{}
	}
	s.agentCache[key] = cachedAgentEntry{agent: a, fetchedAt: time.Now()}
	s.agentCacheMu.Unlock()
	return a, nil
}

func (s *Server) invalidateAgentCache(key string) {
	if s == nil {
		return
	}
	s.agentCacheMu.Lock()
	if key == "" {
		clear(s.agentCache)
	} else {
		delete(s.agentCache, key)
	}
	s.agentCacheMu.Unlock()
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.cachedAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 1200
	}
	a, err := s.cachedAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

func (s *Server) buildProfileConfig(p *db.LLMProfile) (agent.Config, bool) {
	if p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute, cfg.ContextWindowK = p.RatePerSecond, p.RatePerMinute, p.ContextWindowK
	cfg.ThinkingType, cfg.ThinkingBudget, cfg.ThinkingDisplay, cfg.ReasoningEffort = p.ThinkingType, p.ThinkingBudget, p.ThinkingDisplay, p.ReasoningEffort
	cfg.Stream, cfg.MaxTokens, cfg.MaxTokensField = p.Streaming, p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey, cfg.UserAgent = p.SessionHeaderKey, p.UserAgent
	s.applyProfileRetry(&cfg, p)
	if !s.attachOAuth(&cfg) {
		return cfg, false
	}
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		cfg.APIKey = s.findEndpointAPIKey(p.Format, p.BaseURL, p.Proxy)
	}
	return cfg, cfg.APIKey != "" || !cfg.NeedsAPIKey()
}

func (s *Server) loadLLMConfig() (agent.Config, bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return agent.Config{}, false
	}
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg, ok := s.buildProfileConfig(p)
	if !ok {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

func (s *Server) saveLLMConfig(cfg agent.Config) error {
	p := db.LLMProfile{
		Name: "default", Format: cfg.Provider(), Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, ClearAPIKey: cfg.OAuthProvider() != "", RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ThinkingBudget: cfg.ThinkingBudget,
		ThinkingDisplay: cfg.ThinkingDisplay, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true, Streaming: true,
	}
	matchedModel := false
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, cur := range profs {
			if cur.Name == "default" {
				p.ID, p.Priority, p.PoolExclude, p.Streaming = cur.ID, cur.Priority, cur.PoolExclude, cur.Streaming
				p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey, p.UserAgent, p.Retry = cur.MaxTokens, cur.MaxTokensField, cur.SessionHeaderKey, cur.UserAgent, cur.Retry
				if cur.Format == p.Format && strings.EqualFold(cur.Model, p.Model) {
					matchedModel = true
					p.PriceInputPerM, p.PriceOutputPerM = cur.PriceInputPerM, cur.PriceOutputPerM
					p.PriceCacheReadPerM, p.PriceCacheWritePerM = cur.PriceCacheReadPerM, cur.PriceCacheWritePerM
				}
				if p.ThinkingBudget == 0 {
					p.ThinkingBudget = cur.ThinkingBudget
				}
				if p.ThinkingDisplay == "" {
					p.ThinkingDisplay = cur.ThinkingDisplay
				}
				break
			}
		}
	}
	if !matchedModel && p.Format != "ollama" {
		if det, ok := s.lookupBestModelDetail(p.Format, p.Model); ok && (det.PriceInputPerM > 0 || det.PriceOutputPerM > 0) {
			p.PriceInputPerM, p.PriceOutputPerM = det.PriceInputPerM, det.PriceOutputPerM
			p.PriceCacheReadPerM, p.PriceCacheWritePerM = det.PriceCacheReadPerM, det.PriceCacheWritePerM
		}
	}
	if cfg.ThinkingType != "enabled" {
		p.ThinkingBudget = 0
	}
	newID, err := s.m.pg.SaveProfile(&p)
	if err != nil {
		return err
	}
	return s.m.pg.SetActiveProfile(newID)
}

func (s *Server) clearActiveLLM() {
	s.cfgMu.Lock()
	s.chatAgent, s.llmProv, s.llmDirect, s.llmCfg, s.llmHealthProfileID, s.llmProf, s.llmOn = nil, nil, nil, agent.Config{}, 0, "", false
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) reapplyActiveProfile() bool {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		s.clearActiveLLM()
		return false
	}
	if err := s.applyLLM(cfg); err != nil {
		s.clearActiveLLM()
		log.Printf("[engine] reapply active profile failed: %v", err)
		return false
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
	return true
}

func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.cachedAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

func (s *Server) newConfiguredChatAgent(chatProv llm.Provider, cfg agent.Config) *agent.ChatAgent {
	ca := agent.NewChatAgent(chatProv, cfg.Model, s.m.dir, s.sharedTranscriptStore(), cfg.CompactionWindow())
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetMidStreamRetry(func() (int, time.Duration) { return cfg.Retry.StreamAttempts, cfg.Retry.StreamInterval })
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled)
	ca.SetSecretDenyFiles(sensitiveArtexSecretFiles(s.keyDir, config.Path()))
	if sumProv, _, ok := s.resolveEffectiveSummaryProvider(); ok {
		ca.SetSummaryProvider(sumProv)
	}
	return ca
}

func (s *Server) applyLLM(cfg agent.Config) error {
	var prov llm.Provider
	var healthID int64
	if active, _ := s.m.pg.ActiveProfile(); active != nil {
		if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
			prov, _, _ = s.providerForProfile(active.ID)
			healthID = active.ID
		}
	}
	if prov == nil {
		var err error
		if prov, err = cfg.NewProvider(); err != nil {
			return err
		}
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = bindSideProvider(llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled), cfg, 0, profName)
	}
	s.cfgMu.Lock()
	s.llmDirect = prov
	s.cfgMu.Unlock()
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	chatAgent := s.newConfiguredChatAgent(s.wrapChatProvider("chat", prov, healthID, cfg.Retry), cfg)
	s.cfgMu.Lock()
	s.chatAgent, s.llmProv, s.llmCfg, s.llmHealthProfileID, s.llmOn = chatAgent, prov, cfg, healthID, true
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()
	s.wakeRunnableTasks()
	return nil
}

func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return agent.Config{}, false
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil {
		return agent.Config{}, false
	}
	return s.buildProfileConfig(p)
}

// findEndpointAPIKey returns a stored API key from another profile in the same
// API key scope and compatible proxy. Never crosses unrelated providers, custom
// hosts, or proxy boundaries.
func (s *Server) findEndpointAPIKey(format, baseURL, proxy string) string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return ""
	}
	candidates, err := s.m.pg.ProfilesWithKeysByFormats(apiKeyScopeFormats(format)...)
	if err != nil {
		return ""
	}
	for _, cand := range candidates {
		if k := strings.TrimSpace(cand.APIKey); k != "" &&
			sameAPIKeyScope(format, baseURL, cand.Format, cand.BaseURL) &&
			sameLLMProxy(proxy, cand.Proxy) {
			return k
		}
	}
	return ""
}

// backfillKeylessSiblingProfiles writes p.APIKey onto existing keyless siblings
// in the same API key scope and compatible proxy. Never overwrites a non-empty key.
func (s *Server) backfillKeylessSiblingProfiles(p *db.LLMProfile) {
	if s == nil || s.m == nil || s.m.pg == nil || p == nil || strings.TrimSpace(p.APIKey) == "" {
		return
	}
	siblings, err := s.m.pg.KeylessProfilesByFormats(apiKeyScopeFormats(p.Format)...)
	if err != nil {
		return
	}
	for _, cand := range siblings {
		if cand.ID == p.ID {
			continue
		}
		if !sameAPIKeyScope(cand.Format, cand.BaseURL, p.Format, p.BaseURL) || !sameLLMProxy(cand.Proxy, p.Proxy) {
			continue
		}
		if err := s.m.pg.SetProfileAPIKeyIfEmpty(cand.ID, p.APIKey); err != nil {
			log.Printf("[llm-profile] backfill sibling #%d api_key failed: %v", cand.ID, err)
		}
	}
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.cachedAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM not configured" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if c != nil && c.AgentKey == db.FindingRetestAgentKey && c.LLMProfileID != nil && *c.LLMProfileID > 0 {
		if pa := s.chatAgentForProfile(*c.LLMProfileID); pa != nil {
			return pa
		}
	}
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(*eff); pa != nil {
			ca = pa
		}
	}
	return ca
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "No LLM configured yet: go to System → LLM Profiles to add one"
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "No active LLM profile: activate one under System → LLM Profiles, or pick one for this conversation"
		}
	}
	return "LLM not ready for chat: check that System → LLM Profiles has a usable, activated profile"
}

// providerForProfile returns a cached provider+cfg for a profile id, so every agent
// bound/pinned to the same profile shares one provider instance (one rate limiter).
// ok=false when the profile is missing/invalid → caller falls back to the global pair.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	s.provCacheMu.Lock()
	if e := s.provByProfile[id]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	// Wrap with recorder, tagged with this profile's name.
	if p, _ := s.m.pg.ProfileByID(id); p != nil {
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled)
		prov = bindSideProvider(prov, cfg, id, p.Name)
	}
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfile(id)
	}
	if e := s.provByProfile[id]; e != nil { // lost the race → keep the winner
		prov, cfg = e.prov, e.cfg
	} else {
		if s.provByProfile == nil {
			s.provByProfile = map[int64]*provEntry{}
		}
		s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built provider for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	cached := s.profChatAgents[id]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok {
		return nil
	}
	ca := s.newConfiguredChatAgent(s.wrapChatProvider(fmt.Sprintf("chat-profile-%d", id), s.poolForBinding(id, prov, cfg), id, cfg.Retry), cfg)
	s.profMu.Lock()
	if ex := s.profChatAgents[id]; ex != nil {
		ca = ex
	} else {
		if s.profChatAgents == nil {
			s.profChatAgents = map[int64]*agent.ChatAgent{}
		}
		s.profChatAgents[id] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileChatAgents drops cached per-profile ChatAgents without
// discarding cached provider rate limiters (used when runtime settings such as
// proxy, traffic capture, or web search change).
func (s *Server) invalidateProfileChatAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.invalidateProfileChatAgents()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[int64]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) providerCacheGen() uint64 {
	s.provCacheMu.Lock()
	gen := s.provCacheGen
	s.provCacheMu.Unlock()
	return gen
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSideRoutes(mux)
	s.registerFindingTraffic(mux)
	regCRUD := func(base string, list, create, update, del, toggle http.HandlerFunc) {
		mux.HandleFunc("GET "+base, list)
		mux.HandleFunc("POST "+base, create)
		mux.HandleFunc("PUT "+base+"/{id}", update)
		mux.HandleFunc("DELETE "+base+"/{id}", del)
		if toggle != nil {
			mux.HandleFunc("POST "+base+"/{id}/toggle", toggle)
		}
	}
	regCRUD("/api/intercept/rules", s.interceptListRules, s.interceptCreateRule, s.interceptUpdateRule, s.interceptDeleteRule, s.interceptToggleRule)
	regCRUD("/api/traffic/rewrite-rules", s.rewriteListRules, s.rewriteCreateRule, s.rewriteUpdateRule, s.rewriteDeleteRule, s.rewriteToggleRule)
	regCRUD("/api/traffic/hooks", s.tamperListHooks, s.tamperCreateHook, s.tamperUpdateHook, s.tamperDeleteHook, s.tamperToggleHook)
	regCRUD("/api/asset-intercept/rules", s.assetInterceptListRules, s.assetInterceptCreateRule, s.assetInterceptUpdateRule, s.assetInterceptDeleteRule, s.assetInterceptToggleRule)
	for _, rt := range []struct {
		p string
		h http.HandlerFunc
	}{
		// Auth (exempt from JWT in requireAuth)
		{"GET /api/auth/status", s.authStatus}, {"POST /api/auth/init", s.authInit}, {"POST /api/auth/login", s.authLogin}, {"POST /api/auth/local", s.authLocal}, {"POST /api/auth/change-password", s.authChangePassword},
		// Health / telemetry / logs / WS
		{"GET /api/health", s.health}, {"GET /api/ready", s.ready}, {"GET /api/stats", s.stats},
		{"GET /api/logs", s.getLogs}, {"GET /api/logs/history", s.getLogsHistory}, {"GET /api/logs/stream", s.streamLogs}, {"GET /api/ws", s.wsStream},
		// Tasks, categories, templates, archives
		{"GET /api/tasks", s.listTasks}, {"POST /api/tasks", s.createTask}, {"GET /api/skill-gaps", s.skillGaps},
		{"GET /api/task-categories", s.pgListTaskCategories}, {"POST /api/task-categories", s.pgCreateTaskCategory}, {"PATCH /api/task-categories/{id}", s.pgRenameTaskCategory}, {"DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory},
		{"POST /api/tasks/category/batch", s.updateTasksCategoryBatch}, {"POST /api/tasks/control/batch", s.controlTasksBatch},
		{"GET /api/task-templates", s.pgListTaskTemplates}, {"POST /api/task-templates", s.pgCreateTaskTemplate}, {"PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate}, {"DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate},
		{"GET /api/tasks/{id}", s.getTask}, {"PATCH /api/tasks/{id}", s.updateTaskMetadata}, {"DELETE /api/tasks/{id}", s.pgDeleteTask},
		{"GET /api/tasks/{id}/outcome", s.taskOutcome}, {"GET /api/tasks/{id}/lessons", s.taskLessons}, {"POST /api/tasks/{id}/lessons/extract", s.extractTaskLessons}, {"PATCH /api/tasks/{id}/category", s.updateTaskCategory},
		{"GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules}, {"POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule}, {"PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule}, {"DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule}, {"POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule},
		{"GET /api/tasks/{id}/target-pins", s.taskListTargetPins}, {"POST /api/tasks/{id}/target-pins/{pid}/revoke", s.taskRevokeTargetPin},
		{"GET /api/task-archives", s.listTaskArchives}, {"GET /api/task-archives/{id}", s.getTaskArchive}, {"POST /api/tasks/{id}/archive", s.queueTaskArchive}, {"POST /api/tasks/archive/batch", s.queueTaskArchivesBatch},
		{"POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore}, {"POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch}, {"DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete}, {"POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch},
		{"GET /api/tasks/{id}/credentials", s.listTaskCredentials}, {"POST /api/tasks/{id}/credentials", s.addTaskCredential}, {"DELETE /api/tasks/{id}/credentials/{cid}", s.deleteTaskCredential},
		{"GET /api/tasks/{id}/coverage", s.taskCoverage}, {"GET /api/tasks/{id}/kb-telemetry", s.taskKBTelemetry}, {"GET /api/tasks/{id}/kb-outcomes", s.taskKBOutcomes}, {"GET /api/kb/outcomes", s.globalKBOutcomes}, {"GET /api/tasks/{id}/egress", s.taskEgressTelemetry}, {"GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph},
		{"GET /api/tasks/{id}/asset-refs", s.taskAssetRefs}, {"POST /api/tasks/{id}/assets", s.attachTaskAssets}, {"DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset}, {"GET /api/tasks/{id}/intent-assets", s.taskIntentAssets},
		{"GET /api/tasks/{id}/scope", s.taskScopeList}, {"POST /api/tasks/{id}/scope", s.taskScopeAdd}, {"DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete},
		{"GET /api/tasks/{id}/goals", s.listGoals}, {"POST /api/tasks/{id}/goals", s.addGoal}, {"PATCH /api/tasks/{id}/goals/{gid}", s.editGoal}, {"DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal},
		{"GET /api/tasks/{id}/constraints", s.listConstraints}, {"POST /api/tasks/{id}/constraints", s.addConstraint}, {"PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint}, {"DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint},
		{"POST /api/tasks/{id}/control", s.control}, {"PUT /api/tasks/{id}/stop-loss", s.updateTaskStopLoss}, {"POST /api/tasks/{id}/stop-loss/resume", s.resumeStopLossTask},
		{"PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles}, {"PUT /api/tasks/{id}/workers", s.updateTaskWorkers}, {"GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler},
		{"POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent}, {"POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage}, {"POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent}, {"POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked},
		{"POST /api/active", s.setActive},
		// Workspace & local directory autocomplete
		{"GET /api/workspace/list", s.wsList}, {"GET /api/workspace/read", s.wsRead}, {"POST /api/workspace/write", s.wsWrite}, {"POST /api/workspace/mkdir", s.wsMkdir}, {"DELETE /api/workspace/delete", s.wsDelete}, {"GET /api/workspace/download", s.wsDownload}, {"POST /api/workspace/upload", s.wsUpload},
		{"GET /api/fs/complete", s.fsComplete},
		// Assets & Companies
		{"GET /api/assets", s.listAssets}, {"GET /api/assets/counts", s.assetCounts}, {"POST /api/assets", s.insertAssetsWithSecrag}, {"DELETE /api/assets", s.deleteAssets},
		{"GET /api/companies", s.listCompanies}, {"POST /api/companies", s.createCompany}, {"GET /api/companies/{id}", s.getCompany}, {"DELETE /api/companies/{id}", s.deleteCompany}, {"POST /api/companies/{id}/scope", s.addCompanyScope}, {"POST /api/companies/reattribute", s.reattribute},
		// Exploration & Findings
		{"GET /api/exploration/frontier", s.frontier}, {"GET /api/exploration/findings", s.findings}, {"GET /api/exploration/findings/groups", s.findingGroups},
		{"GET /api/exploration/findings/asset-tree", s.findingAssetTree}, {"GET /api/exploration/findings/stats", s.findingStats}, {"GET /api/exploration/findings/export", s.findingsExport},
		{"GET /api/exploration/findings/{id}", s.getFinding}, {"GET /api/exploration/findings/{id}/lineage", s.findingLineage}, {"POST /api/exploration/findings/{id}/deepen", s.deepenFinding},
		{"GET /api/exploration/findings/{id}/retests", s.listFindingRetests}, {"GET /api/exploration/findings/retests/active", s.listActiveFindingRetests}, {"POST /api/exploration/findings/{id}/retests", s.startFindingRetest},
		{"POST /api/exploration/findings/{id}/verify", s.verifyFinding}, {"POST /api/exploration/findings/bulk-verify", s.bulkVerifyFindings}, {"PATCH /api/exploration/findings/{id}", s.patchFinding},
		{"POST /api/exploration/findings/{id}/export-playbook", s.exportFindingPlaybook}, {"DELETE /api/exploration/findings/{id}/export-playbook", s.deleteFindingPlaybook}, {"POST /api/exploration/findings/bulk-export-playbooks", s.bulkExportFindingPlaybooks},
		{"POST /api/exploration/findings/bulk-status", s.bulkPatchFindingStatus}, {"POST /api/exploration/findings/bulk-report-state", s.bulkPatchFindingReportState}, {"DELETE /api/exploration/findings/{id}", s.deleteFinding},
		{"GET /api/exploration/intents", s.intents}, {"GET /api/exploration/graph", s.explorationGraph}, {"GET /api/exploration/nodes", s.explorationNodes},
		{"GET /api/exploration/activity", s.activity}, {"GET /api/exploration/activity/history", s.activityHistory}, {"GET /api/exploration/activity/stream", s.streamActivity}, {"GET /api/exploration/activity/{seq}", s.activityDetail},
		{"GET /api/exploration/main-sessions", s.mainSessions}, {"POST /api/exploration/main-session/new", s.newMainSession},
		{"GET /api/exploration/tokens", s.tokenStats}, {"GET /api/tokens/daily", s.tokenDailyStats}, {"GET /api/tokens/conversations", s.conversationTokens}, {"GET /api/tokens/usage", s.pgUsageStats},
		// Audit, Traffic, Commands, Settings, Notify, Report, Chat
		{"GET /api/audit", s.getAudit}, {"POST /api/gc", s.gc},
		{"GET /api/traffic", s.getTraffic}, {"GET /api/traffic/hosts", s.getTrafficHosts}, {"DELETE /api/traffic", s.deleteTraffic}, {"DELETE /api/traffic/hosts", s.deleteTrafficHosts}, {"DELETE /api/traffic/all", s.deleteAllTraffic},
		{"GET /api/traffic/exchange", s.getTrafficExchange}, {"GET /api/traffic/stream", s.getTrafficStream}, {"GET /api/traffic/blob", s.getTrafficBlob},
		{"POST /api/traffic/ingest", s.ingestTrafficWithSecrag}, {"POST /api/traffic/replay", s.replayTraffic}, {"POST /api/traffic/import/har", s.importTrafficHAR}, {"GET /api/traffic/export/har", s.exportTrafficHAR},
		{"GET /api/traffic/hooks/{id}/versions", s.tamperListHookVersions}, {"POST /api/traffic/hooks/{id}/rollback", s.tamperRollbackHook}, {"POST /api/traffic/hooks/dry-run", s.tamperDryRunHook},
		{"GET /api/commands", s.pgListCommands}, {"GET /api/commands/stats", s.pgToolStats},
		{"GET /api/llm", s.getLLM}, {"POST /api/llm", s.setLLM}, {"POST /api/llm/test", s.testLLM},
		{"GET /api/llm/records", s.pgListLLMRecords}, {"GET /api/llm/context/summary", s.pgLLMContextSummary}, {"DELETE /api/llm/records", s.pgDeleteLLMRecords}, {"GET /api/llm/records/tasks", s.pgLLMTasks}, {"GET /api/llm/records/by-model", s.pgTokenByModel}, {"GET /api/llm/records/{id}", s.pgGetLLMRecord},
		{"GET /api/settings", s.getSettings}, {"PUT /api/settings", s.putSettings}, {"GET /api/settings/noise", s.noiseStatus}, {"POST /api/settings/web-search/test", s.testWebSearch}, {"POST /api/settings/python/detect", s.pgDetectPython},
		{"GET /api/notify/meta", s.notifyMeta}, {"GET /api/notify/channels", s.notifyListChannels}, {"POST /api/notify/channels", s.notifyCreateChannel}, {"PATCH /api/notify/channels/{id}", s.notifyUpdateChannel}, {"DELETE /api/notify/channels/{id}", s.notifyDeleteChannel}, {"POST /api/notify/channels/{id}/test", s.notifyTestChannel}, {"GET /api/notify/deliveries", s.notifyListDeliveries}, {"POST /api/notify/deliveries/{id}/retry", s.notifyRetryDelivery},
		{"GET /api/report", s.getReport}, {"GET /api/chat/mentions", s.searchChatMentions}, {"POST /api/chat", s.chat}, {"POST /api/chat/upload", s.chatUpload}, {"GET /api/tasks/{id}/chat/status", s.taskChatStatus}, {"POST /api/tasks/{id}/chat/stop", s.stopChat},
		// Conversations
		{"GET /api/conversations", s.pgListConversations}, {"POST /api/conversations", s.pgCreateConversation}, {"POST /api/conversations/delete/batch", s.pgDeleteConversationsBatch},
		{"PATCH /api/conversations/{id}", s.pgRenameConversation}, {"PATCH /api/conversations/{id}/profile", s.pgUpdateConversation}, {"DELETE /api/conversations/{id}", s.pgDeleteConversation},
		{"GET /api/conversations/{id}/messages", s.pgConversationMessages}, {"GET /api/conversations/{id}/stream", s.pgStreamConversation}, {"POST /api/conversations/{id}/messages", s.pgSendConversationMessage}, {"POST /api/conversations/{id}/stop", s.pgStopConversation}, {"GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail},
		{"GET /api/conversations/{id}/target-pins", s.convListTargetPins}, {"POST /api/conversations/{id}/target-pins/{pid}/revoke", s.convRevokeTargetPin},
		// Agents, Prompts, Triggers, Tools, MCP, Sync
		{"GET /api/agents", s.pgListAgents}, {"POST /api/agents", s.pgCreateAgent}, {"GET /api/agents/{key}", s.pgGetAgent}, {"PATCH /api/agents/{key}", s.pgUpdateAgent}, {"DELETE /api/agents/{key}", s.pgDeleteAgent},
		{"PUT /api/agents/{key}/config", s.pgSaveAgentConfig}, {"PUT /api/agents/{key}/prompt", s.pgSavePrompt}, {"POST /api/agents/{key}/prompt/reset", s.pgResetPrompt}, {"POST /api/agents/{key}/prompt/rollback", s.rollbackAgentPrompt},
		{"PUT /api/agents/{key}/wrapup", s.pgSaveWrapup}, {"POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup}, {"PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup}, {"POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup},
		{"GET /api/agents/{key}/triggers", s.pgListTriggers}, {"POST /api/agents/{key}/triggers", s.pgCreateTrigger}, {"PATCH /api/triggers/{id}", s.pgUpdateTrigger}, {"DELETE /api/triggers/{id}", s.pgDeleteTrigger},
		{"GET /api/agents/{key}/prompts", s.pgListPromptVersions}, {"GET /api/agents/{key}/variables", s.pgPromptVars}, {"POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt}, {"GET /api/agents/{key}/visibility", s.pgGetAgentVisibility}, {"PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility},
		{"GET /api/tools", s.pgListTools}, {"PUT /api/tools/{key}", s.pgUpdateTool}, {"POST /api/tools/custom", s.pgCreateCustomTool}, {"POST /api/tools/custom/test", s.pgTestCustomTool}, {"PUT /api/tools/custom/{key}", s.pgUpdateCustomTool}, {"DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool}, {"POST /api/tools/{key}/reset", s.pgResetTool},
		{"GET /api/mcp", s.pgListMCP}, {"POST /api/mcp", s.pgSaveMCP}, {"DELETE /api/mcp/{id}", s.pgDeleteMCP}, {"GET /api/mcp/{id}/tools", s.pgMCPTools}, {"POST /api/mcp/{id}/refresh", s.pgRefreshMCP}, {"POST /api/mcp/{id}/test", s.pgTestMCP}, {"POST /api/mcp/{id}/reset-circuit", s.pgResetMCPCircuit}, {"POST /api/mcp/{id}/call", s.pgCallMCPTool},
		{"GET /api/sync/scopesentry/status", s.syncSSStatus}, {"POST /api/sync/scopesentry/datasource", s.syncSSDatasource}, {"GET /api/sync/scopesentry/projects", s.syncSSProjects}, {"GET /api/sync/scopesentry/tasks", s.syncSSTasks}, {"POST /api/sync/scopesentry/sync", s.syncSSRun},
		// Skills & Visibility
		{"GET /api/skills", s.fsListSkills}, {"POST /api/skills", s.fsCreateSkill}, {"POST /api/skills/upload", s.fsUploadSkill}, {"DELETE /api/skills/{name}", s.fsDeleteSkill},
		{"GET /api/skills/missing", s.fsMissingSkills}, {"GET /api/skills/{name}/usage", s.fsSkillUsage}, {"PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta}, {"POST /api/skills/{name}/dirs", s.fsCreateDir}, {"GET /api/skills/{name}/files", s.fsListFiles},
		{"GET /api/skills/{name}/files/{file...}", s.fsReadFile}, {"PUT /api/skills/{name}/files/{file...}", s.fsWriteFile}, {"DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath},
		{"GET /api/visibility/{kind}/{id}", s.pgResourceVisibility}, {"POST /api/visibility/toggle", s.pgToggleVisibility}, {"GET /api/visibility/skill/{name}", s.pgSkillVisibility}, {"POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility},
		// LLM Profiles & OAuth
		{"GET /api/llm/profiles", s.pgListProfiles}, {"POST /api/llm/profiles", s.pgSaveProfile}, {"DELETE /api/llm/profiles/{id}", s.pgDeleteProfile}, {"POST /api/llm/profiles/active", s.pgActivateProfile},
		{"GET /api/llm/retry-policy", s.pgGetLLMRetryPolicy}, {"POST /api/llm/retry-policy", s.pgSaveLLMRetryPolicy}, {"GET /api/llm/pool", s.pgLLMPoolStatus}, {"POST /api/llm/pool/reset", s.pgLLMPoolReset},
		{"POST /api/llm/models", s.pgListModels}, {"POST /api/llm/model-spec", s.pgLookupModelSpec},
		{"GET /api/llm/oauth/status", s.oauthStatus}, {"POST /api/llm/oauth/start", s.oauthStart}, {"POST /api/llm/oauth/complete", s.oauthComplete}, {"POST /api/llm/oauth/logout", s.oauthLogout},
		// Intercept approval & Target gate
		{"GET /api/intercept/pending", s.interceptListPending}, {"GET /api/intercept/pending/{id}", s.interceptGetOne}, {"POST /api/intercept/pending/{id}/decide", s.interceptDecide}, {"POST /api/intercept/pending/batch-decide", s.interceptBatchDecide}, {"POST /api/intercept/pending/{id}/always-allow", s.interceptAlwaysAllow},
		{"GET /api/intercept/history", s.interceptHistory}, {"GET /api/intercept/history/{id}", s.interceptDetail}, {"GET /api/intercept/history/{id}/execution", s.interceptExecution}, {"GET /api/intercept/task/{taskID}", s.interceptListTaskItems},
		{"GET /api/intercept/tool-config", s.interceptGetToolConfig}, {"PUT /api/intercept/tool-config", s.interceptSetToolConfig},
		{"GET /api/target-gate/exemptions", s.targetGateGetExemptions}, {"PUT /api/target-gate/exemptions", s.targetGateSetExemptions}, {"GET /api/target-gate/exemptions/history", s.targetGateExemptionHistory},
		{"GET /api/intercept/judge", s.interceptGetJudgeConfig}, {"PUT /api/intercept/judge", s.interceptSetJudgeConfig}, {"GET /api/intercept/judge/usage", s.interceptJudgeUsage},
	} {
		mux.HandleFunc(rt.p, rt.h)
	}
	root := http.NewServeMux()
	root.Handle("/api/", corsWithProxies(s.trustedProxies, s.requireAuth(mux)))
	webui := s.webuiHandler()
	root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'; img-src 'self' data: blob:")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "same-origin")
		webui.ServeHTTP(w, r)
	})
	return limitRequestBody(gzipMiddleware(root))
}

// --- handlers ---

// health answers without a token (requireAuth exempts it), but only a caller
// with a valid token gets the service name and version; the web UI's top bar
// reads the version, and sends its token.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Artex-Service", "artex")
	if !s.sessionOK(extractToken(r)) {
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	out := map[string]any{"ok": true, "service": "artex", "version": BuildVersion}
	// Opt-in only (ARTEX_UPDATE_CHECK); off, this returns "" without any request.
	if latest := updates.newerVersion(r.Context(), time.Now(), BuildVersion); latest != "" {
		out["latest_version"] = latest
	}
	writeJSON(w, 200, out)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"engine_mode": "idle", "llm_configured": s.engine.Ready()}
	if tr := s.m.Traffic(); tr != nil {
		out["traffic"], out["traffic_enabled"] = tr.CountFast(), true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"], out["asset_counts"] = total, counts
	}
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out)
		return
	}
	ready := s.engine.ReadyFor(t)
	st, _ := t.Store.Stats()
	out["llm_configured"], out["exploration"] = ready, st
	inFlight, goalsTotal, goalsMet, _ := t.Store.QuickCounts()
	last, paused, activeCalls := s.engine.LastActivity(t.ID), s.engine.IsPaused(t.ID), s.engine.ActiveLLMCalls(t.ID)
	running := ready && s.engine.Started(t.ID) && !paused
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode
	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal, "running": running, "paused": paused,
		"engine_mode": engineMode, "in_flight": inFlight, "llm_in_flight": activeCalls,
		"last_activity": last, "stalled": stalled, "goals_total": goalsTotal, "goals_met": goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, err := s.m.PG().TaskListMetricsAll()
	if err != nil {
		log.Printf("[tasks] list metrics query failed — metrics zeroed: %v", err)
	}
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	globalWorkers := s.m.Workers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		if dto.MaxWorkers > 0 {
			dto.EffectiveWorkers = dto.MaxWorkers
		} else {
			dto.EffectiveWorkers = globalWorkers
		}
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		s.applyTaskMetrics(&dto, t, metrics[t.ExpID])
		dtos = append(dtos, dto)
	}
	writeJSONETag(w, r, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) taskDTO(t *Task) TaskDTO {
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	if s != nil && s.engine != nil {
		dto.EffectiveWorkers = s.engine.effectiveTaskWorkers(t)
	} else if dto.MaxWorkers <= 0 {
		dto.EffectiveWorkers = defaultWorkers
	}
	return dto
}

// applyTaskMetrics fills the aggregate DTO fields (tokens, goal progress,
// running intents, findings, last activity) from the list-metrics query so the
// detail and list endpoints report identical numbers. A zero metric leaves the
// DTO zeroed, which is why callers log the query error instead of assuming it.
func (s *Server) applyTaskMetrics(dto *TaskDTO, t *Task, metric db.TaskListMetrics) {
	dto.Tokens = tokenTotalDTO(metric.Tokens)
	// prefer the live in-memory heartbeat (fresher) and fall back to the
	// persisted max activity time (survives restarts) for run-duration display.
	dto.LastActivity = metric.LastActivity
	if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
		dto.LastActivity = live
	}
	dto.GoalsTotal = metric.Goals.Total
	dto.GoalsMet = metric.Goals.Met
	dto.InFlight = metric.RunningIntents
	dto.EngineMode = s.taskEngineMode(t, dto.InFlight, dto.LastActivity)
	dto.Findings = FindingSeverityDTO{
		Critical: metric.Findings.Critical,
		High:     metric.Findings.High,
		Medium:   metric.Findings.Medium,
		Low:      metric.Findings.Low,
	}
}

func (s *Server) taskEngineMode(t *Task, inFlight int, last int64) string {
	if s == nil || s.engine == nil || t == nil {
		return "idle"
	}
	paused := s.engine.IsPaused(t.ID)
	if paused {
		return "paused"
	}
	started := s.engine.Started(t.ID)
	if !started {
		return "idle"
	}
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	if activeCalls > 0 {
		return "exploring"
	}
	if inFlight > 0 && last > 0 && time.Now().Unix()-last > 120 && s.engine.ReadyFor(t) {
		return "stalled"
	}
	return "idle"
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		ID string `json:"id"`
	}](w, r, 0)
	if !ok {
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	if t, ok := s.m.Task(req.ID); ok {
		lc := t.lifecycleSnapshot()
		if !lc.Queued && !isTerminalStatus(lc.Status) && !lc.Paused {
			if s.engine.Started(t.ID) {
				s.engine.Run(s.ctx, t)
			} else if hasGoal, err := t.Store.HasAnyGoal(); err == nil && hasGoal {
				s.engine.Run(s.ctx, t)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		Action string `json:"action"`
	}](w, r, 0)
	if !ok {
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, done, ok := s.withTaskOp(w, r, "control intents")
	if !ok {
		return
	}
	defer done()
	iid, ok := requirePathID(w, r, "iid", "intent id")
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
		Mode   string `json:"mode"`
	}](w, r, 0)
	if !ok {
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}
	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, done, ok := s.withTaskOp(w, r, "rerun intents")
	if !ok {
		return
	}
	defer done()
	iid, ok := requirePathID(w, r, "iid", "intent id")
	if !ok {
		return
	}
	before, err := t.Store.GetNode(iid)
	if checkErr(w, err) {
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if checkErr(w, err) {
		return
	}
	if !reopened {
		writeErr(w, 409, "intent is not in a rerunnable state (only blocked/exhausted/stopped can be rerun)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s intent #%d reopened (rerun)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, done, ok := s.withTaskOp(w, r, "rerun intents")
	if !ok {
		return
	}
	defer done()
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if checkErr(w, err) {
		return
	}
	var before []*db.Node
	for _, intent := range intents {
		if intent.State == "blocked" {
			cp := *intent
			before = append(before, &cp)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if checkErr(w, err) {
		return
	}
	queued := false
	if n > 0 {
		if queued, err = s.admitTask(t, "resume"); err != nil {
			var rollbackErrors []string
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s batch-reopened %d blocked intents", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            maskedSecret(s.llmCfg.Proxy),
		"proxy_set":        s.llmCfg.Proxy != "",
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}](w, r, 0)
	if !ok {
		return
	}
	if strings.EqualFold(strings.TrimSpace(req.Provider), "anthropic-oauth") {
		writeErr(w, 400, `direct Anthropic OAuth ("anthropic-oauth") has been removed; use "claude-cli" instead`)
		return
	}
	if isMaskedSecret(req.Proxy) {
		s.cfgMu.Lock()
		global := s.llmCfg
		s.cfgMu.Unlock()
		if strings.TrimSpace(global.Proxy) == "" {
			writeErr(w, 400, "proxy is a masked placeholder but no stored proxy to keep; enter the proxy or clear it")
			return
		}
		if !sameAPIKeyScope(req.Provider, req.BaseURL, global.Provider(), global.BaseURL) {
			writeErr(w, 400, "the stored proxy is only valid for its original endpoint; re-enter proxy when changing provider or base_url")
			return
		}
		req.Proxy = global.Proxy
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute, cfg.ThinkingType, cfg.ReasoningEffort = req.RatePerSecond, req.RatePerMinute, req.ThinkingType, req.ReasoningEffort
	thinkingProf := db.LLMProfile{
		Format:          cfg.Provider(),
		Model:           cfg.Model,
		ThinkingType:    cfg.ThinkingType,
		ReasoningEffort: cfg.ReasoningEffort,
	}
	if err := validateProfileThinking(&thinkingProf); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg.ThinkingType, cfg.ThinkingBudget, cfg.ThinkingDisplay, cfg.ReasoningEffort = thinkingProf.ThinkingType, thinkingProf.ThinkingBudget, thinkingProf.ThinkingDisplay, thinkingProf.ReasoningEffort
	if k := req.ContextWindowK; k > 0 {
		if k >= 8192 {
			k = (k + 500) / 1000
		}
		cfg.ContextWindowK = min(k, 2000)
	}
	if cfg.OAuthProvider() != "" {
		cfg.APIKey = ""
		if strings.TrimSpace(cfg.BaseURL) != "" && !sameLLMEndpoint(cfg.Provider(), cfg.BaseURL, cfg.Provider(), "") {
			writeErr(w, 400, "OAuth credentials are only sent to the canonical provider endpoint; custom base_url is not allowed")
			return
		}
		if !s.attachOAuth(&cfg) {
			writeErr(w, 400, "OAuth account is not signed in; click Sign in first")
			return
		}
	}
	guard := newModelURLGuard(s)
	if cfg.Format != agent.FormatAntigravity && cfg.Format != agent.FormatClaudeCLI && cfg.Format != agent.FormatQoderCLI && strings.TrimSpace(req.BaseURL) != "" {
		if _, _, _, err := guard.validateURLSyntax(cfg.BaseURL, "base_url", false); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if strings.TrimSpace(cfg.Proxy) != "" {
		if _, _, _, err := guard.validateURLSyntax(cfg.Proxy, "proxy", true); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		s.cfgMu.Lock()
		global := s.llmCfg
		s.cfgMu.Unlock()
		if global.APIKey != "" {
			if !sameLLMEndpoint(req.Provider, req.BaseURL, global.Provider(), global.BaseURL) || !sameLLMProxy(req.Proxy, global.Proxy) {
				writeErr(w, 400, "the saved API key is only valid for its original endpoint and proxy; re-enter api_key when changing provider, base_url, or proxy")
				return
			}
			cfg.APIKey = global.APIKey
		}
	}
	if cfg.APIKey == "" && cfg.NeedsAPIKey() {
		writeErr(w, 400, "api_key required")
		return
	}
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	loadedCfg, ok := s.loadLLMConfig()
	if !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(loadedCfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", loadedCfg.Provider(), loadedCfg.Model)
	s.getLLM(w, r)
}

func pickTrimStr(p *string, fallback string) string {
	if p != nil {
		return strings.TrimSpace(*p)
	}
	return strings.TrimSpace(fallback)
}

func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		Provider         string  `json:"provider"`
		Model            string  `json:"model"`
		BaseURL          *string `json:"base_url"`
		Proxy            *string `json:"proxy"`
		APIKey           string  `json:"api_key"`
		ThinkingType     *string `json:"thinking_type"`
		ThinkingBudget   *int    `json:"thinking_budget"`
		ThinkingDisplay  *string `json:"thinking_display"`
		ReasoningEffort  *string `json:"reasoning_effort"`
		ProfileID        *int64  `json:"profile_id"`
		Streaming        *bool   `json:"streaming"`
		SessionHeaderKey *string `json:"session_header_key"`
		UserAgent        *string `json:"user_agent"`
		MaxTokensField   *string `json:"max_tokens_field"`
	}](w, r, 0)
	if !ok {
		return
	}
	var stored *db.LLMProfile
	if req.ProfileID != nil {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil {
			stored = p
		}
	}
	var fb db.LLMProfile
	if stored != nil {
		fb = *stored
		if strings.TrimSpace(req.Provider) == "" {
			req.Provider = stored.Format
		}
		if strings.TrimSpace(req.Model) == "" {
			req.Model = stored.Model
		}
		if req.Streaming == nil {
			st := stored.Streaming
			req.Streaming = &st
		}
	}
	baseURL := pickTrimStr(req.BaseURL, fb.BaseURL)
	proxy := ""
	if stored != nil && sameAPIKeyScope(req.Provider, baseURL, stored.Format, stored.BaseURL) {
		proxy = stored.Proxy
	}
	if req.Proxy != nil {
		if isMaskedSecret(*req.Proxy) {
			if stored != nil {
				if strings.TrimSpace(stored.Proxy) == "" {
					writeJSON(w, 200, map[string]any{"ok": false, "error": "proxy is a masked placeholder but no stored proxy to keep; enter the proxy or clear it"})
					return
				}
				if !sameAPIKeyScope(req.Provider, baseURL, stored.Format, stored.BaseURL) {
					writeJSON(w, 200, map[string]any{"ok": false, "error": "the stored proxy is only valid for its original endpoint; re-enter proxy when changing provider or base_url"})
					return
				}
				proxy = stored.Proxy
			} else {
				s.cfgMu.Lock()
				global := s.llmCfg
				s.cfgMu.Unlock()
				if strings.TrimSpace(global.Proxy) == "" {
					writeJSON(w, 200, map[string]any{"ok": false, "error": "proxy is a masked placeholder but no stored proxy to keep; enter the proxy or clear it"})
					return
				}
				if !sameAPIKeyScope(req.Provider, baseURL, global.Provider(), global.BaseURL) {
					writeJSON(w, 200, map[string]any{"ok": false, "error": "the stored proxy is only valid for its original endpoint; re-enter proxy when changing provider or base_url"})
					return
				}
				proxy = global.Proxy
			}
		} else {
			proxy = strings.TrimSpace(*req.Proxy)
		}
	}
	thinkingBudget := fb.ThinkingBudget
	if req.ThinkingBudget != nil {
		thinkingBudget = *req.ThinkingBudget
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, baseURL, req.APIKey, proxy)
	cfg.ThinkingType = pickTrimStr(req.ThinkingType, fb.ThinkingType)
	cfg.ThinkingBudget = thinkingBudget
	cfg.ThinkingDisplay = pickTrimStr(req.ThinkingDisplay, fb.ThinkingDisplay)
	cfg.ReasoningEffort = pickTrimStr(req.ReasoningEffort, fb.ReasoningEffort)
	if mtf := pickTrimStr(req.MaxTokensField, fb.MaxTokensField); req.Provider == "openai" && mtf == llm.MaxTokensFieldCompletion {
		cfg.MaxTokensField = mtf
	}
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	cfg.SessionHeaderKey = pickTrimStr(req.SessionHeaderKey, fb.SessionHeaderKey)
	ua, err := agent.ValidateUserAgent(pickTrimStr(req.UserAgent, fb.UserAgent))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg.UserAgent = ua
	guard := newModelURLGuard(s)
	var proxyURL *url.URL
	if strings.TrimSpace(proxy) != "" {
		var pErr error
		if proxyURL, pErr = guard.validateURL(r.Context(), proxy, "proxy"); pErr != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "error": pErr.Error()})
			return
		}
	}
	isCLIProvider := cfg.Format == agent.FormatAntigravity || cfg.Format == agent.FormatClaudeCLI || cfg.Format == agent.FormatQoderCLI
	if !isCLIProvider {
		if cfg.Format == agent.FormatOllama && strings.TrimSpace(baseURL) == "" {
			allowDefaultOllamaDial(guard)
		} else if targetURL := strings.TrimSpace(cfg.BaseURL); targetURL != "" {
			if _, uErr := guard.validateURL(r.Context(), targetURL, "endpoint"); uErr != nil {
				writeJSON(w, 200, map[string]any{"ok": false, "error": uErr.Error()})
				return
			}
		}
	}
	if cfg.OAuthProvider() != "" {
		if baseURL != "" && !sameLLMEndpoint(req.Provider, baseURL, req.Provider, "") {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "OAuth credentials are only sent to the canonical provider endpoint; custom base_url is not allowed"})
			return
		}
		if !s.attachOAuth(&cfg) {
			writeJSON(w, 200, map[string]any{"ok": false, "error": "OAuth account is not signed in; click Sign in first"})
			return
		}
	} else {
		withheld := false
		if stored != nil && cfg.APIKey == "" {
			if sameAPIKeyScope(req.Provider, baseURL, stored.Format, stored.BaseURL) && sameLLMProxy(proxy, stored.Proxy) {
				cfg.APIKey = strings.TrimSpace(stored.APIKey)
			} else if strings.TrimSpace(stored.APIKey) != "" {
				withheld = true
			}
		}
		if cfg.APIKey == "" {
			s.cfgMu.Lock()
			global := s.llmCfg
			s.cfgMu.Unlock()
			if global.APIKey != "" {
				if sameAPIKeyScope(req.Provider, baseURL, global.Provider(), global.BaseURL) && sameLLMProxy(proxy, global.Proxy) {
					cfg.APIKey = global.APIKey
				} else {
					withheld = true
				}
			}
		}
		if cfg.APIKey == "" && cfg.NeedsAPIKey() && !withheld {
			cfg.APIKey = s.findEndpointAPIKey(req.Provider, baseURL, proxy)
		}
		if cfg.APIKey == "" && cfg.NeedsAPIKey() {
			msg := "no API key provided"
			if withheld {
				msg = "no API key provided: the saved key is only sent to the endpoint and proxy it was saved for; enter the key to test a different base URL, provider, or proxy"
			}
			writeJSON(w, 200, map[string]any{"ok": false, "error": msg})
			return
		}
	}
	httpClient, cleanup := s.newGuardedModelHTTPClient(guard, proxyURL, 10*time.Second, 30*time.Second, true)
	defer cleanup()
	cfg.HTTPClient = httpClient
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		errMsg := err.Error()
		var refusal *modelURLRefusalError
		if errors.As(err, &refusal) {
			errMsg = refusal.Error()
		}
		out := map[string]any{"ok": false, "error": errMsg}
		if fix := detectTestLLMSuggestedFix(req.Provider, cfg.MaxTokensField, errMsg); fix != nil {
			out["suggested_fix"] = fix
		}
		writeJSON(w, 200, out)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply)})
}

func detectTestLLMSuggestedFix(provider, currentMaxTokensField, errMsg string) map[string]string {
	if provider != "openai" {
		return nil
	}
	low := strings.ToLower(errMsg)
	if currentMaxTokensField != llm.MaxTokensFieldCompletion &&
		strings.Contains(low, "max_completion_tokens") &&
		(strings.Contains(low, "max_tokens") || strings.Contains(low, "unsupported_parameter") || strings.Contains(low, "not supported")) {
		return map[string]string{"max_tokens_field": llm.MaxTokensFieldCompletion}
	}
	if currentMaxTokensField == llm.MaxTokensFieldCompletion &&
		strings.Contains(low, "max_completion_tokens") &&
		(strings.Contains(low, "unknown") || strings.Contains(low, "unrecognized") || strings.Contains(low, "unsupported")) {
		return map[string]string{"max_tokens_field": ""}
	}
	return nil
}

// sameLLMEndpoint reports whether two provider/base URL pairs resolve to the same
// endpoint after ConfigFrom's normalization (trimmed, endpoint suffix stripped;
// an empty base URL means the provider's canonical host). A saved API key may only
// be sent when the request's endpoint matches the one it was saved for.
func sameLLMEndpoint(provA, baseA, provB, baseB string) bool {
	a := agent.ConfigFrom(provA, "", baseA, "", "")
	b := agent.ConfigFrom(provB, "", baseB, "", "")
	return a.Format == b.Format && a.BaseURL == b.BaseURL
}

func isCanonicalOpenCode(cfg agent.Config) bool {
	return (cfg.Format == agent.FormatOpenCodeZen && cfg.BaseURL == agent.DefaultOpenCodeZenBaseURL) ||
		(cfg.Format == agent.FormatOpenCodeGo && cfg.BaseURL == agent.DefaultOpenCodeGoBaseURL)
}

func apiKeyScopeFormats(format string) []string {
	norm := agent.ConfigFrom(format, "", "", "", "").Provider()
	switch norm {
	case string(agent.FormatOpenCodeZen), string(agent.FormatOpenCodeGo):
		return []string{string(agent.FormatOpenCodeGo), string(agent.FormatOpenCodeZen)}
	default:
		return []string{norm}
	}
}

// sameAPIKeyScope reports whether two provider/base URL pairs share the same
// API key boundary: either the exact same endpoint, or both are canonical
// first-party OpenCode endpoints (opencode-zen / opencode-go on opencode.ai).
func sameAPIKeyScope(provA, baseA, provB, baseB string) bool {
	if sameLLMEndpoint(provA, baseA, provB, baseB) {
		return true
	}
	a := agent.ConfigFrom(provA, "", baseA, "", "")
	b := agent.ConfigFrom(provB, "", baseB, "", "")
	return isCanonicalOpenCode(a) && isCanonicalOpenCode(b)
}

// normalizeLLMProxy normalizes a proxy URL for security comparison.
func normalizeLLMProxy(raw string) string {
	s := proxyURLString(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String()
}

// sameLLMProxy reports whether sending a stored write-only API key via newProxy
// is allowed given storedProxy. Clearing proxy to direct ("") is permitted;
// adding a proxy or switching to a different proxy URL requires re-entering api_key.
func sameLLMProxy(newProxy, storedProxy string) bool {
	np := normalizeLLMProxy(newProxy)
	if np == "" {
		return true
	}
	return np == normalizeLLMProxy(storedProxy)
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

type stopLossPatch struct {
	StopLossSeconds         *int    `json:"stop_loss_seconds,omitempty"`
	StopLossTokens          *int64  `json:"stop_loss_tokens,omitempty"`
	StopLossMinFindings     *int    `json:"stop_loss_min_findings,omitempty"`
	StopLossMinSeverity     *string `json:"stop_loss_min_severity,omitempty"`
	StopLossRequireVerified *bool   `json:"stop_loss_require_verified,omitempty"`
	StopLossAction          *string `json:"stop_loss_action,omitempty"`
}

func (p stopLossPatch) hasAny() bool {
	return p.StopLossSeconds != nil || p.StopLossTokens != nil || p.StopLossMinFindings != nil ||
		p.StopLossMinSeverity != nil || p.StopLossRequireVerified != nil || p.StopLossAction != nil
}

func (p stopLossPatch) apply(base db.StopLossConfig) (db.StopLossConfig, error) {
	if p.StopLossSeconds != nil {
		base.Seconds = *p.StopLossSeconds
	}
	if p.StopLossTokens != nil {
		base.Tokens = *p.StopLossTokens
	}
	if p.StopLossMinFindings != nil {
		base.MinFindings = *p.StopLossMinFindings
	}
	if p.StopLossMinSeverity != nil {
		base.MinSeverity = *p.StopLossMinSeverity
	}
	if p.StopLossRequireVerified != nil {
		base.RequireVerified = *p.StopLossRequireVerified
	}
	if p.StopLossAction != nil {
		base.Action = *p.StopLossAction
	}
	return db.NormalizeStopLossConfig(base)
}

type createTaskReq struct {
	Name                 string           `json:"name,omitempty"`
	CategoryID           *int64           `json:"category_id,omitempty"`
	Brief                string           `json:"brief,omitempty"`
	Description          string           `json:"description"`
	Goal                 string           `json:"goal"`
	ReferenceDirs        []string         `json:"reference_dirs,omitempty"`
	LLMProfileID         *int64           `json:"llm_profile_id,omitempty"`
	LLMProfileIDs        []int64          `json:"llm_profile_ids,omitempty"`
	RoleLLMProfiles      map[string]int64 `json:"role_llm_profiles,omitempty"`
	MaxWorkers           int              `json:"max_workers"`
	SourceTaskIDs        []string         `json:"source_task_ids,omitempty"`
	CompanyIDs           []int64          `json:"company_ids,omitempty"`
	TimeoutSeconds       int              `json:"timeout_seconds"`
	LLMRotate            *bool            `json:"llm_rotate"`
	PlanHeartbeatSeconds int              `json:"plan_heartbeat_seconds"`
	PlanQuietMode        *bool            `json:"plan_quiet_mode,omitempty"`
	TargetGate           *bool            `json:"target_gate,omitempty"`
	stopLossPatch
	SeedFirstIntent *bool                  `json:"seed_first_intent,omitempty"`
	CoverageEnabled *bool                  `json:"coverage_enabled,omitempty"`
	InterceptRules  []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
	Credentials     []taskCredentialReq    `json:"credentials,omitempty"`
}

type taskCredentialReq struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Note     string `json:"note"`
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[createTaskReq](w, r, 0)
	if !ok {
		return
	}
	brief := strings.TrimSpace(req.Brief)
	desc := strings.TrimSpace(req.Description)
	goal := strings.TrimSpace(req.Goal)
	if brief != "" {
		if desc == "" {
			desc = brief
		}
		if goal == "" {
			goal = brief
		}
	} else if desc != "" && goal == "" {
		goal = desc
	}
	if desc == "" {
		desc = "Unnamed task"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	roleProfiles, err := s.validateTaskRoleProfiles(req.RoleLLMProfiles)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.MaxWorkers < 0 || req.MaxWorkers > math.MaxInt32 {
		writeErr(w, 400, fmt.Sprintf("max_workers must be between 0 and %d", math.MaxInt32))
		return
	}
	refDirs, err := s.validateReferenceDirs(req.ReferenceDirs, s.isDirectLoopbackRequest(r))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := goalGateCheckWithContext(desc, goal, len(refDirs) > 0); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.TimeoutSeconds = max(0, req.TimeoutSeconds)
	slCfg, err := req.stopLossPatch.apply(s.m.StopLossDefaults())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount))
		return
	}
	sourceIDs, seenSources := make([]int64, 0, len(req.SourceTaskIDs)), map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "invalid or duplicate source task id")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("source task #%d not found", id))
			return
		}
		seenSources[id], sourceIDs = true, append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount))
		return
	}
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "invalid task-level intercept rules: "+err.Error())
		return
	}
	for _, c := range req.Credentials {
		if strings.TrimSpace(c.Domain) == "" || strings.TrimSpace(c.Username) == "" {
			writeErr(w, 400, "invalid credential for "+c.Domain+": "+db.ErrTaskCredentialInvalid.Error())
			return
		}
	}
	t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID, SourceTaskIDs: sourceIDs, CompanyIDs: companyIDs,
		LLMProfileIDs: req.LLMProfileIDs, RoleLLMProfiles: roleProfiles, MaxWorkers: req.MaxWorkers,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds, PlanQuietMode: req.PlanQuietMode,
		CoverageEnabled: req.CoverageEnabled, InterceptRules: interceptRules, LLMRotate: req.LLMRotate,
		TargetGate: req.TargetGate, ReferenceDirs: refDirs, StopLoss: &slCfg,
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrTaskCategoryInvalid), errors.Is(err, db.ErrTaskCategoryNotFound):
			writeErr(w, 400, "task category not found or invalid")
		case errors.Is(err, db.ErrTaskCompanyIDsInvalid), errors.Is(err, db.ErrTaskCompanyNotFound):
			writeErr(w, 400, "linked company not found or invalid")
		case errors.Is(err, db.ErrLLMProfileNotFound):
			writeErr(w, 400, err.Error())
		default:
			writeErr(w, 500, err.Error())
		}
		return
	}
	log.Printf("[task] created task #%s «%s» goal: %s", t.ID, t.Description, t.Goal)
	if len(req.Credentials) > 0 {
		taskNum, _ := strconv.ParseInt(t.ID, 10, 64)
		for _, c := range req.Credentials {
			if _, err := s.m.PG().UpsertTaskCredential(taskNum, db.TaskCredentialInput{
				Domain: c.Domain, Username: c.Username, Password: c.Password, Source: "user", Note: c.Note,
			}); err != nil {
				_, _ = s.m.DeleteTask(t.ID, DeleteTaskOptions{DeleteFiles: true})
				writeErr(w, 400, "invalid credential for "+c.Domain+": "+err.Error())
				return
			}
		}
	}
	s.launchTask(t, t.Description+" "+t.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	writeJSON(w, 201, s.taskDTO(t))
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("invalid or duplicate LLM profile id")
		}
		seen[id] = true
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM profile #%d not found or not usable (no API key for the key-requiring formats)", id)
		}
	}
	return nil
}

func (s *Server) validateTaskRoleProfiles(roles map[string]int64) (map[string]int64, error) {
	if len(roles) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(roles))
	out := make(map[string]int64, len(roles))
	for rawKey, id := range roles {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		switch key {
		case "planner", "worker", "mainagent":
		default:
			return nil, fmt.Errorf("unknown role key %q (supported: planner, worker, mainagent)", rawKey)
		}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("duplicate role key %q", key)
		}
		seen[key] = struct{}{}
		if id < 0 {
			return nil, fmt.Errorf("invalid LLM profile id for role %q", key)
		}
		if id == 0 {
			continue
		}
		if _, ok := s.loadProfileConfig(id); !ok {
			return nil, fmt.Errorf("LLM profile #%d for role %q not found or not usable (no API key for the key-requiring formats)", id, key)
		}
		out[key] = id
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	before := t.llmStateSnapshot()
	req, ok := decodeJSON[struct {
		LLMProfileIDs      []int64         `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64          `json:"active_llm_profile_id"`
		LLMRotate          *bool           `json:"llm_rotate"`
		RoleLLMProfiles    json.RawMessage `json:"role_llm_profiles"`
	}](w, r, 0)
	if !ok {
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	updateRoles := len(req.RoleLLMProfiles) > 0
	var validatedRoles map[string]int64
	if updateRoles && strings.TrimSpace(string(req.RoleLLMProfiles)) != "null" {
		var parsed map[string]int64
		if err := json.Unmarshal(req.RoleLLMProfiles, &parsed); err != nil {
			writeErr(w, 400, "bad role_llm_profiles: "+err.Error())
			return
		}
		var err error
		if validatedRoles, err = s.validateTaskRoleProfiles(parsed); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active, req.LLMRotate)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	notifyChainChange := func() {
		s.invalidateTaskLLMCaches(t.ID)
		t.Notify()
		s.resumeDeferredPendingChatTurns()
		s.goBG(s.reconcileConcurrency)
	}
	if updateRoles {
		if _, err := s.m.UpdateTaskRoleLLMProfiles(t.ID, validatedRoles); err != nil {
			notifyChainChange()
			writeErr(w, 400, err.Error())
			return
		}
		if !isTerminalStatus(t.lifecycleSnapshot().Status) && s.taskRuntimeAvailable(t, "worker") {
			if extra, rerr := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota); rerr == nil {
				reopened += extra
			}
		}
	}
	notifyChainChange()
	llmState := t.llmStateSnapshot()
	rolesResp := llmState.RoleProfiles
	if rolesResp == nil {
		rolesResp = map[string]int64{}
	}
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs, "llm_rotate": llmState.Rotate,
		"active_llm_profile_id": llmState.ActiveID, "llm_failover_state": llmState.FailoverState,
		"role_llm_profiles": rolesResp, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		result["switch_event"] = activityDTO(s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID))
	}
	writeJSON(w, 200, result)
}

func (s *Server) updateTaskWorkers(w http.ResponseWriter, r *http.Request) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		MaxWorkers *int `json:"max_workers"`
	}](w, r, 0)
	if !ok {
		return
	}
	if req.MaxWorkers == nil || *req.MaxWorkers < 0 || *req.MaxWorkers > math.MaxInt32 {
		writeErr(w, 400, fmt.Sprintf("max_workers must be between 0 and %d (0 = use global default)", math.MaxInt32))
		return
	}
	if checkErr(w, s.m.UpdateTaskMaxWorkers(t.ID, *req.MaxWorkers)) {
		return
	}
	s.engine.ReconcileTaskWorkers(t)
	writeJSON(w, 200, map[string]any{"id": t.ID, "max_workers": t.MaxWorkers(), "effective_workers": s.engine.effectiveTaskWorkers(t)})
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: could not parse a target host/IP from %q; no site created (configure scope manually)", t.ID, text)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: target %q is the LLM gateway; refusing it as a penetration-testing target", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "initialized from the task description or goal", nil)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: target site %s", t.ID, u)
	// No Notify here: whether the first round fires is decided solely by engine.Run's HasActiveIntent (seed-intent tasks
	// skip the first round). seed runs before Run; a Notify here would buffer into the channel and be consumed when plannerLoop
	// starts, bypassing Run's gate → seed tasks would wrongly fire a first round.
}

// seedFirstIntent writes ONE open intent (summary = description + goal) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := fmt.Sprintf("Complete the task goal: %s (task: %s)", t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: failed to issue seed intent: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: seed intent #%d issued", t.ID, id)
}

func (s *Server) requireTaskAssets(w http.ResponseWriter, r *http.Request) (*Task, int64, *db.AssetStore, bool) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return nil, 0, nil, false
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store not enabled")
		return nil, 0, nil, false
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	return t, taskID, as, true
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	dto := s.taskDTO(t)
	metrics, err := s.m.PG().TaskListMetrics(t.ExpID)
	if err != nil {
		log.Printf("[tasks] detail metrics query failed for %s — metrics zeroed: %v", t.ID, err)
	}
	s.applyTaskMetrics(&dto, t, metrics)
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	blocker, _ := s.m.PG().TaskArchiveBlocker(taskID)
	applyTaskArchiveBlockerID(&dto, blocker)
	writeJSON(w, 200, dto)
}

func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, taskID, as, ok := s.requireTaskAssets(w, r)
	if !ok {
		return
	}
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		log.Printf("[coverage] coverage query failed for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage query failed")
		return
	}
	cov.Enabled = true
	if cov.CoverageLedger, err = as.CoverageLedger(taskID); err != nil {
		log.Printf("[coverage] ledger query failed for task %d: %v", taskID, err)
		writeErr(w, 500, "coverage ledger query failed")
		return
	}
	writeJSON(w, 200, cov)
}

func (s *Server) taskKBTelemetry(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	tel, err := t.Store.KBTelemetry()
	if err != nil {
		log.Printf("[kb-telemetry] query failed for task %s: %v", t.ID, err)
		writeErr(w, 500, "kb telemetry query failed")
		return
	}
	type taskKBTelemetryResponse struct {
		*db.KBTelemetry
		Outcomes       []db.KBOutcome         `json:"outcomes,omitempty"`
		OutcomeSummary []db.KBDocOutcomeStats `json:"outcome_summary,omitempty"`
	}
	resp := taskKBTelemetryResponse{KBTelemetry: tel}
	if s.m != nil && s.m.pg != nil {
		if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
			if outcomes, oerr := s.m.pg.ListKBOutcomesByTask(r.Context(), tid, 50); oerr == nil {
				resp.Outcomes = outcomes
			}
			if summary, serr := s.m.pg.SummarizeKBOutcomes(r.Context(), 50); serr == nil {
				resp.OutcomeSummary = summary
			}
		}
	}
	writeJSON(w, 200, resp)
}

func (s *Server) taskKBOutcomes(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	outcomes, err := s.m.pg.ListKBOutcomesByTask(r.Context(), id, 100)
	if checkErr(w, err) {
		return
	}
	summary, err := s.m.pg.SummarizeKBOutcomes(r.Context(), 50)
	if checkErr(w, err) {
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "outcomes": outcomes, "summary": summary})
}

func (s *Server) globalKBOutcomes(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database not available")
		return
	}
	summary, err := s.m.pg.SummarizeKBOutcomes(r.Context(), 100)
	writeJSONOrErr(w, 200, map[string]any{"summary": summary}, err)
}

func (s *Server) insertAssetsWithSecrag(w http.ResponseWriter, r *http.Request) {
	var parsed struct {
		TaskID int64 `json:"task_id"`
		Assets []struct {
			Technologies []string `json:"technologies"`
		} `json:"assets"`
	}
	if r.Body != nil {
		if body, err := io.ReadAll(io.LimitReader(r.Body, 10<<20)); err == nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			_ = json.Unmarshal(body, &parsed)
		}
	}
	s.insertAssets(w, r)
	if parsed.TaskID > 0 {
		for _, a := range parsed.Assets {
			if len(a.Technologies) > 0 {
				s.triggerSecragPackageEnrich(parsed.TaskID, 0, a.Technologies)
			}
		}
	}
}

func (s *Server) ingestTrafficWithSecrag(w http.ResponseWriter, r *http.Request) {
	var parsed struct {
		Exchanges []traffic.ExternalExchange `json:"exchanges"`
	}
	if r.Body != nil {
		if body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20)); err == nil {
			r.Body = io.NopCloser(bytes.NewReader(body))
			_ = json.Unmarshal(body, &parsed)
		}
	}
	s.ingestTraffic(w, r)
	for _, ex := range parsed.Exchanges {
		tid, perr := strconv.ParseInt(strings.TrimSpace(ex.TaskID), 10, 64)
		if perr != nil || tid <= 0 || len(ex.ResponseHeaders) == 0 {
			continue
		}
		var techs []string
		for k, v := range ex.ResponseHeaders {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "server" || lk == "x-powered-by" || lk == "x-aspnet-version" || lk == "x-generator" {
				if val := strings.TrimSpace(v); val != "" {
					techs = append(techs, val)
				}
			}
		}
		if len(techs) > 0 {
			s.triggerSecragPackageEnrich(tid, 0, techs)
		}
	}
}

func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, taskID, as, ok := s.requireTaskAssets(w, r)
	if !ok {
		return
	}
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	writeJSONOrErr(w, 200, g, err)
}

func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id required")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if checkErr(w, err) {
		return
	}
	intents, facts, findings := []CoverageAssetRefDTO{}, []CoverageAssetRefDTO{}, []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	_, taskID, as, ok := s.requireTaskAssets(w, r)
	if !ok {
		return
	}
	rows, err := as.ListTaskScopeWithSources(taskID)
	writeJSONOrErr(w, 200, map[string]any{"scope": rows}, err)
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	_, taskID, as, ok := s.requireTaskAssets(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}](w, r, 0)
	if !ok {
		return
	}
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	_, taskID, as, ok := s.requireTaskAssets(w, r)
	if !ok {
		return
	}
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if checkErr(w, err) {
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	writeOK(w)
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		mapFindings := func(fs []*db.DBFinding) []FindingDTO {
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, len(fs))
			for i, f := range fs {
				out[i] = findingFromDB(f, assets)
			}
			return out
		}
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
			writeJSONETag(w, r, mapFindings(fs))
			return
		}
		page, limit := findingPaginationParam(q.Get("page"), 1, 0), findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromQuery(q), page, limit)
		if checkErr(w, err) {
			return
		}
		writeJSON(w, 200, map[string]any{"items": mapFindings(fs), "total": total, "page": page, "page_size": limit})
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if checkErr(w, err) {
		return
	}
	metaAssets := func(meta map[int64]db.FindingMeta) map[int64]*db.Asset {
		var ids []int64
		for _, m := range meta {
			ids = append(ids, m.AssetIDs...)
		}
		return s.resolveAssetIDs(ids)
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	out := findingDTOsForTask(t, f, meta, metaAssets(meta))
	sources, err := t.Store.DirectSourceStores()
	if checkErr(w, err) {
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if checkErr(w, listErr) {
			return
		}
		for _, node := range nodes {
			node.SourceTaskID, node.Inherited = source.Task.TaskID, true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		out = append(out, findingDTOsForOwner(i64s(source.Task.TaskID), source.Task.Description, nodes, sourceMeta, metaAssets(sourceMeta))...)
	}
	writeJSONETag(w, r, out)
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FindingStats()
	writeJSONOrErr(w, 200, st, err)
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if checkErr(w, err) {
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	dto := findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID, dto.Inherited = sourceTaskID, inherited
	}
	writeJSON(w, 200, dto)
}

func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope, format := q.Get("scope"), q.Get("format")
	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			if part = strings.TrimSpace(part); part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		if q.Get("include_unverified") != "true" {
			filter.ExcludeQuarantined = true
		}
	case "filtered", "":
		filter = findingFilterFromQuery(q)
		if filter.VerificationStatus == "" && q.Get("include_unverified") != "true" {
			filter.ExcludeQuarantined = true
		}
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}
	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if checkErr(w, err) {
		return
	}
	stage, err := os.MkdirTemp("", "artex-finding-export-")
	if checkErr(w, err) {
		return
	}
	defer os.RemoveAll(stage)
	store := s.evidenceStore()
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(ct, name string) {
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	}
	findingIDs := make([]int64, 0, len(fs))
	for _, item := range fs {
		findingIDs = append(findingIDs, item.ID)
	}
	switch format {
	case "md-single":
		if err = store.StageFindingsExport(r.Context(), fs, stage, false); err != nil {
			evidenceError(w, err)
			return
		}
		screenshotsByFinding, ssErr := store.StageScreenshotsExport(r.Context(), findingIDs, stage, false)
		if ssErr != nil {
			evidenceError(w, ssErr)
			return
		}
		md := redactTextForExport(report.FindingsMarkdownWithOptions(fs, now, report.FindingMarkdownOptions{
			RenderCurl: func(b db.FindingTrafficBinding) string {
				return RenderDeterministicReproducer(store, b).Curl
			},
		}))
		md += RenderFindingsScreenshotsMarkdown(fs, screenshotsByFinding)
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(md))
	case "md-zip":
		p := filepath.Join(stage, "findings.zip")
		if err = writeFindingsEvidenceZipFileWithScreenshots(r.Context(), store, p, fs, stage, now); err != nil {
			evidenceError(w, err)
			return
		}
		file, err := os.Open(p)
		if checkErr(w, err) {
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "csv":
		if err = store.StageFindingsExport(r.Context(), fs, stage, false); err != nil {
			evidenceError(w, err)
			return
		}
		redactedFS := make([]*db.DBFinding, len(fs))
		for i, f := range fs {
			cp := *f
			cp.Name = redactTextForExport(cp.Name)
			cp.TaskDescription = redactTextForExport(cp.TaskDescription)
			cp.Summary = redactTextForExport(cp.Summary)
			redactedFS[i] = &cp
		}
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(report.FindingsCSV(redactedFS))
	case "json":
		if err = store.StageFindingsExport(r.Context(), fs, stage, false); err != nil {
			evidenceError(w, err)
			return
		}
		screenshotsByFinding, ssErr := store.StageScreenshotsExport(r.Context(), findingIDs, stage, false)
		if ssErr != nil {
			evidenceError(w, ssErr)
			return
		}
		type findingJSONExport struct {
			FindingDTO
			Screenshots []ExportedScreenshotItem `json:"screenshots,omitempty"`
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]findingJSONExport, len(fs))
		for idx, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Note = redactTextForExport(f.TrafficBindings[i].Note)
				f.TrafficBindings[i].Snapshot.URL = redactTextForExport(f.TrafficBindings[i].Snapshot.URL)
				f.TrafficBindings[i].Snapshot.ReqHead, f.TrafficBindings[i].Snapshot.RespHead = "", ""
			}
			dto := findingFromDB(f, assets)
			dto.Name = redactTextForExport(dto.Name)
			dto.TaskDescription = redactTextForExport(dto.TaskDescription)
			dto.Summary = redactTextForExport(dto.Summary)
			dto.Evidence = redactTextForExport(dto.Evidence)
			dto.Report = redactTextForExport(dto.Report)
			dto.VerificationNote = redactTextForExport(dto.VerificationNote)
			dto.ConfidenceRationale = redactTextForExport(dto.ConfidenceRationale)
			dto.Counterevidence = redactTextForExport(dto.Counterevidence)
			var ss []ExportedScreenshotItem
			if bindings := screenshotsByFinding[f.ID]; len(bindings) > 0 {
				ss = BuildFindingScreenshotManifest(f.ID, bindings).Items
			}
			out[idx] = findingJSONExport{FindingDTO: dto, Screenshots: ss}
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if checkErr(w, err) {
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	writeJSONOrErr(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)}, err)
}

func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return
	}
	body, ok := decodeJSON[struct {
		Status             *string `json:"status"`
		ReportState        *string `json:"report_state"`
		Severity           *string `json:"severity"`
		Name               *string `json:"name"`
		VulnClass          *string `json:"vulnclass"`
		VerificationStatus *string `json:"verification_status"`
		PoELevel           *int    `json:"poe_level"`
		VerificationNote   *string `json:"verification_note"`
	}](w, r, 0)
	if !ok {
		return
	}
	if body.Status == nil && body.ReportState == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil &&
		body.VerificationStatus == nil && body.PoELevel == nil && body.VerificationNote == nil {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass/report_state/verification_status")
		return
	}
	applyRow := func(n int64, err error) bool {
		if checkErr(w, err) {
			return false
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return false
		}
		return true
	}
	if body.VerificationStatus != nil || body.PoELevel != nil || body.VerificationNote != nil {
		cur, gErr := s.m.pg.GetFinding(id)
		if checkErr(w, gErr) {
			return
		}
		if cur == nil {
			writeErr(w, 404, "finding not found")
			return
		}
		nextVerif := cur.VerificationStatus
		if body.VerificationStatus != nil {
			if nextVerif = strings.TrimSpace(*body.VerificationStatus); !db.ValidVerificationStatus(nextVerif) {
				writeErr(w, 400, "bad verification_status: "+nextVerif)
				return
			}
		}
		nextPoE := cur.PoELevel
		if body.PoELevel != nil {
			if *body.PoELevel < 0 || *body.PoELevel > 4 {
				writeErr(w, 400, "poe_level must be 0..4")
				return
			}
			nextPoE = *body.PoELevel
		} else if nextVerif == db.VerificationVerified && nextPoE < 3 {
			nextPoE = 3
		}
		nextNote := cur.VerificationNote
		if body.VerificationNote != nil {
			nextNote = strings.TrimSpace(*body.VerificationNote)
		}
		promoted, vErr := s.m.pg.ApplyFindingVerificationDecisionForce(r.Context(), id, nextVerif, nextPoE, nextNote, nil, "")
		if checkErr(w, vErr) {
			return
		}
		if promoted {
			s.triggerReporterForVerifiedFinding(id)
			s.m.wakeNotifier()
		}
	}
	if body.Status != nil {
		if !db.ValidFindingStatus(*body.Status) {
			writeErr(w, 400, "bad status: "+*body.Status)
			return
		}
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if checkErr(w, err) {
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if notified {
			s.notifier.Wake()
		} else if from != *body.Status {
			log.Printf("[notify] status-change event not registered finding=%d %s→%s (status was updated)", id, from, *body.Status)
		}
	}
	if body.ReportState != nil {
		if !db.ValidFindingReportState(*body.ReportState) {
			writeErr(w, 400, "bad report_state: "+*body.ReportState)
			return
		}
		if n, err := s.m.pg.SetFindingReportState(id, *body.ReportState); !applyRow(n, err) {
			return
		}
	}
	if body.Severity != nil {
		if !db.ValidSeverity(*body.Severity) {
			writeErr(w, 400, "bad severity: "+*body.Severity)
			return
		}
		if n, err := s.m.pg.SetFindingSeverity(id, *body.Severity); !applyRow(n, err) {
			return
		}
	}
	if body.Name != nil {
		if n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name)); !applyRow(n, err) {
			return
		}
	}
	if body.VulnClass != nil {
		if n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass)); !applyRow(n, err) {
			return
		}
	}
	f, err := s.m.pg.GetFinding(id)
	if checkErr(w, err) {
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, findingFromDB(f, s.resolveAssetIDs(f.AssetIDs)))
}

const maxBulkFindingStatus = 500

func (s *Server) bulkPatchFindingStatus(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeJSON[struct {
		IDs    []int64 `json:"ids"`
		Status string  `json:"status"`
	}](w, r, 0)
	if !ok {
		return
	}
	if !db.ValidFindingStatus(body.Status) {
		writeErr(w, 400, "bad status: "+body.Status)
		return
	}
	ids := normalizeFindingIDs(body.IDs, maxBulkFindingStatus)
	if len(ids) == 0 {
		writeErr(w, 400, "no finding ids")
		return
	}
	results, err := s.m.pg.SetFindingStatusesWithNotify(r.Context(), ids, body.Status)
	if checkErr(w, err) {
		return
	}
	updated, missing, anyNotified := 0, 0, false
	for _, res := range results {
		if res.Changed {
			updated++
		}
		if res.Notified {
			anyNotified = true
		}
		if !res.Found {
			missing++
		}
	}
	if anyNotified {
		s.notifier.Wake()
	}
	writeJSON(w, 200, map[string]any{"updated": updated, "missing": missing, "results": results})
}

func normalizeFindingIDs(ids []int64, capN int) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
		if capN > 0 && len(out) == capN {
			break
		}
	}
	return out
}

func (s *Server) bulkPatchFindingReportState(w http.ResponseWriter, r *http.Request) {
	body, ok := decodeJSON[struct {
		IDs         []int64 `json:"ids"`
		ReportState string  `json:"report_state"`
	}](w, r, 0)
	if !ok {
		return
	}
	if !db.ValidFindingReportState(body.ReportState) {
		writeErr(w, 400, "bad report_state: "+body.ReportState)
		return
	}
	ids := normalizeFindingIDs(body.IDs, maxBulkFindingStatus)
	if len(ids) == 0 {
		writeErr(w, 400, "no finding ids")
		return
	}
	results, err := s.m.pg.SetFindingReportStates(r.Context(), ids, body.ReportState)
	if checkErr(w, err) {
		return
	}
	updated, missing := 0, 0
	for _, res := range results {
		if res.Changed {
			updated++
		}
		if !res.Found {
			missing++
		}
	}
	writeJSON(w, 200, map[string]any{"updated": updated, "missing": missing, "results": results})
}

func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if checkErr(w, err) {
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if checkErr(w, err) {
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if checkErr(w, sourceErr) {
			return
		}
		in, hasMore = append(in, items...), hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in, hasMore = in[:limit], true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	return state == "done" || state == "blocked" || state == "exhausted" || state == "stopped"
}

func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID, node.Inherited, visible[node.ID] = sourceTaskID, true, struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok1 := visible[edge.From]; ok1 {
			if _, ok2 := visible[edge.To]; ok2 {
				filteredEdges = append(filteredEdges, edge)
			}
		}
	}
	return filteredNodes, filteredEdges
}

func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch, cursor, out := max(limit, 300), before, make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID, node.Inherited = sourceTaskID, true
			if out = append(out, node); len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if checkErr(w, err) {
		return
	}
	if fp, ferr := t.Store.OverviewFingerprint(); ferr == nil && fp != "" {
		etag := fmt.Sprintf(`W/"%s"`, fp)
		if len(sources) > 0 {
			var b strings.Builder
			b.WriteString(fp)
			for _, src := range sources {
				sfp, _ := src.Store.OverviewFingerprint()
				fmt.Fprintf(&b, "|%d:%s", src.Task.TaskID, sfp)
			}
			etag = fmt.Sprintf(`W/"%s"`, b.String())
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", "no-cache")
		if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	nodes, err := t.Store.Nodes(2000)
	if checkErr(w, err) {
		return
	}
	edges, err := t.Store.Edges(5000)
	if checkErr(w, err) {
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if checkErr(w, nodeErr) {
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if checkErr(w, edgeErr) {
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes, edges = append(nodes, sourceNodes...), append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, size := atoiDefault(q.Get("page"), 1), atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "total": 0, "page": page, "size": size, "edges": []any{}, "refs": map[string]any{}})
		return
	}
	nodes, total, err := t.Store.NodesPage(db.NodeFilter{
		Kinds: csvValues(q.Get("kind")), States: csvValues(q.Get("state")), Query: q.Get("q"), Asc: q.Get("order") == "asc",
	}, page, size)
	if checkErr(w, err) {
		return
	}
	ids, onPage := make([]int64, 0, len(nodes)), make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids, onPage[n.ID] = append(ids, n.ID), true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if checkErr(w, err) {
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if checkErr(w, err) {
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items": taskNodeDTOs(nodes), "total": total, "page": page, "size": size,
		"edges": edgeDTOs(edges), "refs": refs, "assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the broadcast board — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | system | intent:<ID>)
// to a DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case sess == "system":
		return db.ActivitySessionFilter{System: true}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil {
		seg, err := t.Store.CurrentMainSeg()
		if checkErr(w, err) {
			return
		}
		filter.MainSeg = &seg
	}
	before, limit := int64(atoiDefault(q.Get("before"), 0)), min(atoiDefault(q.Get("limit"), 200), 500)
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if checkErr(w, err) {
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var (
		items   []db.Activity
		hasMore bool
	)
	if sourceTaskID > 0 {
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID, items[i].Inherited = sourceTaskID, true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "snapshot_cursor": snapshot, "earliest_cursor": earliest, "has_more": hasMore})
}

func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"workers": []db.TokenUsage{}, "sessions": []db.SessionTokenUsage{}, "total": tokenTotalDTO(db.TokenUsage{})})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if checkErr(w, err) {
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if checkErr(w, err) {
		return
	}
	total, err := t.Store.TokenTotal()
	writeJSONOrErr(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)}, err)
}

func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(atoiDefault(r.URL.Query().Get("days"), 30))
	writeRowsOrErr(w, buckets, err)
}

func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	writeJSONOrErr(w, 200, rows, err)
}

func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	lines, cursor := logSink.recent(int64(atoiDefault(q.Get("since"), 0)), atoiDefault(q.Get("limit"), 500))
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	q := r.URL.Query()
	before, limit := int64(atoiDefault(q.Get("before"), 0)), min(atoiDefault(q.Get("limit"), 200), 500)
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{DBID: r.ID, TS: r.CreatedAt.Format(time.RFC3339), Level: r.Level, Tag: r.Tag, Text: r.Text})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

func setSSEHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
}

func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	setSSEHeaders(w)
	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine, flush bool) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		if flush {
			flusher.Flush()
		}
	}
	lines, cursor := logSink.recent(since, 1000)
	for idx, l := range lines {
		if idx%100 == 0 && !s.sessionOK(tok) {
			return
		}
		send(l, idx%50 == 49)
	}
	since = max(since, cursor)
	flusher.Flush()
	var srvDone <-chan struct{}
	if s.ctx != nil {
		srvDone = s.ctx.Done()
	}
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-srvDone:
			return
		case l, ok := <-ch:
			if !ok || !s.sessionOK(tok) {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l, true)
		case <-ping.C:
			if !s.sessionOK(tok) {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if !s.sessionOK(tok) {
		writeErr(w, 401, "token is invalid or expired")
		return
	}
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}
	setSSEHeaders(w)
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()
	dch, dunsub := s.deltaHub.Subscribe("task:" + t.ID)
	defer dunsub()
	sendSSE := func(a db.Activity, flush bool) {
		b, _ := json.Marshal(activityDTO(a))
		fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b)
		if flush {
			flusher.Flush()
		}
	}
	const replayBatch = 500
	for {
		if !s.sessionOK(tok) {
			return
		}
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for idx, a := range items {
			sendSSE(a, idx%50 == 49)
		}
		flusher.Flush()
		since = max(since, cursor)
		if len(items) < replayBatch {
			break
		}
	}
	var srvDone <-chan struct{}
	if s.ctx != nil {
		srvDone = s.ctx.Done()
	}
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	sendDelta := func(dmsg DeltaMsg) {
		if df, isDelta := dmsg.Data.(DeltaFrame); isDelta && intentPtr != nil && (df.IntentID == nil || *df.IntentID != *intentPtr) {
			return
		}
		b, _ := json.Marshal(dmsg.Data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", dmsg.Event, b)
		flusher.Flush()
	}
	drainDeltas := func() bool {
		for {
			select {
			case dmsg, ok := <-dch:
				if !ok || !s.sessionOK(tok) {
					return false
				}
				sendDelta(dmsg)
			default:
				return true
			}
		}
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-srvDone:
			return
		case a, ok := <-ch:
			if !ok || !s.sessionOK(tok) || !drainDeltas() {
				return
			}
			if a.ID <= since || (intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr)) {
				continue
			}
			since = a.ID
			sendSSE(a, true)
		case dmsg, ok := <-dch:
			if !ok || !s.sessionOK(tok) {
				return
			}
			sendDelta(dmsg)
		case <-ping.C:
			if !s.sessionOK(tok) {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	writeJSONOrErr(w, 200, map[string]any{"detail": d}, err)
}

func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) requireTraffic(w http.ResponseWriter) *traffic.Traffic {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
	}
	return tr
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}, "rewrite": traffic.RewriteStats{}})
		return
	}
	q := r.URL.Query()
	page, size := atoiDefault(q.Get("page"), 0), atoiDefault(q.Get("size"), 100)
	ex, matched, _ := tr.Page(parseTrafficPageQuery(q), page, size)
	count, _ := tr.Count()
	writeJSON(w, 200, map[string]any{
		"enabled": s.m.TrafficEnabled(), "proxy": s.m.ProxyAddr(), "count": count,
		"total": matched, "page": page, "size": size, "exchanges": trafficDTOs(ex), "rewrite": tr.RewriteStats(),
	})
}

func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	writeJSONOrErr(w, 200, map[string]any{"hosts": hosts}, err)
}

func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	writeJSONOrErr(w, 200, map[string]any{"deleted": n}, err)
}

func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := cleanStrs(req.Hosts)
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	writeJSONOrErr(w, 200, map[string]any{"deleted": n}, err)
}

func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	writeJSONOrErr(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed}, err)
}

func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	count, kind, err := tr.StreamInfo(id)
	if err != nil {
		log.Printf("[traffic] stream info for %s: %v", id, err)
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp, "stream_count": count, "stream_kind": kind})
}

func (s *Server) getTrafficStream(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("exchange"))
	if id == "" {
		writeErr(w, 400, "missing exchange")
		return
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	msgs, total, err := tr.StreamMessagesByDirection(id, strings.ToLower(strings.TrimSpace(q.Get("direction"))), offset, limit)
	if errors.Is(err, traffic.ErrBadStreamDirection) {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSONOrErr(w, 200, map[string]any{"items": msgs, "total": total}, err)
}

const maxReplayRequestBytes = 16 << 20

// replayTraffic is operator-only; never expose as an agent tool without target gate + scope checks.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 503, "traffic disabled")
		return
	}
	body, ok := decodeJSON[struct {
		Method     string                 `json:"method"`
		URL        string                 `json:"url"`
		Headers    []traffic.ReplayHeader `json:"headers"`
		Body       string                 `json:"body"`
		BodyBase64 bool                   `json:"body_base64"`
		ApplyRules bool                   `json:"apply_rules"`
	}](w, r, maxReplayRequestBytes)
	if !ok {
		return
	}
	payload := []byte(body.Body)
	if body.BodyBase64 {
		decoded, err := base64.StdEncoding.DecodeString(body.Body)
		if err != nil {
			writeErr(w, 400, "body is not valid base64: "+err.Error())
			return
		}
		payload = decoded
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := tr.Replay(ctx, traffic.ReplayRequest{
		Method: body.Method, URL: body.URL, Headers: body.Headers, Body: payload, ApplyRules: body.ApplyRules,
	})
	switch {
	case errors.Is(err, traffic.ErrReplayTooLarge):
		writeErr(w, 413, err.Error())
		return
	case errors.Is(err, traffic.ErrReplayInvalid):
		writeErr(w, 400, err.Error())
		return
	case errors.Is(err, context.DeadlineExceeded):
		writeErr(w, 504, "replay timed out")
		return
	case err != nil:
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"status": res.Status, "headers": res.Headers, "raw": res.Raw, "duration_ms": res.DurationMS,
		"truncated": res.Truncated, "recorded": res.Recorded,
	})
}

func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.requireTraffic(w)
	if tr == nil {
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] blob %s download interrupted: %v", hash, err)
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, keenableKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit
	}
	limits, sl := notifyLimits(s.m.pg), s.m.StopLossDefaults()
	return map[string]any{
		"traffic_capture": s.m.TrafficEnabled(), "agent_traffic_binding": defaultAgentTrafficBinding(s.m.pg, s.m.TrafficEnabled()),
		"llm_record": s.m.LLMRecordEnabled(), "web_search_enabled": on, "web_search_backend": backend,
		"brave_key_set": strings.TrimSpace(braveKey) != "", "tavily_key_set": strings.TrimSpace(tavilyKey) != "", "keenable_key_set": strings.TrimSpace(keenableKey) != "",
		"web_search_proxy": maskedSecret(proxy), "web_search_proxy_set": proxy != "",
		"global_proxy": maskedSecret(s.m.GlobalProxy()), "global_proxy_set": s.m.GlobalProxy() != "",
		"python_interpreter": strings.TrimSpace(pyStored), "workers": s.m.Workers(),
		"task_concurrency_enabled": concOn, "task_concurrency_limit": concLimit,
		"llm_pool_enabled": s.m.LLMPoolEnabled(), "llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		"constraints_inject_planner": s.constraintInjectPlanner(), "constraints_inject_worker": s.constraintInjectWorker(),
		"noa_compaction": s.m.NoaCompactionEnabled(), "notify_enabled": s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url": notifyPublicBaseURL(s.m.pg), "notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		"notify_summary_max_runes": limits.SummaryRunes, "notify_assets_max_shown": limits.AssetsShown,
		"noise_profile": egress.CurrentProfile().Name, "unattended_mode": s.m.UnattendedMode(),
		"stop_loss_seconds": sl.Seconds, "stop_loss_tokens": sl.Tokens, "stop_loss_min_findings": sl.MinFindings,
		"stop_loss_min_severity": sl.MinSeverity, "stop_loss_require_verified": sl.RequireVerified, "stop_loss_action": sl.Action,
	}
}

// notifyPublicBaseURL reads the external address used in push backlinks.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin reads the digest interval (minutes), falling back to the default when invalid or unset.
// Echo the default instead of an empty string so the UI can fill the effective value into the input.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python is on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSON[struct {
		TrafficCapture           *bool   `json:"traffic_capture"`
		AgentTrafficBinding      *bool   `json:"agent_traffic_binding"`
		LLMRecord                *bool   `json:"llm_record"`
		WebSearchEnabled         *bool   `json:"web_search_enabled"`
		WebSearchBackend         *string `json:"web_search_backend"`
		BraveKey                 *string `json:"brave_search_api_key"`
		TavilyKey                *string `json:"tavily_search_api_key"`
		KeenableKey              *string `json:"keenable_search_api_key"`
		WebSearchProxy           *string `json:"web_search_proxy"`
		GlobalProxy              *string `json:"global_proxy"`
		PythonInterp             *string `json:"python_interpreter"`
		Workers                  *int    `json:"workers"`
		ConcurrencyEnabled       *bool   `json:"task_concurrency_enabled"`
		ConcurrencyLimit         *int    `json:"task_concurrency_limit"`
		LLMPoolEnabled           *bool   `json:"llm_pool_enabled"`
		LLMPoolBindFallback      *bool   `json:"llm_pool_bind_fallback"`
		ConstraintsInjectPlanner *bool   `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool   `json:"constraints_inject_worker"`
		NoaCompaction            *bool   `json:"noa_compaction"`
		NotifyEnabled            *bool   `json:"notify_enabled"`
		NotifyBaseURL            *string `json:"notify_public_base_url"`
		NotifyDigestMins         *int    `json:"notify_digest_interval_min"`
		NotifySummaryMaxRunes    *int    `json:"notify_summary_max_runes"`
		NotifyAssetsMaxShown     *int    `json:"notify_assets_max_shown"`
		NoiseProfile             *string `json:"noise_profile"`
		UnattendedMode           *bool   `json:"unattended_mode"`
		stopLossPatch
	}](w, r, 0)
	if !ok {
		return
	}
	var slCfg db.StopLossConfig
	hasStopLossUpdate := req.stopLossPatch.hasAny()
	if hasStopLossUpdate {
		var err error
		if slCfg, err = req.stopLossPatch.apply(s.m.StopLossDefaults()); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.NoiseProfile != nil {
		noise, ok := egress.ProfileByName(*req.NoiseProfile)
		if !ok {
			writeErr(w, 400, "noise_profile must be off, quiet, balanced or aggressive")
			return
		}
		if checkErr(w, s.m.pg.SetSetting(settingNoiseProfile, noise.Name)) {
			return
		}
		egress.SetProfile(noise)
	}
	req.BraveKey, req.TavilyKey, req.KeenableKey = keepIfMasked(req.BraveKey), keepIfMasked(req.TavilyKey), keepIfMasked(req.KeenableKey)
	req.WebSearchProxy, req.GlobalProxy = keepIfMasked(req.WebSearchProxy), keepIfMasked(req.GlobalProxy)
	if req.ConstraintsInjectPlanner != nil && checkErr(w, s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner)) {
		return
	}
	if req.ConstraintsInjectWorker != nil && checkErr(w, s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker)) {
		return
	}
	if req.NoaCompaction != nil && checkErr(w, s.m.SetNoaCompaction(*req.NoaCompaction)) {
		return
	}
	if req.UnattendedMode != nil && checkErr(w, s.m.SetUnattendedMode(*req.UnattendedMode)) {
		return
	}
	if hasStopLossUpdate {
		if _, err := s.m.SetStopLossDefaults(slCfg); checkErr(w, err) {
			return
		}
	}
	if req.NotifyEnabled != nil && checkErr(w, s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled)) {
		return
	}
	if req.NotifyBaseURL != nil {
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "backlink base URL must start with http:// or https://")
			return
		}
		if checkErr(w, s.m.pg.SetSetting(settingNotifyPublicBaseURL, base)) {
			return
		}
	}
	if req.NotifyDigestMins != nil {
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "digest interval must be between 1 and 1440 minutes")
			return
		}
		if checkErr(w, s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins))) {
			return
		}
	}
	if req.NotifySummaryMaxRunes != nil {
		if *req.NotifySummaryMaxRunes < 0 || *req.NotifySummaryMaxRunes > notifySummaryMaxRunesCap {
			writeErr(w, 400, fmt.Sprintf("summary limit must be between 0 and %d characters (0 = no truncation)", notifySummaryMaxRunesCap))
			return
		}
		if checkErr(w, s.m.pg.SetSetting(settingNotifySummaryMaxRunes, strconv.Itoa(*req.NotifySummaryMaxRunes))) {
			return
		}
	}
	if req.NotifyAssetsMaxShown != nil {
		if *req.NotifyAssetsMaxShown < 0 || *req.NotifyAssetsMaxShown > notifyAssetsMaxShownCap {
			writeErr(w, 400, fmt.Sprintf("asset limit must be between 0 and %d (0 = no truncation)", notifyAssetsMaxShownCap))
			return
		}
		if checkErr(w, s.m.pg.SetSetting(settingNotifyAssetsMaxShown, strconv.Itoa(*req.NotifyAssetsMaxShown))) {
			return
		}
	}
	if req.NotifyEnabled != nil || req.NotifyBaseURL != nil || req.NotifyDigestMins != nil || req.NotifySummaryMaxRunes != nil || req.NotifyAssetsMaxShown != nil {
		s.notifier.Wake()
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		for _, task := range s.m.List() {
			if task.MaxWorkers() == 0 {
				s.engine.ReconcileTaskWorkers(task)
			}
		}
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		on, limit := s.m.ConcurrencyLimit()
		if limit == 0 {
			limit = defaultConcurrencyLimit
		}
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		s.goBG(s.reconcileConcurrency)
	}
	if req.PythonInterp != nil && checkErr(w, s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp))) {
		return
	}
	if req.LLMRecord != nil && checkErr(w, s.m.SetLLMRecordEnabled(*req.LLMRecord)) {
		return
	}
	changed := false
	if req.LLMPoolEnabled != nil {
		if checkErr(w, s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled)) {
			return
		}
		changed = true
	}
	if req.LLMPoolBindFallback != nil {
		if checkErr(w, s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback)) {
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil && checkErr(w, s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding)) {
		return
	}
	if req.TrafficCapture != nil {
		if checkErr(w, s.m.SetTrafficEnabled(*req.TrafficCapture)) {
			return
		}
		changed = true
	}
	if req.GlobalProxy != nil {
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		changed = true
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.KeenableKey != nil || req.WebSearchProxy != nil {
		on, backend, _, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if checkErr(w, s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.KeenableKey, req.WebSearchProxy)) {
			return
		}
		changed = true
	}
	if changed {
		s.invalidateProfileChatAgents()
		s.invalidateTaskAgents()
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on && checkErr(w, s.applyLLM(cfg)) {
			return
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend     string `json:"web_search_backend"`
		Proxy       string `json:"web_search_proxy"`
		BraveKey    string `json:"brave_search_api_key"`
		TavilyKey   string `json:"tavily_search_api_key"`
		KeenableKey string `json:"keenable_search_api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBrave, storedTavily, storedKeenable, storedProxy := s.m.WebSearch()
	pick := func(v, fb string) string {
		if strings.TrimSpace(v) != "" {
			return v
		}
		return fb
	}
	backend = pick(req.Backend, backend)
	proxy := strings.TrimSpace(req.Proxy)
	if isMaskedSecret(proxy) {
		proxy = storedProxy
	}
	cfg := actool.WebSearchConfig{
		Backend: backend, BraveAPIKey: pick(req.BraveKey, storedBrave), TavilyAPIKey: pick(req.TavilyKey, storedTavily),
		KeenableAPIKey: pick(req.KeenableKey, storedKeenable), KeenableTitle: agent.KeenableSearchTitle, Proxy: proxy,
	}
	wall, probeQuery := 30*time.Second, "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = s.m.deepSeekSearchCreds()
		wall, probeQuery = 120*time.Second, "DeepSeek company official website"
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "search returned 0 results (possibly rate-limited or the proxy is unreachable)", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if checkErr(w, err) {
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot create a new session")
		return
	}
	m, err := t.Store.NewMainSession()
	if checkErr(w, err) {
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "task is being deleted; cannot send a new message")
		return
	}
	req, ok := decodeJSON[struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"`
		Seg         *int             `json:"seg,omitempty"`
	}](w, r, 0)
	if !ok {
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		writeErr(w, 409, "task is being deleted; cannot send a new message")
		return
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		writeErr(w, 409, "the main agent is still processing the previous message, please wait")
		return
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: req.Message})
	s.chatBusy[t.ID], s.chatCancel[t.ID] = true, cancel
	delete(s.deferredPendingTurns, "task:"+t.ID)
	s.chatMu.Unlock()
	mainSeg := 0
	if req.Seg != nil && *req.Seg >= 0 {
		mainSeg = *req.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg
	humanTurn := userActivityWithAttachments("mainagent", req.Message, req.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	if s.taskRuntimeAvailable(t, "mainagent") {
		agentMsg := agentMessage
		if ctx.Err() == nil {
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			agentMsg = composeAgentMessage(agentMessage, req.Attachments, agent.EnsureRunDir(s.m.dir, maTaskID, 0))
		}
		s.launchTaskMainChat(t, ctx, cancel, mainSeg, agentMsg, agentMsg)
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	if s.m != nil && s.m.pg != nil {
		_ = s.m.pg.DeletePendingChatTurn("task:" + t.ID)
	}
	s.finishTaskChat(t.ID, cancel)
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

func (s *Server) launchTaskMainChat(t *Task, ctx context.Context, cancel context.CancelCauseFunc, mainSeg int, persistedMsg, runMsg string) {
	maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeKey := "task:" + t.ID
	if s.m != nil && s.m.pg != nil && maTaskID > 0 && ctx.Err() == nil {
		if err := s.m.pg.UpsertPendingChatTurn(db.PendingChatTurn{ScopeKey: scopeKey, TaskID: maTaskID, MainSeg: mainSeg, AgentMsg: persistedMsg}); err != nil {
			log.Printf("[mainagent] task %s persist pending turn: %v", t.ID, err)
		}
	}
	segVal := mainSeg
	segPtr := &segVal
	go func() {
		defer func() {
			keep := shouldKeepPendingTurn(ctx, s.ctx)
			cancel(agent.AbortChatTurnFinished)
			if !keep && s.m != nil && s.m.pg != nil {
				if err := s.m.pg.DeletePendingChatTurn(scopeKey); err != nil {
					log.Printf("[mainagent] task %s delete pending turn: %v", t.ID, err)
				}
			}
			s.finishTaskChat(t.ID, cancel)
		}()
		if ctx.Err() != nil {
			return
		}
		ma := s.agentsForTask(t).main
		if ma == nil {
			return
		}
		ae := s.engine.newTaskEmitter(t)
		defer ae.flush()
		emit := func(rec db.Activity) {
			rec.MainSeg = segPtr
			ae.emit(rec)
		}
		mainWait := intercept.DefaultTargetWaitBound
		if s.m != nil && s.m.UnattendedMode() {
			mainWait = 0
		}
		gctx := intercept.WithTargetScope(intercept.WithTaskContext(ctx, t.ID, "mainagent", func(a db.Activity) {
			a.Worker = "mainagent"
			emit(a)
		}), t.targetScope(mainWait))
		gctx = s.engine.attachUsageSink(gctx, t, nil)
		if s.deltaHub != nil {
			gctx = agent.WithDeltaSink(gctx, func(ev agent.DeltaEvent) {
				s.deltaHub.Publish("task:"+t.ID, DeltaMsg{
					Event: "delta", Data: DeltaFrame{Worker: "mainagent", MainSeg: segPtr, Kind: ev.Kind, Text: ev.Text},
				})
			})
		}
		var err error
		msgForAttempt := runMsg
		for attempt := 0; ; attempt++ {
			s.engine.BeginLLMCall(t.ID)
			_, err = ma.Chat(gctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, msgForAttempt, t.TargetGuard.Hooks(), emit, t.Notify, func() { s.reviveTask(t) }, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			if err == nil || attempt >= mainAgentMaxErrorRetries || !shouldRetryMainAgentError(ctx, err) {
				break
			}
			wait := min(s.engine.modelErrorRetryWait(attempt+1, mainAgentRetryBackoff, false, err), mainAgentMaxRetryWait)
			log.Printf("[mainagent] task %s turn failed transiently, retrying after %v (%d/%d): %v", t.ID, wait, attempt+1, mainAgentMaxErrorRetries, err)
			if sleepCtx(ctx, wait) {
				break
			}
			msgForAttempt = mainAgentRetryPrompt
		}
		if err != nil && ctx.Err() == nil {
			ae.emit(db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(main agent error: " + err.Error() + ")", MainSeg: segPtr})
		}
	}()
}

var mainAgentRetryBackoff = modelErrorRetryBackoff

const (
	mainAgentMaxErrorRetries = 3
	mainAgentMaxRetryWait    = 30 * time.Second
	mainAgentRetryPrompt     = "The previous model call was interrupted by a transient provider error. Answer the preceding user message cleanly without repeating actions already completed."
)

func shouldRetryMainAgentError(ctx context.Context, err error) bool {
	if err == nil || (ctx != nil && ctx.Err() != nil) {
		return false
	}
	if isTaskLLMRuntimeError(err) || errors.Is(err, agent.ErrNoaBudget) || llm.IsSafeguardRefusal(err) {
		return false
	}
	return errors.Is(err, llmpool.ErrExhausted) || llm.IsTransientError(err) || isRetryableStreamError(err)
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	scopeKey := "task:" + taskID
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	busy := s.chatBusy[taskID]
	_, hadDeferred := s.deferredPendingTurns[scopeKey]
	delete(s.deferredPendingTurns, scopeKey)
	if cancel != nil {
		cancel(cause)
	}
	clearDeferredDB := cancel == nil && !busy && hadDeferred && s.m != nil && s.m.pg != nil
	if clearDeferredDB {
		if s.chatBusy == nil {
			s.chatBusy = map[string]bool{}
		}
		s.chatBusy[taskID] = true
	}
	s.chatMu.Unlock()
	if clearDeferredDB {
		s.finishDiscardPendingTurn(scopeKey, taskID)
	}
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

func stripCommandPrefix(msg, cmd string) (string, bool) {
	if len(msg) < len(cmd) || !strings.EqualFold(msg[:len(cmd)], cmd) {
		return "", false
	}
	rest := msg[len(cmd):]
	if rest == "" {
		return "", true
	}
	if rest[0] == ':' {
		return strings.TrimSpace(rest[1:]), true
	}
	if rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\n' || rest[0] == '\r' {
		return strings.TrimSpace(rest), true
	}
	return "", false
}

// fallbackChat is the no-LLM human-steering handler: simple commands + situation summary.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	if text, ok := stripCommandPrefix(m, "intent"); ok {
		if text == "" {
			return `Intent text cannot be empty. Usage: "intent <description>"`
		}
		if _, err := t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human"); err != nil {
			return "Failed to inject intent: " + err.Error()
		}
		t.WakeWorkers()
		t.Notify()
		return "Injected one high-priority intent: " + text
	}
	if text, ok := stripCommandPrefix(m, "hint"); ok {
		if text == "" {
			return `Hint text cannot be empty. Usage: "hint <description>"`
		}
		if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil); err != nil {
			return "Failed to record hint: " + err.Error()
		}
		t.Notify()
		return "Hint recorded; the planner will read it next time: " + text
	}
	assetCounts, _ := s.m.Assets().CountsByType()
	assets := 0
	for _, c := range assetCounts {
		assets += c
	}
	fnd, _ := t.Store.ListByKind(db.KindFinding, 1000)
	fr, _ := t.Store.Frontier(1000)
	return fmt.Sprintf("(rule mode, no LLM configured) Current situation: assets %d, open intents %d, confirmed findings %d.\nAvailable commands: \"intent ...\" injects an intent, \"hint ...\" leaves the planner a hint.", assets, len(fr), len(fnd))
}

func filterReportFindings(findings []*db.Node, quality map[int64]db.FindingQuality) []*db.Node {
	if len(findings) == 0 || len(quality) == 0 {
		return findings
	}
	out := make([]*db.Node, 0, len(findings))
	for _, n := range findings {
		if n == nil {
			continue
		}
		if q, ok := quality[n.ID]; ok && (q.VerificationStatus == db.VerificationCandidate || q.VerificationStatus == db.VerificationFalsePositive) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000)
	counts := map[string]int{}
	if as := s.m.Assets(); as != nil {
		if assetCounts, err := as.CountsByType(); err != nil {
			log.Printf("[report] task=%s asset counts: %v", t.ID, err)
		} else {
			for ty, n := range assetCounts {
				if n > 0 {
					counts[ty] = n
				}
			}
		}
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	var ledger *db.CoverageLedger
	if t.CoverageEnabled {
		ledger, _ = s.m.Assets().CoverageLedger(taskID)
	}
	quality := map[int64]db.FindingQuality{}
	if s.m.pg != nil {
		var err error
		if quality, err = s.m.pg.FindingQualityByNodeID(taskID); err != nil {
			log.Printf("[report] task=%s finding quality: %v", t.ID, err)
			writeErr(w, 500, "report unavailable: the finding quality lookup failed, retry")
			return
		}
	}
	findings = filterReportFindings(findings, quality)
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Coverage: ledger, Quality: quality,
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

func (s *Server) pruneExpiredSurfaceMemory(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if pruned, err := s.m.pg.PruneExpiredCompanySurfaceMemory(pctx, time.Now().UTC()); err != nil && !errors.Is(err, context.Canceled) {
		log.Printf("[surface-memory] prune expired failed: %v", err)
	} else if pruned > 0 {
		log.Printf("[surface-memory] pruned %d expired entries", pruned)
	}
}

func (s *Server) runSurfaceMemoryPruneLoop(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.pruneExpiredSurfaceMemory(ctx)
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pruneExpiredSurfaceMemory(ctx)
		}
	}
}

func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	force := q.Get("force") == "1" || strings.EqualFold(q.Get("force"), "true")
	includeInactive := q.Get("include_inactive") == "1" || strings.EqualFold(q.Get("include_inactive"), "true")
	s.pruneExpiredSurfaceMemory(r.Context())
	res, err := s.RunStorageGC(r.Context(), StorageGCOptions{
		Force:              force,
		IncludeAllInactive: includeInactive,
	})
	writeJSONOrErr(w, 200, res, err)
}

// --- utils ---

func isOriginAllowedForRequest(r *http.Request) bool {
	return isOriginAllowedForRequestWithProxies(r, nil)
}

func isOriginAllowedForRequestWithProxies(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil {
		return false
	}
	reqScheme := "http"
	if r.TLS != nil {
		reqScheme = "https"
	} else if len(trustedProxies) > 0 {
		if addr, err := netip.ParseAddr(peerIP(r)); err == nil && isTrusted(addr, trustedProxies) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			reqScheme = "https"
		}
	}
	return isOriginAllowedWithScheme(r.Header.Get("Origin"), r.Host, reqScheme)
}

func isOriginAllowedWithScheme(orig, host, reqScheme string) bool {
	orig = strings.TrimSpace(orig)
	if orig == "" {
		return true
	}
	u, err := url.Parse(orig)
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if allow := strings.TrimSpace(os.Getenv("ARTEX_ALLOWED_ORIGINS")); allow != "" {
		if scheme == "http" || scheme == "https" || scheme == "chrome-extension" || scheme == "moz-extension" {
			for _, part := range strings.Split(allow, ",") {
				part = strings.TrimSpace(part)
				if part != "" && strings.EqualFold(part, orig) {
					return true
				}
			}
		}
	}
	if scheme != "http" && scheme != "https" {
		return false
	}
	if strings.EqualFold(u.Host, host) {
		if reqScheme == "" || scheme == reqScheme {
			return true
		}
	}
	return false
}

func cors(next http.Handler) http.Handler {
	return corsWithProxies(nil, next)
}

func corsWithProxies(trustedProxies []netip.Prefix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		orig := strings.TrimSpace(r.Header.Get("Origin"))
		allowed := orig != "" && isOriginAllowedForRequestWithProxies(r, trustedProxies)
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", orig)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions {
			if orig != "" && !allowed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONETag(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	h := fnv.New64a()
	_, _ = h.Write(b)
	etag := fmt.Sprintf(`W/"%x"`, h.Sum64())
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache")
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
