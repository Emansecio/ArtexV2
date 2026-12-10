package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Task is one engagement with its own exploration store and shared asset store.
type Task struct {
	ID                                          string                  `json:"id"`
	ExpID                                       int64                   `json:"exploration_id"`
	Name                                        string                  `json:"name"`
	CategoryID                                  *int64                  `json:"category_id,omitempty"`
	CategoryName                                string                  `json:"category_name,omitempty"`
	PinnedAt                                    int64                   `json:"pinned_at,omitempty"`
	Description                                 string                  `json:"description"`
	Goal                                        string                  `json:"goal"`
	CreatedAt                                   int64                   `json:"created_at"`
	CompletedAt                                 int64                   `json:"completed_at,omitempty"`
	EndReason                                   string                  `json:"end_reason,omitempty"`
	ActiveRunSeconds                            int64                   `json:"active_run_seconds"`
	RunSegmentStartedAt                         int64                   `json:"run_segment_started_at,omitempty"`
	StopLoss                                    pgdb.StopLossConfig     `json:"stop_loss"`
	StopLossBaseSeconds                         int64                   `json:"stop_loss_base_seconds"`
	StopLossBaseTokens                          int64                   `json:"stop_loss_base_tokens"`
	StopLossCheckedAt                           int64                   `json:"stop_loss_checked_at,omitempty"`
	StopLossTriggerMetric                       string                  `json:"stop_loss_trigger_metric,omitempty"`
	Paused                                      bool                    `json:"paused"`
	Queued                                      bool                    `json:"queued"`
	QueuedAt                                    int64                   `json:"queued_at,omitempty"`
	QueueMode                                   string                  `json:"queue_mode,omitempty"`
	ParentRef                                   string                  `json:"parent_ref,omitempty"`
	LLMProfileID                                *int64                  `json:"llm_profile_id,omitempty"`
	LLMProfileIDs                               []int64                 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID                          *int64                  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision                            int64                   `json:"-"`
	LLMFailoverState                            string                  `json:"llm_failover_state,omitempty"`
	LLMRotate                                   bool                    `json:"llm_rotate,omitempty"`
	LLMFailoverReason                           string                  `json:"llm_failover_reason,omitempty"`
	RoleLLMProfiles                             map[string]int64        `json:"role_llm_profiles,omitempty"`
	SourceTaskIDs                               []int64                 `json:"source_task_ids,omitempty"`
	CompanyIDs                                  []int64                 `json:"company_ids,omitempty"`
	Status                                      string                  `json:"status"`
	TimeoutSeconds                              int                     `json:"timeout_seconds"`
	PlanHeartbeatSeconds                        int                     `json:"plan_heartbeat_seconds"`
	PlanQuietMode                               bool                    `json:"plan_quiet_mode"`
	CoverageEnabled                             bool                    `json:"coverage_enabled"`
	FirstRunAt                                  int64                   `json:"first_run_at,omitempty"`
	DeadlineAt                                  int64                   `json:"deadline_at,omitempty"`
	Store                                       *pgdb.ExplorationStore  `json:"-"`
	Guard                                       *guard.Guard            `json:"-"`
	TargetGuard                                 *guard.Guard            `json:"-"`
	engagementCharter                           *pgdb.EngagementCharter `json:"-"`
	ReferenceDirs                               []pgdb.ReferenceDir     `json:"reference_dirs,omitempty"`
	maxWorkers                                  atomic.Int64
	targetGate                                  atomic.Bool
	interceptor                                 *intercept.Interceptor
	notify, stopLossWake                        chan struct{}
	wakeCh, goalsGate                           chan struct{}
	stopLossWakeMu, wakeMu, trigMu, goalsGateMu sync.Mutex
	lifecycleMu, llmMu                          sync.RWMutex
	pendingTriggers                             []agent.TriggerEvent
}

func (t *Task) setGoalsGate(ch chan struct{}) {
	if t != nil {
		t.goalsGateMu.Lock()
		t.goalsGate = ch
		t.goalsGateMu.Unlock()
	}
}
func (t *Task) goalsGateChan() <-chan struct{} {
	if t == nil {
		return nil
	}
	t.goalsGateMu.Lock()
	defer t.goalsGateMu.Unlock()
	return t.goalsGate
}
func (t *Task) clearGoalsGate(ch <-chan struct{}) {
	if t != nil {
		t.goalsGateMu.Lock()
		if t.goalsGate == ch {
			t.goalsGate = nil
		}
		t.goalsGateMu.Unlock()
	}
}

type taskLifecycleState struct {
	Name, ParentRef, Status, EndReason, StopLossTriggerMetric, QueueMode, CategoryName string
	PinnedAt, ActiveRunSeconds, RunSegmentStartedAt                                    int64
	StopLoss                                                                           pgdb.StopLossConfig
	StopLossBaseSeconds, StopLossBaseTokens, StopLossCheckedAt                         int64
	PlanQuietMode, Paused, Queued                                                      bool
	QueuedAt, CompletedAt, FirstRunAt, DeadlineAt                                      int64
	SourceTaskIDs, CompanyIDs                                                          []int64
	CategoryID                                                                         *int64
}

func (s taskLifecycleState) activeRunSecondsAt(nowUnix int64) int64 {
	if !s.Paused && !s.Queued && s.RunSegmentStartedAt > 0 && nowUnix > s.RunSegmentStartedAt {
		return s.ActiveRunSeconds + nowUnix - s.RunSegmentStartedAt
	}
	return s.ActiveRunSeconds
}

func (t *Task) ensureStopLossWake() chan struct{} {
	t.stopLossWakeMu.Lock()
	defer t.stopLossWakeMu.Unlock()
	if t.stopLossWake == nil {
		t.stopLossWake = make(chan struct{}, 1)
	}
	return t.stopLossWake
}
func (t *Task) stopLossWakeChan() <-chan struct{} {
	if t == nil {
		return nil
	}
	return t.ensureStopLossWake()
}
func (t *Task) WakeStopLoss() {
	if t == nil {
		return
	}
	select {
	case t.ensureStopLossWake() <- struct{}{}:
	default:
	}
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name: t.Name, PinnedAt: t.PinnedAt, ParentRef: t.ParentRef, PlanQuietMode: t.PlanQuietMode,
		Status: t.Status, EndReason: t.EndReason, ActiveRunSeconds: t.ActiveRunSeconds,
		RunSegmentStartedAt: t.RunSegmentStartedAt, StopLoss: t.StopLoss,
		StopLossBaseSeconds: t.StopLossBaseSeconds, StopLossBaseTokens: t.StopLossBaseTokens,
		StopLossCheckedAt: t.StopLossCheckedAt, StopLossTriggerMetric: t.StopLossTriggerMetric,
		Paused: t.Paused, Queued: t.Queued, QueuedAt: t.QueuedAt, QueueMode: t.QueueMode,
		CompletedAt: t.CompletedAt, FirstRunAt: t.FirstRunAt, DeadlineAt: t.DeadlineAt,
		SourceTaskIDs: append([]int64(nil), t.SourceTaskIDs...), CompanyIDs: append([]int64(nil), t.CompanyIDs...),
		CategoryID: cloneInt64Ptr(t.CategoryID), CategoryName: t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	s := t.lifecycleSnapshotLocked()
	update(&s)
	t.Name, t.PinnedAt, t.ParentRef, t.PlanQuietMode = s.Name, s.PinnedAt, s.ParentRef, s.PlanQuietMode
	t.Status, t.EndReason, t.ActiveRunSeconds, t.RunSegmentStartedAt = s.Status, s.EndReason, s.ActiveRunSeconds, s.RunSegmentStartedAt
	t.StopLoss, t.StopLossBaseSeconds, t.StopLossBaseTokens = s.StopLoss, s.StopLossBaseSeconds, s.StopLossBaseTokens
	t.StopLossCheckedAt, t.StopLossTriggerMetric = s.StopLossCheckedAt, s.StopLossTriggerMetric
	t.Paused, t.Queued, t.QueuedAt, t.QueueMode = s.Paused, s.Queued, s.QueuedAt, s.QueueMode
	t.CompletedAt, t.FirstRunAt, t.DeadlineAt = s.CompletedAt, s.FirstRunAt, s.DeadlineAt
	t.SourceTaskIDs, t.CompanyIDs = append(t.SourceTaskIDs[:0], s.SourceTaskIDs...), append(t.CompanyIDs[:0], s.CompanyIDs...)
	t.CategoryID, t.CategoryName = cloneInt64Ptr(s.CategoryID), s.CategoryName
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	Rotate                        bool
	ProfileID, ActiveID           *int64
	ProfileIDs                    []int64
	ChainRevision                 int64
	FailoverState, FailoverReason string
	RoleProfiles                  map[string]int64
}

func cloneInt64Ptr(v *int64) *int64 {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneRoleLLMProfiles(in map[string]int64) map[string]int64 {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int64, len(in))
	for k, v := range in {
		if v > 0 {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (t *Task) MaxWorkers() int {
	if t == nil {
		return 0
	}
	return int(t.maxWorkers.Load())
}
func (t *Task) SetMaxWorkers(n int) {
	if t != nil {
		t.maxWorkers.Store(int64(max(n, 0)))
	}
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		Rotate: t.LLMRotate, ProfileID: cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs: append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:   cloneInt64Ptr(t.ActiveLLMProfileID), ChainRevision: t.LLMChainRevision,
		FailoverState: t.LLMFailoverState, FailoverReason: t.LLMFailoverReason,
		RoleProfiles: cloneRoleLLMProfiles(t.RoleLLMProfiles),
	}
}

func (t *Task) setLLMStateLocked(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string, rotate *bool, roles *map[string]int64) bool {
	if revision < t.LLMChainRevision {
		return false
	}
	if rotate != nil {
		t.LLMRotate = *rotate
	}
	t.LLMProfileID, t.ActiveLLMProfileID = cloneInt64Ptr(profileID), cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision, t.LLMFailoverState, t.LLMFailoverReason = revision, state, reason
	if roles != nil {
		t.RoleLLMProfiles = cloneRoleLLMProfiles(*roles)
	}
	return true
}

func (t *Task) setLLMStateFromDB(pt *pgdb.Task) bool {
	if t == nil || pt == nil {
		return false
	}
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	return t.setLLMStateLocked(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason, &pt.LLMRotate, &pt.RoleLLMProfiles)
}

func (t *Task) nextRotatedProfile(intentID int64) (int64, bool) {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	if !t.LLMRotate || len(t.LLMProfileIDs) == 0 {
		return 0, false
	}
	idx := int(intentID % int64(len(t.LLMProfileIDs)))
	if idx < 0 {
		idx += len(t.LLMProfileIDs)
	}
	return t.LLMProfileIDs[idx], true
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string, rotate ...bool) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	var rot *bool
	if len(rotate) > 0 {
		rot = &rotate[0]
	}
	return t.setLLMStateLocked(profileID, activeID, profileIDs, revision, state, reason, rot, nil)
}

type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	CleanupWarning    string `json:"cleanup_warning,omitempty"`
}

// Manager owns PostgreSQL stores, recording proxy, and live in-memory Task handles.
type Manager struct {
	dir, active                                                         string
	webSearchBackend, braveKey, tavilyKey, keenableKey, webSearchProxy  string
	globalProxy                                                         string
	trafficOn, llmRecOn, webSearchOn                                    bool
	pg                                                                  *pgdb.DB
	assets                                                              *pgdb.AssetStore
	traffic                                                             *traffic.Traffic
	sessions                                                            *SessionManager
	oob                                                                 *OOBManager
	passiveIntel                                                        *passiveIntelBridge
	enrich                                                              *enrich.Engine
	bountyScope                                                         *bountyScopeRuntime
	interceptor                                                         *intercept.Interceptor
	rewriteSet                                                          atomic.Pointer[rewrite.Set]
	rewriteErrors                                                       rewrite.ErrorLog
	taskRewriteErrors                                                   rewrite.ErrorLog
	hookSet                                                             atomic.Pointer[traffic.HookSet]
	hookLoadErrs                                                        map[int64]string
	rewriteMu, hookMu, taskRewriteMu, companyMu, taskStateMu, workersMu sync.Mutex // companyMu/taskStateMu serialize PG writes with in-memory mirrors
	taskRewriteTimers                                                   map[int64]*time.Timer
	taskHookSets                                                        map[int64]*traffic.HookSet
	onHookTrip                                                          func(*Task, traffic.HookTripNotice)
	mu                                                                  sync.RWMutex
	tasks                                                               map[string]*Task
	liveTokenSpendFn                                                    atomic.Pointer[func(string) int64]
	txStore                                                             atomic.Pointer[transcript.Store]
	mcpPool                                                             atomic.Pointer[mcpPool]
	execPrivMu                                                          sync.RWMutex
	execPriv                                                            ExecPrivilege
	routeRealityMu                                                      sync.Mutex
	routeReality                                                        map[int64]*routeRealityCacheEntry
	bgWG                                                                sync.WaitGroup
	closing                                                             atomic.Bool
	schedWake, notifyWake                                               func()
	workers                                                             atomic.Int64
}

var managersByPG sync.Map // *pgdb.DB -> *Manager

func (m *Manager) SetMCPPool(p *mcpPool) {
	if m == nil {
		return
	}
	m.mcpPool.Store(p)
}

func (m *Manager) SetOnHookCircuitTrip(fn func(*Task, traffic.HookTripNotice)) {
	if m == nil {
		return
	}
	m.taskRewriteMu.Lock()
	m.onHookTrip = fn
	m.taskRewriteMu.Unlock()
}

func (m *Manager) MCPPool() *mcpPool {
	if m == nil {
		return nil
	}
	return m.mcpPool.Load()
}

func (m *Manager) SetTranscriptStore(tx *transcript.Store) {
	if m != nil {
		m.txStore.Store(tx)
	}
}

func (m *Manager) compressTaskTranscriptsAsync(taskID string) {
	if m == nil || m.closing.Load() || m.dir == "" {
		return
	}
	tx := m.txStore.Load()
	if tx == nil {
		return
	}
	var expID int64
	if t, ok := m.Task(taskID); ok && t != nil {
		expID = t.ExpID
	}
	if expID <= 0 && m.pg != nil {
		if n, err := strconv.ParseInt(taskID, 10, 64); err == nil && n > 0 {
			if pt, perr := m.pg.GetTask(n); perr == nil && pt != nil {
				expID = pt.ExplorationID
			}
		}
	}
	if expID <= 0 {
		return
	}
	m.bgWG.Add(1)
	go func() {
		defer m.bgWG.Done()
		compressTaskTranscripts(m.dir, tx, expID)
	}()
}

const (
	settingTrafficCapture      = "traffic_capture"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingKeenableKey         = "keenable_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	settingGlobalProxy         = "global_proxy"
	settingWorkers             = "workers"
	settingLLMRecord           = "llm_record"
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	settingConcurrencyOn       = "task_concurrency_enabled"
	settingConcurrencyLimit    = "task_concurrency_limit"
	settingNoaCompaction       = "noa_compaction"
	settingNoiseProfile        = "noise_profile"
	settingUnattendedMode      = "unattended_mode"
	defaultWebSearchBackend    = "ddgs"
	deepSeekWebSearchBackend   = "deepseek"
	defaultWorkers             = 3
	defaultConcurrencyLimit    = 5
	browserMCPName             = "browser"
)

func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	if on, _, _ := m.pg.GetSetting(settingConcurrencyOn); strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

func (m *Manager) Workers() int {
	if m == nil {
		return defaultWorkers
	}
	if n := m.workers.Load(); n > 0 {
		return int(n)
	}
	m.workersMu.Lock()
	defer m.workersMu.Unlock()
	if n := m.workers.Load(); n > 0 {
		return int(n)
	}
	n := defaultWorkers
	if m.pg != nil {
		v, ok, err := m.pg.GetSetting(settingWorkers)
		if err != nil {
			return defaultWorkers
		}
		if ok {
			if parsed, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && parsed > 0 {
				n = parsed
			}
		}
	}
	m.workers.Store(int64(n))
	return n
}

func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers must be >0")
	}
	m.workersMu.Lock()
	defer m.workersMu.Unlock()
	if err := m.pg.SetSetting(settingWorkers, strconv.Itoa(n)); err != nil {
		return err
	}
	m.workers.Store(int64(n))
	return nil
}

func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and optionally starts the recording proxy.
func NewManager(dir, proxyAddr string) (mgr *Manager, err error) {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] database config source: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = pg.Close()
		}
	}()
	if err = pg.InitSecrets(config.KeyDir()); err != nil {
		return nil, fmt.Errorf("secrets at rest: %w", err)
	}
	if err = pg.RecoverFindingRetests(); err != nil {
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	egress.SetProfile(startupNoiseProfile(pg))
	if e := pg.EnsureLLMRecordsTable(); e != nil {
		log.Printf("[llmrec] create table: %v", e)
	}
	if e := pg.EnsureLLMUsageTable(); e != nil {
		log.Printf("[llmusage] create table: %v", e)
	}
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
	m.interceptor.SetUpstreamProxyCheck(func() bool { return m.ProxyAddr() != "" })
	m.interceptor.SetToolProxyCheck(m.toolUsesProxy)
	m.interceptor.SetDerivedExemptions(m.targetGateEndpoints)
	m.interceptor.SetUnattendedChecker(func() (bool, string) {
		return m.UnattendedMode(), intercept.DefaultUnattendedCeiling
	})
	m.interceptor.SetCharterPolicyResolver(func(taskID string) (string, string) {
		t := m.ResolveTask(taskID)
		if t == nil {
			return "", ""
		}
		c := t.EngagementCharter()
		if c.IsEmpty() {
			return "", ""
		}
		return agent.CharterPromptBlock(c), c.AutonomyCeiling
	})
	if proxyAddr != "" {
		if err = m.initTrafficProxy(dir, proxyAddr); err != nil {
			return nil, err
		}
	}
	m.sessions = newSessionManager(pg, m.traffic, m.interceptor)
	m.oob = newOOBManager(pg)
	m.oob.SetOnHit(func(taskID int64, saved int) {
		if saved <= 0 || taskID <= 0 {
			return
		}
		if t, ok := m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil && !isTerminalStatus(t.lifecycleSnapshot().Status) {
			t.NotifyOOBHit(saved)
		}
	})
	m.trafficOn = defaultTrafficCaptureEnabled(pg)
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	m.webSearchBackend = defaultWebSearchBackend
	for _, pair := range []struct {
		key  string
		dst  *string
		trim bool
	}{
		{settingWebSearchBackend, &m.webSearchBackend, false}, {settingBraveKey, &m.braveKey, false},
		{settingTavilyKey, &m.tavilyKey, false}, {settingKeenableKey, &m.keenableKey, false},
		{settingWebSearchProxy, &m.webSearchProxy, false}, {settingGlobalProxy, &m.globalProxy, true},
	} {
		if v, ok, _ := pg.GetSetting(pair.key); ok && (pair.key != settingWebSearchBackend || v != "") {
			if pair.trim {
				v = strings.TrimSpace(v)
			}
			*pair.dst = v
		}
	}
	if m.traffic != nil {
		if uerr := m.traffic.SetUpstreamProxy(m.globalProxy); uerr != nil {
			log.Printf("[proxy] global proxy %q invalid, ignored: %v", m.globalProxy, uerr)
		}
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	m.initBountyScope()
	m.bootstrapAutoCapabilities()
	m.syncBrowserMCPProxy()
	managersByPG.Store(pg, m)
	m.sessions.setBrowserRefreshFn(m.browserRefreshForProfile)
	return m, nil
}

func (m *Manager) initTrafficProxy(dir, proxyAddr string) error {
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
	if err != nil {
		log.Printf("[traffic] disabled: %v", err)
		return nil
	}
	if err := tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
		if taskID <= 0 {
			return false, errors.New("archived traffic staging log is missing the task ID")
		}
		task, taskErr := m.pg.GetTask(taskID)
		return task == nil, taskErr
	}); err != nil {
		_ = tr.Close()
		return fmt.Errorf("recover traffic delete staging: %w", err)
	}
	m.traffic, m.passiveIntel = tr, newPassiveIntelBridge(m)
	tr.SetObserver(m.passiveIntel.Observe)
	if m.interceptor != nil {
		if derr := tr.SetUpstreamDialer(m.interceptor.DialSOCKS5); derr != nil {
			log.Printf("[traffic] upstream dial gate disabled: %v", derr)
		}
	}
	m.reloadRewriteRules()
	m.reloadTamperHooks()
	if scfg, ok := traffic.SOCKS5ConfigFromEnv(); ok {
		scfg.DialContext, scfg.ResolveUDP4 = m.interceptor.DialSOCKS5, m.interceptor.ResolveUDP4
		if bound, serr := tr.StartSOCKS5(scfg); serr != nil {
			log.Printf("[traffic/socks5] disabled: %v", serr)
		} else if scfg.EnableUDP {
			log.Printf("[traffic/socks5] opt-in SOCKS5 CONNECT + UDP ASSOCIATE listener on %s", bound)
		} else {
			log.Printf("[traffic/socks5] opt-in SOCKS5 CONNECT listener on %s", bound)
		}
	}
	if tcfg, ok := traffic.TransparentTCPConfigFromEnv(); ok {
		tcfg.DialContext = m.interceptor.DialSOCKS5
		if bound, terr := tr.StartTransparentTCP(tcfg); terr != nil {
			log.Printf("[traffic/transparent] disabled: %v", terr)
		} else {
			log.Printf("[traffic/transparent] opt-in transparent TCP listener on %s (Linux IPv4 SO_ORIGINAL_DST)", bound)
		}
	}
	go func() {
		log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
		if err := tr.Start(); err != nil {
			log.Printf("[traffic] proxy stopped: %v", err)
		}
	}()
	return nil
}

func (m *Manager) readBool(src *bool) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return *src
}
func (m *Manager) setBoolSetting(key string, on bool, dst *bool) error {
	if err := m.pg.SetBool(key, on); err != nil {
		return err
	}
	m.mu.Lock()
	*dst = on
	m.mu.Unlock()
	return nil
}
func (m *Manager) TrafficEnabled() bool { return m.readBool(&m.trafficOn) }
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.setBoolSetting(settingTrafficCapture, on, &m.trafficOn); err != nil {
		return err
	}
	m.syncBrowserMCPProxy()
	return nil
}
func (m *Manager) LLMRecordEnabled() bool { return m.readBool(&m.llmRecOn) }
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	return m.setBoolSetting(settingLLMRecord, on, &m.llmRecOn)
}
func (m *Manager) NoaCompactionEnabled() bool     { return m.pg.GetBool(settingNoaCompaction, false) }
func (m *Manager) SetNoaCompaction(on bool) error { return m.pg.SetBool(settingNoaCompaction, on) }
func (m *Manager) LLMPoolEnabled() bool {
	if m == nil || m.pg == nil {
		return false
	}
	if v, ok, err := m.pg.GetSetting(settingLLMPoolOn); err == nil && ok && strings.TrimSpace(v) != "" {
		return parseEnvBoolFlag(v)
	}
	var count int
	if err := m.pg.QueryRow(`SELECT COUNT(*) FROM llm_profiles`).Scan(&count); err == nil {
		return count >= 2
	}
	return false
}
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }
func (m *Manager) LLMPoolBindFallback() bool {
	return m.pg != nil && m.pg.GetBool(settingLLMPoolBindFallback, true)
}
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}
func (m *Manager) SetUnattendedMode(on bool) error { return m.pg.SetBool(settingUnattendedMode, on) }
func (m *Manager) Assets() *pgdb.AssetStore        { return m.assets }
func (m *Manager) PG() *pgdb.DB                    { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic       { return m.traffic }
func (m *Manager) Sessions() *SessionManager {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sessions
}
func (m *Manager) OOB() *OOBManager {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.oob
}

func defaultTrafficCaptureEnabled(pg *pgdb.DB) bool {
	if pg != nil {
		if v, ok, err := pg.GetSetting(settingTrafficCapture); err == nil && ok && strings.TrimSpace(v) != "" {
			return parseEnvBoolFlag(v)
		}
	}
	if env := strings.TrimSpace(os.Getenv("ARTEX_TRAFFIC_CAPTURE")); env != "" {
		return parseEnvBoolFlag(env)
	}
	return true
}

func parseEnvBoolFlag(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func (m *Manager) UnattendedMode() bool {
	if m != nil && m.pg != nil {
		if v, ok, err := m.pg.GetSetting(settingUnattendedMode); err == nil && ok && strings.TrimSpace(v) != "" {
			return parseEnvBoolFlag(v)
		}
	}
	return parseEnvBoolFlag(os.Getenv("ARTEX_UNATTENDED_MODE"))
}

func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, keenableKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.keenableKey, m.webSearchProxy
}

func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, keenableKey, proxy := m.WebSearch()
	if on && ((backend == "brave-free" && strings.TrimSpace(braveKey) == "") || (backend == "tavily" && strings.TrimSpace(tavilyKey) == "")) {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, KeenableKey: keenableKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	return o
}

func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	if p, err := m.pg.ActiveProfile(); err == nil && p != nil {
		return p.BaseURL, p.APIKey, p.Model
	}
	return "", "", ""
}

func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, keenableKey, proxy *string) error {
	if backend = strings.TrimSpace(backend); backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn, m.webSearchBackend = on, backend
	m.mu.Unlock()
	for _, opt := range []struct {
		key  string
		in   *string
		trim bool
		dst  *string
	}{
		{settingBraveKey, braveKey, false, &m.braveKey}, {settingTavilyKey, tavilyKey, false, &m.tavilyKey},
		{settingKeenableKey, keenableKey, false, &m.keenableKey}, {settingWebSearchProxy, proxy, true, &m.webSearchProxy},
	} {
		if opt.in == nil {
			continue
		}
		v := *opt.in
		if opt.trim {
			v = strings.TrimSpace(v)
		}
		if err := m.pg.SetSetting(opt.key, v); err != nil {
			return err
		}
		m.mu.Lock()
		*opt.dst = v
		m.mu.Unlock()
	}
	return nil
}

// syncBrowserMCPProxy reconciles the browser MCP's proxy args/CA env; caller must NOT hold m.mu.
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to read MCP list: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return
	}
	proxy, cert := m.ProxyAddr(), m.ProxyCACert()
	args, env := stripProxyArgs(decodeStrSlice(srv.Args)), decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args, srv.Env = encodeJSON(args), encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return
	}
	if pool := m.MCPPool(); pool != nil {
		pool.Invalidate(srv.ID)
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP now has the capture proxy %s attached (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP capture proxy configuration removed")
	}
}

func stripBrowserTaskArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--proxy-server" || a == "--proxy-bypass" || a == "--output-dir":
			i++
		case strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") || strings.HasPrefix(a, "--output-dir="):
		case a == "--isolated" || a == "--ignore-https-errors":
		default:
			out = append(out, a)
		}
	}
	return out
}

func materializeBrowserMCPForTask(base *pgdb.MCPServer, taskID int64, proxyAddr, caCert, dataDir string) *pgdb.MCPServer {
	if base == nil || taskID <= 0 {
		return base
	}
	cp := cloneMCPServer(base)
	args := stripBrowserTaskArgs(decodeStrSlice(cp.Args))
	env := decodeStrMap(cp.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	args = append(args, "--isolated", "--ignore-https-errors")
	if dataDir != "" {
		outDir := filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10), "browser-out")
		_ = os.MkdirAll(outDir, 0o755)
		args = append(args, "--output-dir", outDir)
	}
	if proxyAddr != "" {
		args = append(args, "--proxy-server", proxyAddr)
		if caCert != "" {
			env["NODE_EXTRA_CA_CERTS"] = caCert
		}
	}
	if collectorPath := resolveBrowserClientCollector(dataDir); collectorPath != "" && !slices.Contains(args, "--init-script") {
		args = append(args, "--init-script", collectorPath)
	} else if !slices.Contains(args, "--init-script") {
		log.Printf("[browser-mcp] warning: client-collector.js not found in tools/patchright-mcp or %s", filepath.Join(dataDir, "patchright-mcp"))
	}
	cp.Args, cp.Env = encodeJSON(args), encodeJSON(env)
	return cp
}

func materializePatchrightScripts(dataDir string) {
	if dataDir == "" {
		return
	}
	dstDir := filepath.Join(dataDir, "patchright-mcp")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return
	}
	srcDirs := []string{filepath.Join("tools", "patchright-mcp")}
	if exe, err := os.Executable(); err == nil {
		srcDirs = append(srcDirs, filepath.Join(filepath.Dir(exe), "tools", "patchright-mcp"))
	}
	for _, name := range []string{"client-collector.js", "xss-oracle.mjs"} {
		dst := filepath.Join(dstDir, name)
		if st, err := os.Stat(dst); err == nil && !st.IsDir() {
			continue
		}
		for _, sd := range srcDirs {
			src := filepath.Join(sd, name)
			data, err := os.ReadFile(src)
			if err == nil && len(data) > 0 {
				_ = os.WriteFile(dst, data, 0o644)
				break
			}
		}
	}
}

func resolveBrowserClientCollector(dataDir string) string {
	materializePatchrightScripts(dataDir)
	candidates := []string{
		filepath.Join("tools", "patchright-mcp", "client-collector.js"),
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "tools", "patchright-mcp", "client-collector.js"))
	}
	if dataDir != "" {
		candidates = append(candidates, filepath.Join(dataDir, "patchright-mcp", "client-collector.js"))
	}
	for _, p := range candidates {
		if abs, err := filepath.Abs(p); err == nil {
			if st, err := os.Stat(abs); err == nil && !st.IsDir() {
				return abs
			}
		}
	}
	return ""
}

func (m *Manager) browserMCPForTask(base *pgdb.MCPServer, taskID int64) *pgdb.MCPServer {
	if m == nil || base == nil || taskID <= 0 {
		return base
	}
	taskStr := strconv.FormatInt(taskID, 10)
	return materializeBrowserMCPForTask(base, taskID, m.ProxyAddrForTask(taskStr), m.ProxyCACert(), m.dir)
}

func (m *Manager) SetExecPrivilege(p ExecPrivilege) {
	if m == nil {
		return
	}
	m.execPrivMu.Lock()
	m.execPriv = p
	m.execPrivMu.Unlock()
}

func (m *Manager) execPrivilege() ExecPrivilege {
	if m == nil {
		return ExecPrivilege{}
	}
	m.execPrivMu.RLock()
	defer m.execPrivMu.RUnlock()
	return m.execPriv
}

func (m *Manager) acquireTaskBrowserTools(ctx context.Context, taskID int64) ([]actool.CoreTool, error) {
	if m == nil || m.pg == nil {
		return nil, errors.New("manager unavailable")
	}
	pool := m.MCPPool()
	if pool == nil {
		return nil, errors.New("mcp pool unavailable for browser")
	}
	servers, err := m.pg.ListMCP()
	if err != nil {
		return nil, fmt.Errorf("list mcp servers: %w", err)
	}
	var browserSrv *pgdb.MCPServer
	for _, s := range servers {
		if s != nil && s.Enabled && s.Name == browserMCPName {
			browserSrv = s
			break
		}
	}
	if browserSrv == nil {
		return nil, errors.New("browser MCP not configured or disabled")
	}
	scopedSrv := m.browserMCPForTask(browserSrv, taskID)
	scope := fmt.Sprintf("task:%d", taskID)
	tools, err := pool.AcquireScoped(ctx, scopedSrv, m.execPrivilege(), scope)
	if err != nil {
		return nil, fmt.Errorf("acquire task browser MCP: %w", err)
	}
	return tools, nil
}

func (m *Manager) browserRefreshForProfile(ctx context.Context, taskID int64, recipe RefreshRecipe) (map[string]string, map[string]string, error) {
	tools, err := m.acquireTaskBrowserTools(ctx, taskID)
	if err != nil {
		return nil, nil, err
	}
	if err := runBrowserRefreshSteps(ctx, tools, recipe); err != nil {
		return nil, nil, err
	}
	cookies, headers := harvestBrowserAuthState(ctx, tools, recipe.BrowserRefreshURL, recipe)
	return cookies, headers, nil
}

func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++
		} else if !strings.HasPrefix(a, "--proxy-server=") && !strings.HasPrefix(a, "--proxy-bypass=") {
			out = append(out, a)
		}
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) (out []string) {
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 && (json.Unmarshal(raw, &out) != nil || out == nil) {
		return map[string]string{}
	}
	return out
}
func encodeJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func targetGateURLChecker(defaultTool string) func(context.Context, string, string) error {
	return func(ctx context.Context, toolName, rawURL string) error {
		name := strings.TrimSpace(toolName)
		if name == "" {
			name = defaultTool
		}
		if res := intercept.GateRenderedURL(ctx, name, rawURL); res.Code != "" {
			msg := "[ARTEX platform control, not target defense] " + res.Code + ": " + res.Reason
			if res.Code == intercept.TargetApprovalPending {
				msg += " An approval was requested. Retry the same call after the approval."
			}
			return errors.New(msg)
		}
		return nil
	}
}

func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	opts := traffic.ToolOptions{
		RunContextFrom: func(ctx context.Context) (int64, int64) {
			ri := agent.RunInfoFrom(ctx)
			return ri.TaskID, ri.IntentID
		},
		DialContext:       intercept.PinnedDialer("traffic_suite", false),
		CheckURL:          targetGateURLChecker("traffic_suite"),
		CheckRouteReality: m.checkRouteReality,
		IsDiscoveryIntent: func(ctx context.Context) bool {
			return agent.RunInfoFrom(ctx).IntentMode == agent.IntentModePassiveDiscovery
		},
		OnFuzzComplete: m.recordFuzzCoverage,
	}
	if sess := m.Sessions(); sess != nil {
		opts.Session = sess
	}
	if oob := m.OOB(); oob != nil {
		opts.OOB = oob
	}
	return m.traffic.ToolsWithOptions(opts)
}

type routeRealityCacheEntry struct {
	checker *traffic.RouteRealityChecker
	builtAt time.Time
}

const routeRealityCacheTTL = 5 * time.Second

func (m *Manager) checkRouteReality(ctx context.Context, taskID int64, _, method, rawURL string) *traffic.RouteRealityWarning {
	if m == nil || taskID <= 0 || strings.TrimSpace(rawURL) == "" {
		return nil
	}
	m.routeRealityMu.Lock()
	if m.routeReality == nil {
		m.routeReality = make(map[int64]*routeRealityCacheEntry)
	}
	ent := m.routeReality[taskID]
	var checker *traffic.RouteRealityChecker
	if ent != nil && time.Since(ent.builtAt) < routeRealityCacheTTL {
		checker = ent.checker
	}
	m.routeRealityMu.Unlock()

	if checker == nil {
		checker = m.buildRouteRealityChecker(ctx, taskID)
		m.routeRealityMu.Lock()
		if len(m.routeReality) > 64 {
			clear(m.routeReality)
		}
		m.routeReality[taskID] = &routeRealityCacheEntry{checker: checker, builtAt: time.Now()}
		m.routeRealityMu.Unlock()
	}
	w := checker.Check(method, rawURL)
	return &w
}

func (m *Manager) buildRouteRealityChecker(ctx context.Context, taskID int64) *traffic.RouteRealityChecker {
	checker := traffic.NewRouteRealityChecker()
	if m.traffic != nil {
		exclStatic := false
		if routes, _, err := m.traffic.QuerySiteMapContext(ctx, traffic.SiteMapQuery{
			TaskOnly:      true,
			TaskID:        strconv.FormatInt(taskID, 10),
			ExcludeStatic: &exclStatic,
			Limit:         100,
		}); err == nil {
			for _, r := range routes {
				if hasNon404RouteStatus(r.Statuses) && r.Host != "" && r.URLTemplate != "" {
					checker.RecordObservedRoute(r.Method, "https://"+r.Host+r.URLTemplate)
				}
			}
		}
	}
	if m.assets != nil {
		if assets, err := m.assets.QueryByTask(taskID, "", 256, 0); err == nil {
			for _, a := range assets {
				if a != nil && a.URL != "" {
					checker.RecordObservedRoute("GET", a.URL)
				}
			}
		}
	}
	return checker
}

func hasNon404RouteStatus(statuses []int) bool {
	if len(statuses) == 0 {
		return false
	}
	for _, st := range statuses {
		if st != 404 {
			return true
		}
	}
	return false
}

func (m *Manager) recordFuzzCoverage(_ context.Context, taskID, intentID int64, spec traffic.FuzzSpec, method, urlTemplate string, report traffic.FuzzReport) {
	if m == nil || m.assets == nil || taskID <= 0 || report.Sent <= 0 {
		return
	}
	riskArea := inferFuzzCoverageRiskArea(spec)
	surface := truncateCoverageField(strings.TrimSpace(method+" "+urlTemplate), 200)
	if surface == "" {
		surface = truncateCoverageField(urlTemplate, 200)
	}
	if surface == "" {
		return
	}
	outcome := pgdb.OutcomeNoIssueFound
	evidence := strings.TrimSpace(spec.FromID)
	reason := fmt.Sprintf("traffic_fuzz sent %d requests with 0 outliers", report.Sent)
	if len(report.Outliers) > 0 {
		outcome = pgdb.OutcomeNeedsFollowUp
		if report.Outliers[0].TrafficID != "" {
			evidence = report.Outliers[0].TrafficID
		}
		reason = fmt.Sprintf("traffic_fuzz observed %d outlier(s) in %d requests", len(report.Outliers), report.Sent)
	}
	_, _ = m.assets.RecordCoverageAutoBatch(taskID, []pgdb.CoverageEntry{{
		Surface:  surface,
		RiskArea: riskArea,
		Outcome:  outcome,
		Evidence: truncateCoverageField(evidence, 500),
		Reason:   truncateCoverageField(reason, 500),
		Worker:   "traffic_fuzz",
		IntentID: intentID,
	}})
}

func inferFuzzCoverageRiskArea(spec traffic.FuzzSpec) string {
	for _, ps := range spec.PayloadSets {
		switch strings.ToLower(strings.TrimSpace(ps.Preset)) {
		case "sqli_fast":
			return "sqli"
		case "ssti_polyglot":
			return "ssti"
		case "ssrf_schemes":
			return "ssrf"
		case "path_traversal":
			return "lfi"
		case "auth_bypass_headers":
			return "authz"
		case "auto":
			for _, tgt := range spec.Targets {
				paramName := tgt
				if _, after, ok := strings.Cut(tgt, ":"); ok {
					paramName = after
				}
				for _, cls := range traffic.ClassifyParamSemantic(paramName, "") {
					switch strings.ToLower(cls) {
					case "sqli", "idor", "ssrf", "open_redirect", "lfi", "ssti", "cmdi", "xss":
						return strings.ToLower(cls)
					}
				}
			}
			return "fuzzing"
		}
		if strings.EqualFold(ps.Type, "wordlist") {
			return "content_discovery"
		}
	}
	return "fuzzing"
}

func truncateCoverageField(s string, maxRunes int) string {
	s = pgdb.NormalizeCoverageField(s)
	if maxRunes <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		return m.traffic.ProxyAddr()
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

func (m *Manager) ProxyAddrForTask(taskID string) string {
	if m.traffic != nil && m.TrafficEnabled() && taskID != "" {
		return egress.MarkProxyURLForTask(m.traffic.ProxyAddr(), taskID, false)
	}
	return m.ProxyAddr()
}

func (m *Manager) toolUsesProxy(key string) bool {
	if m.pg == nil {
		return false
	}
	t, err := m.pg.GetTool(key)
	if err != nil {
		return true
	}
	if t == nil || t.Kind != "http" {
		return false
	}
	var spec struct {
		Proxy             string `json:"proxy"`
		UseRecordingProxy bool   `json:"use_recording_proxy"`
	}
	if json.Unmarshal(t.Exec, &spec) != nil {
		return false
	}
	return strings.TrimSpace(spec.Proxy) != "" || (spec.UseRecordingProxy && m.ProxyAddr() != "")
}

func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

func (m *Manager) SetGlobalProxy(raw string) error {
	if raw = strings.TrimSpace(raw); raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) Close() error {
	m.closing.Store(true)
	m.closeBountyScope()
	m.bgWG.Wait()
	m.taskRewriteMu.Lock()
	for id, tm := range m.taskRewriteTimers {
		if tm != nil {
			tm.Stop()
		}
		delete(m.taskRewriteTimers, id)
	}
	m.taskRewriteMu.Unlock()
	m.mu.Lock()
	enr, tr, pi, oob := m.enrich, m.traffic, m.passiveIntel, m.oob
	m.enrich, m.passiveIntel, m.oob = nil, nil, nil
	m.mu.Unlock()
	if oob != nil {
		oob.Close()
	}
	if enr != nil {
		enr.Close()
	}
	if tr != nil {
		tr.Close()
	}
	if pi != nil {
		pi.Close()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pg != nil {
		managersByPG.CompareAndDelete(m.pg, m)
	}
	closeUsageSink(m.pg)
	flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if ferr := llmrec.FlushUsageContext(flushCtx); ferr != nil {
		log.Printf("[shutdown] llm_usage flush timed out before pg close: %v", ferr)
	}
	flushCancel()
	if m.pg == nil {
		return nil
	}
	return m.pg.Close()
}

func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}
func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}
func nullTimePtr(nt sql.NullTime) *time.Time {
	if nt.Valid {
		return &nt.Time
	}
	return nil
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	t := &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID, Name: pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName, PinnedAt: unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode, CompletedAt: unixOrZero(pt.CompletedAt),
		Status: pt.Status, EndReason: pt.EndReason, ActiveRunSeconds: pt.ActiveRunSeconds,
		RunSegmentStartedAt: unixOrZero(pt.RunSegmentStartedAt), StopLoss: pt.StopLoss,
		StopLossBaseSeconds: pt.StopLossBaseSeconds, StopLossBaseTokens: pt.StopLossBaseTokens,
		StopLossCheckedAt: unixOrZero(pt.StopLossCheckedAt), StopLossTriggerMetric: pt.StopLossTriggerMetric,
		ParentRef: pt.ParentRef, LLMProfileID: pt.LLMProfileID, LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...),
		ActiveLLMProfileID: pt.ActiveLLMProfileID, LLMRotate: pt.LLMRotate, LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		RoleLLMProfiles: cloneRoleLLMProfiles(pt.RoleLLMProfiles), engagementCharter: cloneEngagementCharter(pt.EngagementCharter),
		ReferenceDirs: slices.Clone(pt.ReferenceDirs),
		SourceTaskIDs: append([]int64(nil), pt.SourceTaskIDs...), CompanyIDs: append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds, PlanQuietMode: pt.PlanQuietMode,
		CoverageEnabled: pt.CoverageEnabled, FirstRunAt: unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: guard.NewWithInterceptor(ic), TargetGuard: guard.NewTargetOnly(ic),
		notify: make(chan struct{}, 1), stopLossWake: make(chan struct{}, 1), interceptor: ic,
	}
	t.targetGate.Store(pt.TargetGate)
	t.SetMaxWorkers(pt.MaxWorkers)
	return t
}

func (t *Task) targetScope(wait time.Duration) intercept.TargetScope {
	return intercept.TargetScope{
		TaskID:       t.ID,
		Enabled:      t.targetGate.Load,
		WaitBound:    wait,
		Interceptor:  t.interceptor,
		CharterAllow: taskCharterAllowFunc(t),
		CharterCheck: taskCharterCheckFunc(t),
	}
}

var searchBackendEndpoints = map[string]string{
	"ddgs": "https://html.duckduckgo.com", "brave-free": "https://api.search.brave.com",
	"tavily": "https://api.tavily.com", "keenable": "https://api.keenable.ai",
}

func (m *Manager) targetGateEndpoints() []string {
	var out []string
	profiles, _ := m.pg.ListProfiles()
	for _, p := range profiles {
		out = append(out, p.BaseURL, p.Proxy)
	}
	if on, backend, _, _, _, searchProxy := m.WebSearch(); on {
		out = append(out, searchBackendEndpoints[backend], searchProxy)
	} else {
		out = append(out, searchProxy)
	}
	return append(out, m.ProxyAddr(), m.GlobalProxy())
}
func (m *Manager) withTaskStateID(id string, fn func(int64) error) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	return fn(n)
}
func (m *Manager) mutateTaskLifecycle(id string, fn func(*taskLifecycleState)) {
	m.mu.RLock()
	t := m.tasks[id]
	m.mu.RUnlock()
	if t != nil {
		t.updateLifecycle(fn)
	}
}
func (m *Manager) updateAllTasksLifecycle(fn func(*taskLifecycleState)) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(fn)
	}
}
func filterInt64(in []int64, drop int64) []int64 {
	out := make([]int64, 0, len(in))
	for _, v := range in {
		if v != drop {
			out = append(out, v)
		}
	}
	return out
}
func (m *Manager) promoteTaskDrafts(pt *pgdb.Task, logPrefix string) {
	if promoted, changed, perr := promoteDraftUploads(m.dir, pt.ID, pt.Description, pt.Goal); perr != nil {
		log.Printf("[%s] promote draft uploads for task #%d: %v", logPrefix, pt.ID, perr)
	} else if changed {
		pt.Description, pt.Goal = promoted[0], promoted[1]
		if uerr := m.pg.UpdateTaskTexts(pt.ID, pt.Description, pt.Goal); uerr != nil {
			log.Printf("[%s] update promoted upload paths for task #%d: %v", logPrefix, pt.ID, uerr)
		}
	}
}
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	task, _ := m.Task(taskID)
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(s *taskLifecycleState) {
		s.Name, s.PinnedAt, s.PlanQuietMode = updated.Name, unixOrZero(updated.PinnedAt), updated.PlanQuietMode
	})
	task.targetGate.Store(updated.TargetGate)
	return task, nil
}
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}
func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	m.promoteTaskDrafts(pt, "task")
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t.ID], m.active = t, t.ID
	m.mu.Unlock()
	m.wakeScheduler()
	return t, nil
}
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.updateAllTasksLifecycle(func(s *taskLifecycleState) {
		if s.CategoryID != nil && *s.CategoryID == id {
			s.CategoryName = category.Name
		}
	})
	return category, nil
}
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.updateAllTasksLifecycle(func(s *taskLifecycleState) {
		if s.CategoryID != nil && *s.CategoryID == id {
			s.CategoryID, s.CategoryName = nil, ""
		}
	})
	return true, nil
}
func categoryNameOrEmpty(c *pgdb.TaskCategory) string {
	if c != nil {
		return c.Name
	}
	return ""
}
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	name := categoryNameOrEmpty(category)
	m.mutateTaskLifecycle(taskID, func(s *taskLifecycleState) { s.CategoryID, s.CategoryName = cloneInt64Ptr(categoryID), name })
	return category, nil
}
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	name, updated := categoryNameOrEmpty(category), make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		tid := strconv.FormatInt(id, 10)
		updated[tid] = true
		if task := m.tasks[tid]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(s *taskLifecycleState) { s.CategoryID, s.CategoryName = cloneInt64Ptr(categoryID), name })
	}
	return updated, category, nil
}
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(s *taskLifecycleState) { s.CompanyIDs = filterInt64(s.CompanyIDs, id) })
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64, rotate ...*bool) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID, rotate...); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	task, ok := m.Task(id)
	if ok {
		task.setLLMStateFromDB(pt)
	}
	if pgdb.IsTerminal(pt.Status) || !ok {
		return 0, nil
	}
	return task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
}
func (m *Manager) UpdateTaskMaxWorkers(id string, maxWorkers int) error {
	if maxWorkers < 0 || maxWorkers > math.MaxInt32 {
		return fmt.Errorf("max_workers must be between 0 and %d", math.MaxInt32)
	}
	return m.withTaskStateID(id, func(n int64) error {
		if err := m.pg.UpdateTaskMaxWorkers(n, maxWorkers); err != nil {
			return err
		}
		if task, ok := m.Task(id); ok {
			task.SetMaxWorkers(maxWorkers)
		}
		return nil
	})
}

func (m *Manager) UpdateTaskRoleLLMProfiles(id string, roles map[string]int64) (map[string]int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, err
	}
	norm, err := m.pg.UpdateTaskRoleLLMProfiles(n, roles)
	if err != nil {
		return nil, err
	}
	if pt, err := m.pg.GetTask(n); err != nil {
		return nil, err
	} else if pt != nil {
		if task, ok := m.Task(id); ok {
			task.setLLMStateFromDB(pt)
		}
	}
	return cloneRoleLLMProfiles(norm), nil
}

func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	for _, pt := range pts {
		m.promoteTaskDrafts(pt, "manager")
	}
	m.mu.Lock()
	var loaded []*Task
	var activeTaskIDs []int64
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.tasks[id] = t
		loaded = append(loaded, t)
		if !isTerminalStatus(pt.Status) {
			activeTaskIDs = append(activeTaskIDs, pt.ID)
		}
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	m.mu.Unlock()
	if m.traffic != nil {
		for _, tid := range activeTaskIDs {
			m.syncTaskRewriteOverlay(tid)
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

func (m *Manager) SetTaskPaused(id string, paused bool) error {
	return m.withTaskStateID(id, func(n int64) error {
		if err := m.pg.SetPaused(n, paused); err != nil {
			return err
		}
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) { s.Paused = paused })
		return nil
	})
}

const activeRunAddSQL = `active_run_seconds + COALESCE(GREATEST(0, EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint), 0)`

// ApplyTaskAdmission atomically commits status, paused, queue, timeout-credit, and stop-loss fields.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	return m.withTaskStateID(id, func(n int64) error {
		if queued {
			if mode != "bootstrap" && mode != "resume" {
				return fmt.Errorf("invalid queue mode %q", mode)
			}
		} else {
			mode = ""
		}
		baseTokens, _, _ := m.pg.TaskLLMSpend(id)
		if fn := m.liveTokenSpendFn.Load(); fn != nil && *fn != nil {
			baseTokens = max(baseTokens, (*fn)(id))
		}
		var queuedAt, completedAt, firstRunAt, deadlineAt, segStartedAt, checkedAt sql.NullTime
		var committedMode, committedEndReason, triggerMetric string
		var activeRunSeconds, stopLossBaseSeconds, stopLossBaseTokens int64
		const q = `UPDATE tasks SET status=$2,
			completed_at=CASE WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now()) ELSE NULL END,
			paused=false, queued=$3,
			queued_at=CASE WHEN NOT $3 THEN NULL WHEN $5 AND queued THEN COALESCE(queued_at, now()) ELSE now() END,
			queue_mode=CASE WHEN NOT $3 THEN '' WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap' ELSE 'resume' END,
			first_run_at=CASE WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL ELSE first_run_at END,
			deadline_at=CASE WHEN $6='timeout' AND $2 NOT IN ('done','failed','timeout') THEN NULL WHEN paused_at IS NOT NULL AND deadline_at IS NOT NULL THEN deadline_at + (now() - paused_at) ELSE deadline_at END,
			paused_at=NULL,
			active_run_seconds=CASE WHEN $3 OR $2 IN ('done','failed','timeout') THEN ` + activeRunAddSQL + ` ELSE active_run_seconds END,
			run_segment_started_at=CASE WHEN NOT $3 AND $2 = 'running' THEN COALESCE(run_segment_started_at, now()) ELSE NULL END,
			stop_loss_base_seconds=CASE WHEN end_reason IN ('no_result', 'no_result_paused') AND $2 NOT IN ('done','failed','timeout') THEN ` + activeRunAddSQL + ` ELSE stop_loss_base_seconds END,
			stop_loss_base_tokens=CASE WHEN end_reason IN ('no_result', 'no_result_paused') AND $2 NOT IN ('done','failed','timeout') THEN $7 ELSE stop_loss_base_tokens END,
			stop_loss_checked_at=CASE WHEN end_reason IN ('no_result', 'no_result_paused') AND $2 NOT IN ('done','failed','timeout') THEN NULL ELSE stop_loss_checked_at END,
			stop_loss_trigger_metric=CASE WHEN end_reason IN ('no_result', 'no_result_paused') AND $2 NOT IN ('done','failed','timeout') THEN '' ELSE stop_loss_trigger_metric END,
			end_reason=CASE WHEN $2 NOT IN ('done','failed','timeout') THEN '' ELSE end_reason END
			WHERE id=$1 AND deleted_at IS NULL AND status=$6
			RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at, COALESCE(active_run_seconds,0), run_segment_started_at, COALESCE(stop_loss_base_seconds,0), COALESCE(stop_loss_base_tokens,0), stop_loss_checked_at, COALESCE(stop_loss_trigger_metric,''), COALESCE(end_reason,'')`
		err := m.pg.QueryRow(q, n, status, queued, mode, preservePosition, expectedStatus, baseTokens).
			Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt, &activeRunSeconds, &segStartedAt,
				&stopLossBaseSeconds, &stopLossBaseTokens, &checkedAt, &triggerMetric, &committedEndReason)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
		}
		if err != nil {
			return err
		}
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			s.Status, s.EndReason, s.Paused, s.Queued, s.QueueMode = status, committedEndReason, false, queued, committedMode
			s.ActiveRunSeconds, s.RunSegmentStartedAt = activeRunSeconds, unixOrZero(nullTimePtr(segStartedAt))
			s.StopLossBaseSeconds, s.StopLossBaseTokens = stopLossBaseSeconds, stopLossBaseTokens
			s.StopLossCheckedAt, s.StopLossTriggerMetric = unixOrZero(nullTimePtr(checkedAt)), triggerMetric
			s.QueuedAt, s.CompletedAt = unixNanoOrZero(nullTimePtr(queuedAt)), unixOrZero(nullTimePtr(completedAt))
			s.FirstRunAt, s.DeadlineAt = unixOrZero(nullTimePtr(firstRunAt)), unixOrZero(nullTimePtr(deadlineAt))
		})
		return nil
	})
}

// ApplyTaskPause atomically dequeues and pauses the task, stamping paused_at for deadline credit.
func (m *Manager) ApplyTaskPause(id string) error {
	return m.withTaskStateID(id, func(n int64) error {
		var mode string
		var activeRunSeconds int64
		err := m.pg.QueryRow(`UPDATE tasks SET paused=true, queued=false, queued_at=NULL, paused_at=now(), active_run_seconds=`+activeRunAddSQL+`, run_segment_started_at=NULL
			WHERE id=$1 AND deleted_at IS NULL AND paused=false AND status NOT IN ('done','failed','timeout')
			RETURNING COALESCE(queue_mode,''), COALESCE(active_run_seconds,0)`, n).Scan(&mode, &activeRunSeconds)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s is unavailable for pause", id)
		}
		if err != nil {
			return err
		}
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			s.Paused, s.Queued, s.QueuedAt, s.QueueMode, s.ActiveRunSeconds, s.RunSegmentStartedAt = true, false, 0, mode, activeRunSeconds, 0
		})
		return nil
	})
}

func (m *Manager) EnqueueTask(id, mode string) error {
	return m.withTaskStateID(id, func(n int64) error {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
		var queuedAt time.Time
		var committedMode string
		var activeRunSeconds int64
		err := m.pg.QueryRow(`UPDATE tasks SET queued=true, queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
			queue_mode=CASE WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap' ELSE 'resume' END,
			active_run_seconds=`+activeRunAddSQL+`, run_segment_started_at=NULL
			WHERE id=$1 AND deleted_at IS NULL RETURNING queued_at, queue_mode, COALESCE(active_run_seconds,0)`, n, mode).Scan(&queuedAt, &committedMode, &activeRunSeconds)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("task %s is unavailable for enqueue", id)
		}
		if err != nil {
			return err
		}
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			s.QueuedAt, s.Queued, s.QueueMode, s.ActiveRunSeconds, s.RunSegmentStartedAt = queuedAt.UnixNano(), true, committedMode, activeRunSeconds, 0
		})
		return nil
	})
}

func (m *Manager) DequeueTask(id string, clearMode bool) error {
	return m.withTaskStateID(id, func(n int64) error {
		if err := m.pg.Dequeue(n, clearMode); err != nil {
			return err
		}
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			s.Queued, s.QueuedAt = false, 0
			if clearMode {
				s.QueueMode = ""
			}
		})
		return nil
	})
}

func (m *Manager) TaskStatus(id string) string {
	if t, ok := m.Task(id); ok && t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

func (m *Manager) StampTaskFirstRun(id string) (dlUnix int64, err error) {
	err = m.withTaskStateID(id, func(n int64) error {
		timeout := 0
		if t, ok := m.Task(id); ok && t != nil {
			timeout = t.TimeoutSeconds
		}
		dl, err := m.pg.StampFirstRun(n, timeout)
		if err != nil {
			return err
		}
		dlUnix = unixOrZero(dl)
		nowUnix := time.Now().Unix()
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			if s.FirstRunAt == 0 {
				s.FirstRunAt = nowUnix
			}
			if !s.Paused && !s.Queued && s.RunSegmentStartedAt == 0 {
				s.RunSegmentStartedAt = nowUnix
			}
			s.DeadlineAt = dlUnix
		})
		return nil
	})
	return dlUnix, err
}

func (m *Manager) SetTaskStatusGuarded(id, status, endReason string) (won bool, err error) {
	err = m.withTaskStateID(id, func(n int64) error {
		if won, err = m.pg.SetTerminalStatusGuarded(n, status, endReason); err != nil || !won {
			return err
		}
		nowUnix := time.Now().Unix()
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			s.Status, s.EndReason = status, endReason
			if s.CompletedAt == 0 {
				s.CompletedAt = nowUnix
			}
			if s.RunSegmentStartedAt > 0 {
				s.ActiveRunSeconds += max(nowUnix-s.RunSegmentStartedAt, 0)
				s.RunSegmentStartedAt = 0
			}
		})
		m.teardownTaskTrafficSuite(n)
		m.recordTaskSurfaceMemory(n)
		m.extractLessons(n)
		m.wakeScheduler()
		if status == "done" {
			m.compressTaskTranscriptsAsync(id)
		}
		return nil
	})
	return won, err
}

func (m *Manager) SetTaskStatus(id, status string) error {
	return m.withTaskStateID(id, func(n int64) error {
		if err := m.pg.SetStatus(n, status); err != nil {
			return err
		}
		term := pgdb.IsTerminal(status)
		m.mutateTaskLifecycle(id, func(s *taskLifecycleState) {
			s.Status = status
			if !term {
				s.CompletedAt = 0
			} else if s.CompletedAt == 0 {
				s.CompletedAt = time.Now().Unix()
			}
		})
		if term {
			m.teardownTaskTrafficSuite(n)
			m.recordTaskSurfaceMemory(n)
			m.extractLessons(n)
			m.wakeScheduler()
			if status == "done" {
				m.compressTaskTranscriptsAsync(id)
			}
		}
		return nil
	})
}

func (m *Manager) recordTaskSurfaceMemory(taskID int64) {
	if m == nil || m.pg == nil || m.assets == nil || taskID <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	RecordTaskCompanySurfaceMemory(ctx, m.pg, m.assets, taskID)
}

func (m *Manager) extractLessons(taskID int64) {
	if _, err := m.pg.ExtractLessonsForTask(context.Background(), taskID); err != nil {
		log.Printf("[rsi] lesson extraction failed for task %d: %v", taskID, err)
	}
}

// DeleteTask stages files/traffic, commits the PG cascade, and commits or rolls back external stages.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.teardownTaskTrafficSuite(n)
		m.forgetTask(id, n)
		return result, nil
	}
	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		if fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID); err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}
	var trafficStage *traffic.HostDeleteStage
	var prepare func(pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic && m.traffic != nil {
		prepare = func(p pgdb.TaskDeletePreparation) error {
			if len(p.TrafficHosts) == 0 {
				return nil
			}
			if trafficStage, err = m.traffic.StageDeleteHostsExact(p.TrafficHosts); err != nil {
				return err
			}
			result.TrafficDeleted = trafficStage.Deleted()
			return nil
		}
	}
	dbResult, err := m.pg.DeleteTaskCascadePrepared(n, opts.DeleteAssets, opts.DeleteFindings, opts.DeleteLLMRecords, prepare)
	if err != nil {
		return result, rollbackTaskDelete(err, trafficStage, fileStage)
	}
	result.AssetsDeleted, result.AssetsDetached = dbResult.AssetsDeleted, dbResult.AssetsDetached
	result.FindingsDeleted, result.LLMRecordsDeleted = dbResult.FindingsDeleted, dbResult.LLMRecordsDeleted

	var finalizeErrs []error
	if trafficStage != nil {
		if err := trafficStage.Commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize traffic deletion: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.commit(); err != nil {
			finalizeErrs = append(finalizeErrs, fmt.Errorf("finalize task file deletion: %w", err))
		}
	}
	m.teardownTaskTrafficSuite(n)
	m.forgetTask(id, n)
	if err := errors.Join(finalizeErrs...); err != nil {
		return result, &taskDeleteCommittedError{err: err}
	}
	return result, nil
}

type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}
func (e *taskDeleteCommittedError) Unwrap() error { return e.err }
func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}
func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(s *taskLifecycleState) { s.SourceTaskIDs = filterInt64(s.SourceTaskIDs, numericID) })
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct{ source, staged string }
type taskFileDeleteStage struct {
	stageDir      string
	moves         []stagedTaskPath
	deleted, done bool
}

func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	for _, dir := range []string{filepath.Join(dataDir, "tasks", taskID), agent.TaskSpillDir(dataDir, taskID)} {
		if _, err := os.Lstat(dir); err == nil {
			targets = append(targets, dir)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		if matchesTranscriptEntry(entry, prefix) {
			targets = append(targets, filepath.Join(transcriptDir, entry.Name()))
		}
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}
	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	if stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-"); err != nil {
		return nil, err
	}
	for _, source := range targets {
		staged := filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", len(stage.moves), filepath.Base(source)))
		if err := os.Rename(source, staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: source, staged: staged})
	}
	stage.deleted = true
	return stage, nil
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	s.done = true
	return os.RemoveAll(s.stageDir)
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		mv := s.moves[i]
		if _, err := os.Lstat(mv.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", mv.source))
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", mv.source, err))
		} else if err := os.MkdirAll(filepath.Dir(mv.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", mv.source, err))
		} else if err := os.Rename(mv.staged, mv.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", mv.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := os.RemoveAll(s.stageDir); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	return stage.deleted, stage.commit()
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.tasks[m.active]
}
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}
func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].lifecycleSnapshot(), out[j].lifecycleSnapshot()
		if (a.PinnedAt > 0) != (b.PinnedAt > 0) {
			return a.PinnedAt > 0
		}
		if a.PinnedAt != b.PinnedAt {
			return a.PinnedAt > b.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
	t.WakeWorkers()
}

func (t *Task) wakeSignal() <-chan struct{} {
	if t == nil {
		return nil
	}
	t.wakeMu.Lock()
	defer t.wakeMu.Unlock()
	if t.wakeCh == nil {
		t.wakeCh = make(chan struct{})
	}
	return t.wakeCh
}

func (t *Task) WakeWorkers() {
	if t == nil {
		return
	}
	t.wakeMu.Lock()
	if t.wakeCh != nil {
		close(t.wakeCh)
	}
	t.wakeCh = make(chan struct{})
	t.wakeMu.Unlock()
}

func (t *Task) pushTrigger(ev agent.TriggerEvent) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, ev)
	t.trigMu.Unlock()
	t.Notify()
}
func (t *Task) pushTriggerIf(cond bool, ev agent.TriggerEvent) {
	if cond {
		t.pushTrigger(ev)
		return
	}
	t.Notify()
}
func (t *Task) NotifyDone(intentID int64) {
	t.pushTriggerIf(intentID > 0, agent.TriggerEvent{Kind: "done", IntentID: intentID})
}
func (t *Task) NotifyRefused(intentID int64, detail string) {
	t.pushTriggerIf(intentID > 0, agent.TriggerEvent{Kind: "refused", IntentID: intentID, Detail: strings.TrimSpace(detail)})
}
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.pushTrigger(agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
}
func (t *Task) NotifyFindingVerified(findingID int64, summary string) {
	t.pushTrigger(agent.TriggerEvent{Kind: "finding_verified", IntentID: findingID, Detail: strings.TrimSpace(summary)})
}
func (t *Task) NotifyOOBHit(count int) {
	if count <= 0 {
		return
	}
	t.pushTrigger(agent.TriggerEvent{Kind: "oob_hit", Detail: fmt.Sprintf("%d new out-of-band callback(s) captured", count)})
}
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) > 0 {
		t.pushTrigger(agent.TriggerEvent{Kind: "goal", Goals: texts})
	}
}
func (t *Task) NotifyHint(origin string, texts []string) {
	if len(texts) > 0 {
		t.pushTrigger(agent.TriggerEvent{Kind: "hint", Hints: texts, HintOrigin: origin})
	}
}
func (t *Task) NotifyGoalDeleted(text string) {
	if text = strings.TrimSpace(text); text != "" {
		t.pushTrigger(agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	}
}
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	if oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText); newText != "" {
		t.pushTrigger(agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	}
}
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	t.pushTriggerIf(intentID > 0, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
}

func (t *Task) ReferenceDirsCopy() []pgdb.ReferenceDir {
	if t == nil {
		return nil
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return slices.Clone(t.ReferenceDirs)
}

func cloneEngagementCharter(c *pgdb.EngagementCharter) *pgdb.EngagementCharter {
	if c != nil {
		if norm := c.Normalize(); !norm.IsEmpty() {
			return &norm
		}
	}
	return nil
}
func (t *Task) EngagementCharter() pgdb.EngagementCharter {
	if c := t.EngagementCharterPtr(); c != nil {
		return *c
	}
	return pgdb.EngagementCharter{}
}
func (t *Task) EngagementCharterPtr() *pgdb.EngagementCharter {
	if t == nil {
		return nil
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return cloneEngagementCharter(t.engagementCharter)
}
func (t *Task) SetEngagementCharter(c pgdb.EngagementCharter) {
	if t != nil {
		t.lifecycleMu.Lock()
		t.engagementCharter = cloneEngagementCharter(&c)
		t.lifecycleMu.Unlock()
	}
}
func (m *Manager) SetTaskEngagementCharter(taskID string, c pgdb.EngagementCharter) error {
	if m == nil {
		return nil
	}
	norm := c.Normalize()
	var parsedID int64
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
		parsedID = id
		if m.pg != nil {
			if err := m.pg.UpdateTaskEngagementCharter(id, norm); err != nil {
				return err
			}
		}
	}
	if t, ok := m.Task(taskID); ok {
		t.SetEngagementCharter(norm)
		m.CompileCharterPolicies(parsedID, t, norm)
	}
	return nil
}

func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}
func (m *Manager) wakeScheduler() {
	if m != nil && m.schedWake != nil {
		m.schedWake()
	}
}
func (m *Manager) wakeNotifier() {
	if m != nil && m.notifyWake != nil {
		m.notifyWake()
	}
}
func (t *Task) hasUrgentTrigger() bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	for _, ev := range t.pendingTriggers {
		if ev.Kind != "done" {
			return true
		}
	}
	return false
}
