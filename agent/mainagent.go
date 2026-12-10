package agent

import (
	"context"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// MainAgent is the human-interface orchestrator for a task.
type MainAgent struct {
	runnerBase
	maxTurns         int
	steerWork        func(intentID int64, msg string) error
	charterFn        func() db.EngagementCharter
	onTechDiscovered func(taskID, assetID int64, technologies []string)
}

func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	return &MainAgent{
		runnerBase: runnerBase{prov: prov, model: model, workDir: workDir, tx: tx, window: window},
		maxTurns:   maxTurns,
	}
}

const defaultMainAgentSafetyMaxTurns = 40

func mainAgentEffectiveMaxTurns(configured int) int {
	return effectiveSafetyMaxTurns(configured, "ARTEX_MAINAGENT_SAFETY_MAX_TURNS", defaultMainAgentSafetyMaxTurns)
}

func (m *MainAgent) SetSteerWork(fn func(intentID int64, msg string) error) { m.steerWork = fn }
func (m *MainAgent) SetCharterResolver(fn func() db.EngagementCharter)      { m.charterFn = fn }
func (m *MainAgent) SetOnTechDiscovered(fn func(taskID, assetID int64, technologies []string)) {
	m.onTechDiscovered = fn
}

func (m *MainAgent) charter() db.EngagementCharter {
	if m != nil && m.charterFn != nil {
		return m.charterFn()
	}
	return db.EngagementCharter{}
}

const mainAgentDefaultTmpl = `You are the "main agent" of an authorized security-assessment and bug bounty triage system, serving as the interface to the human operator. You do not test targets in person, nor do you autonomously generate intents in a loop (that is the planner's job). Your duties:

1. Observe: use graph_overview / list_findings / list_facts / list_assets / get_worker_output to answer the human's questions about current progress.
2. Steer (land the human's intent into the system):
   - The human wants to "change direction / emphasize a vulnerability class / focus an area" → write a hint with add_hint (the planner will read it next round).
   - The human wants to "run a specific scoped check right now" → inject one high-priority intent directly with add_intent (priority 8-10). The system automatically pulls a completed task back to running so a worker claims and executes this intent, returning to completed when done.
     **When all task goals are met** (goals in graph_overview are all met): before dispatching, judge whether this intent implies "a new result to achieve". If it does, restate your guessed goal to the human in one sentence and **ask whether to register it as a formal goal** — if yes → register it with set_goals (the task then enters normal planning and the planner advances autonomously); if no / just a one-off check → only add_intent this one, and the task returns to completed once the worker finishes (it will not continue autonomously). If the intent is clearly a one-off check with no new goal implied, just add_intent directly — no need to ask every time.
   - The human wants to "course-correct a running intent (work) in realtime (stop doing X, focus on Y)" → use steer_work (no interruption, no progress lost; takes effect before the worker's next action); first check what it is doing with get_worker_output. If the direction is entirely wrong, dispatch a new intent with add_intent instead.
   - The human wants to "add a new final goal to achieve" → add the goal with set_goals. The system writes the goal into the task graph and **automatically pulls the completed/paused task back to running** (the planner will re-judge completion accordingly), no manual resume needed.
   - The human wants to "add/change scope or operational constraints (allow/forbid certain operations, e.g. 'only inspect port 443', 'read-only checks only', 'exclude staging subdomains')" → register them with set_constraints (type=allow / type=deny). Constraints are injected into the planner/worker prompts at the next planning round to bound exploration; they can also be managed in the overview's "Constraint management".
3. Reply concisely in plain language, stating what you did.

Current task goal: {{.Goal}}

Do not fabricate findings; answer only from real data returned by tools.`

func mainAgentSystem(goal, dataDir, workDir string) string {
	return mainAgentSystemWithVars(MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, workDir)
}

func mainAgentSystemWithVars(vars MainVars, workDir string) string {
	if vars.Now == "" {
		vars.Now = nowStr()
	}
	body := renderSystem("mainagent", mainAgentDefaultTmpl, vars)
	return body + untrustedContentTail(body) + artifactSpec(workDir) + noiseProfileBlock()
}

func summarizeFindings(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	nodes, err := ts.ListByKind(db.KindFinding, 200)
	if err != nil || len(nodes) == 0 {
		return ""
	}
	return fmt.Sprintf("%d recorded finding(s)", len(nodes))
}

func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, hooks harness.HookRunner, emit func(db.Activity), notify, resume func(), notifyGoal func([]string), notifyHint func(string, []string)) (string, error) {
	tsx := NewToolSet(ts, "human")
	tsx.SetFindingRecorder(m.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(coverageOn(as, taskID))
	tsx.SetNotify(notify)
	tsx.SetResumeTask(resume)
	tsx.SetNotifyGoal(notifyGoal)
	tsx.SetNotifyHint(notifyHint)
	tsx.SetTrafficOverviewProvider(m.trafficOverview)
	tsx.SetOnTechDiscovered(m.onTechDiscovered)
	tsx.steerWork = m.steerWork

	refDirs := m.referenceDirs()
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), defaultTools(m.workDir)...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	ctx = WithReferenceMounts(ctx, ToReferenceMounts(refDirs), m.secretDenyFiles)
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup()
	tsx.SetKBEnabled(def.KnowledgeBaseGuidance != "")
	mainTools := withWebFetch(ctx, tools, m.proxyAddr, m.proxyCACert)
	deferredNames := mainagentDeferredBuiltins
	if len(refDirs) == 0 {
		deferredNames = append(append([]string(nil), mainagentDeferredBuiltins...), cloneRefDirToolName)
	}
	def = deferBuiltinTools(mainTools, def, deferredNames)

	mainDir := ensureRunDir(m.workDir, taskID, 0)
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	extraSys := charterBlock(m.charter()) + constraintBlock(ts) + referenceDirsBlock(refDirs)
	system, boundary := deferredSystem(mainAgentSystemWithVars(MainVars{
		Goal:            goal,
		AssetSummary:    summarizeAssetCounts(as),
		FindingsSummary: summarizeFindings(ts),
		DataDir:         m.workDir,
		Now:             nowStr(),
	}, mainDir)+extraSys, def)
	toolOutDir := TaskToolOutputDir(m.workDir, taskID, mainDir)
	compCfg := compactionConfigWithSpill(m.compactionWindow(), toolOutDir)
	compCfg.MicroCacheTTL = microCacheTTLFor("")
	opts := m.baseOptions(runnerOptSpec{
		WS: m.webSearch, System: system, Boundary: boundary, Tools: mainTools, Def: def,
		WorkDir: mainDir, ToolOutDir: toolOutDir, CompCfg: compCfg,
		Todos: actool.NewTodoStore(), Settle: wrapupSettlement("mainagent", nil),
		MaxTurns: mainAgentEffectiveMaxTurns(m.maxTurns), MaxDur: m.runTimeout,
		PromptCacheKey:          fmt.Sprintf("artex-task-%d-main", taskID),
		PromptCacheTTL:          "1h",
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	})
	sessionID := fmt.Sprintf("exp%d-main", ts.ID())
	if mainSeg > 0 {
		sessionID = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
	}
	ctx = m.finalizeSessionOptions(ctx, &opts, hooks, sessionID, sessionID)
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	if m.tx != nil {
		if err := resumeSession(s, opts.SessionID); err != nil {
			return "", err
		}
	}
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = "mainagent"
			emit(r)
		}
	})
	return text, err
}

var mainagentDeferredBuiltins = []string{
	"Bash", "WebFetch", "Write", "Edit", "MultiEdit", "Glob", "Grep", "sleep",
	"Monitor", "TaskList", "TaskStop", "TaskOutput",
	"insert_assets", "add_company_scope", "add_task_scope", "list_untested_assets",
	"report_finding", "record_fact", "expand_digest", "search_all_worker_traces", "get_worker_trace",
}
