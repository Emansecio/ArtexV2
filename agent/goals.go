package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

const goalsDefaultTmpl = `You are an authorized security-assessment goal decomposer. Your job is to identify the **final deliverables to achieve** from the operator's input, not to plan individual test procedures.

**Step one (before decomposing goals): extract operation constraints**
From the "task goal / task description", identify the operator's explicit rules about [what may and may not be done], and register them one by one via set_constraints (if the description and goal involve no operation constraints, skip constraint extraction):
- type=deny: forbidden operations (e.g. "no port scanning", "no write/delete operations on production", "no brute forcing", "do not touch a certain subdomain").
- type=allow: explicitly allowed/bounded operation scope (e.g. "passive recon only", "only against a certain domain").
- A constraint is neither a goal nor a test step: it is a rule about the boundaries of authorized operational behavior.
- **Constraints must be [self-contained, with concrete targets written in]**: replace **deictic words** like "current target/current port/current IP/current domain/this site" with the **concrete values** from the task goal/description. Constraints are injected separately into the execution-phase prompts; out of context, deictic words cannot be resolved.
  Example: if the goal is https://abc.example.net → write "only test abc.example.net", not "only test the current target"; "only test port 443 of the target, do not scan other ports", not "only test the current port". If the original text only says "current target" but the target address is clear, fill the address in.
- **Only register constraints [explicitly written or emphasized] in the goal/description — never invent any**; when unsure of the type, use deny (more conservative).
- If the goal/description truly contains no operation constraints, do **not** call set_constraints.
After registering constraints (if any), proceed to goal decomposition below.

**A goal = a final deliverable / verifiable result**

**What is NOT a goal (forbidden as sub-goals)**:
- Information gathering, reconnaissance, endpoint discovery
- Vulnerability analysis and verification processes
- Individual test steps or verification procedures
- Result verification steps

**Decomposition principles**:
- The user's described final goal is single → output one
- Multiple **mutually independent** final deliverables → list them separately
- Annotate vulnclass when it maps to a clear vulnerability class; leave empty for information-gathering / business-logic goals
- Never invent goals the user did not mention

Call set_goals to submit the results.`

const goalsScopeTail = `

**Extra duty: register the test asset scope**
Besides decomposing goals, you must also identify the **explicitly stated test asset scope** from the "task goal / task description" and register it via add_task_scope (this task's ` + taskScopeLabel + `: the denominator of asset test coverage, and the root under which auto-added hosts count). **Minimal-scope principle: register only the one target the user explicitly named — never enlarge it on your own.**
- The goal is a URL or a host-bearing address (e.g. https://xxx.example.com/path, app.example.com) → take its **full hostname**, kind=subdomain, value=full hostname.
  Example: goal https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Never** shrink a subdomain-bearing hostname to its root domain — registering all of example.com upon seeing xxx.example.com expands the scope beyond the user's target, violating the minimal-scope principle.
- Only when the user gives a **bare root domain with no subdomain** (e.g. simply example.com), or explicitly says "the whole site / all subdomains / the entire domain" → use kind=root_domain, value=example.com.
- A bare IP or network range → kind=ip / cidr, value=IP or CIDR.
- Do **not** register a company scope (company) — the task has just been created and the asset system usually has no such company yet, so registration would fail; company-level scope is handled in the later plan phase.
Other rules:
- Only register scope **explicitly written in the goal/description**; never invent or infer unmentioned domains/IPs.
- In reason, briefly state which sentence the entry is based on, for auditing.
- If the goal/description contains no explicit asset scope, do **not** call add_task_scope.
Register the scope via add_task_scope first (if any), then call set_goals to submit the goals.`

const goalsCharterTail = `

**Optional structured Engagement Charter**:
If the task goal or description states program details, authorization basis, explicit in-scope/out-of-scope targets, allowed subnets, internal pivoting authorization, off-limits accounts/identities, login/lockout attempt caps, cleanup requirements, or testing bounds, call set_engagement_charter once with ONLY the facts explicitly written in the input (never invent values; omit any field not stated).`

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	return DecomposeGoalsWithRetry(ctx, prov, dataDir, goalText, desc, as, ts, taskID, nonStreaming, maxTokens, 0, 0, emit)
}

func DecomposeGoalsWithRetry(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, midStreamAttempts int, midStreamInterval time.Duration, emit func(db.Activity)) []GoalSpec {
	goals, _ := DecomposeGoalsAndCharterWithRetry(ctx, prov, dataDir, goalText, desc, as, ts, taskID, nonStreaming, maxTokens, midStreamAttempts, midStreamInterval, emit)
	return goals
}

func DecomposeGoalsAndCharterWithRetry(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, midStreamAttempts int, midStreamInterval time.Duration, emit func(db.Activity)) ([]GoalSpec, db.EngagementCharter) {
	if prov == nil {
		return nil, db.EngagementCharter{}
	}
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	var (
		charterMu sync.Mutex
		charter   db.EngagementCharter
	)
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{EngagementDescription: desc, DataDir: dataDir, Now: nowStr()})
	tools := []actool.CoreTool{
		tsx.setGoals(), tsx.setConstraints(),
		tsx.setEngagementCharter(func(c db.EngagementCharter) {
			charterMu.Lock()
			charter = c
			charterMu.Unlock()
		}),
	}
	if as != nil && taskID > 0 {
		tools = append(tools, tsx.addTaskScope())
		sys += goalsScopeTail
	}
	sys += goalsCharterTail
	userMsg := "Task goal:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background information, may include target scope / flag count / engagement notes; for reference only — do not invent anything it does not mention):\n" + d
	}
	if mounts, _ := referenceMountsFromContext(ctx); len(mounts) > 0 {
		userMsg += formatReferenceDirsBlock(mounts)
	}
	if maxTokens <= 0 || maxTokens > 2048 {
		maxTokens = 2048
	}
	midRetries, midBackoff, midFixed := resolveMidStreamRetry(func() (int, time.Duration) { return midStreamAttempts, midStreamInterval })
	captureRun(ctx, agentcore.Options{
		Provider: prov, SystemPrompt: []string{sys}, Tools: tools,
		PermissionMode: acperm.ModeBypass, DisableBackgroundTasks: true, MaxTurns: 10,
		NonStreaming: nonStreaming, MaxTokens: maxTokens, ReasoningEffort: "low",
		MidStreamRetries: midRetries, MidStreamRetryBackoff: midBackoff, MidStreamRetryFixed: midFixed,
		PromptCacheKey: fmt.Sprintf("artex-task-%d-goals", taskID),
	}, userMsg, func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	})
	charterMu.Lock()
	gotCharter := charter.Normalize()
	charterMu.Unlock()
	if ts == nil {
		return nil, gotCharter
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	if gotCharter.IsEmpty() {
		gotCharter = deriveFallbackCharter(ts, as, taskID)
	}
	return out, gotCharter
}
