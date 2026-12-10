package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/bountyscope"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

const testBountyH1JSON = `[
  {
    "name": "Acme Corp",
    "handle": "acme",
    "url": "https://hackerone.com/acme",
    "offers_bounties": true,
    "targets": {
      "in_scope": [
        {
          "asset_identifier": "*.acme.com",
          "asset_type": "WILDCARD",
          "eligible_for_bounty": true,
          "eligible_for_submission": true,
          "max_severity": "high"
        },
        {
          "asset_identifier": "payments.acme.com",
          "asset_type": "URL",
          "eligible_for_bounty": true,
          "eligible_for_submission": true,
          "max_severity": "critical"
        },
        {
          "asset_identifier": "docs.acme.com",
          "asset_type": "URL",
          "eligible_for_bounty": false,
          "eligible_for_submission": true,
          "max_severity": "low"
        }
      ],
      "out_of_scope": [
        {
          "asset_identifier": "status.acme.com",
          "asset_type": "URL",
          "eligible_for_bounty": false,
          "eligible_for_submission": false,
          "max_severity": "none"
        },
        {
          "asset_identifier": "*.sandbox.acme.com",
          "asset_type": "WILDCARD",
          "eligible_for_bounty": false,
          "eligible_for_submission": false,
          "max_severity": "none"
        }
      ]
    }
  }
]`

func newTestBountyIndex(t *testing.T) *bountyscope.Index {
	t.Helper()
	idx := bountyscope.NewIndex()
	if err := idx.LoadJSON(bountyscope.PlatformHackerOne, []byte(testBountyH1JSON)); err != nil {
		t.Fatalf("LoadJSON: %v", err)
	}
	return idx
}

func TestBountyCharterSubdomainMinimalScopeAndBlockRules(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_sub_minimal")
	task, err := pg.CreateTask("Acme App Audit", "Assess https://app.acme.com for auth bypass", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.SetBountyScope(newTestBountyIndex(t))
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)
	m.tasks[th.ID] = th

	hydrated := m.HydrateCharterFromBountyScope(task.ID, th, db.EngagementCharter{})
	if hydrated.IsEmpty() {
		t.Fatal("expected hydrated charter for public subdomain matching catalog")
	}
	// Minimal-scope invariant: single subdomain seed MUST NOT widen InScope.
	if len(hydrated.InScope) != 0 {
		t.Fatalf("single subdomain seed must never widen InScope, got %v", hydrated.InScope)
	}
	if !strings.Contains(hydrated.Program, "Acme Corp") || !strings.Contains(hydrated.AuthorizationBasis, "eligible_for_bounty=true") {
		t.Fatalf("expected program & eligibility annotation, got program=%q auth=%q", hydrated.Program, hydrated.AuthorizationBasis)
	}
	if !slices.Contains(hydrated.OutOfScope, "status.acme.com") || !slices.Contains(hydrated.OutOfScope, "*.sandbox.acme.com") {
		t.Fatalf("expected OutOfScope merged into charter, got %v", hydrated.OutOfScope)
	}

	if err := m.SetTaskEngagementCharter(th.ID, hydrated); err != nil {
		t.Fatalf("SetTaskEngagementCharter: %v", err)
	}

	// Verify CompileCharterPolicies emitted task_constraints + task_intercept_rules(action='block').
	constraints, err := th.Store.ListConstraints()
	if err != nil {
		t.Fatal(err)
	}
	var sawStatusConstraint bool
	for _, c := range constraints {
		if c.Origin == "charter" && c.Kind == "deny" && strings.Contains(c.Text, "status.acme.com") {
			sawStatusConstraint = true
		}
	}
	if !sawStatusConstraint {
		t.Fatalf("expected charter deny constraint for status.acme.com, got %+v", constraints)
	}

	blockRules, _, err := pg.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var sawExact, sawFuzzy bool
	for _, r := range blockRules {
		if r.Kind == "exact_domain" && r.Pattern == "status.acme.com" {
			sawExact = true
		}
		if r.Kind == "fuzzy_domain" && r.Pattern == "sandbox.acme.com" {
			sawFuzzy = true
		}
	}
	if !sawExact || !sawFuzzy {
		t.Fatalf("expected block rules for status.acme.com & sandbox.acme.com, got %+v", blockRules)
	}
}

func TestBountyCharterRootAndProgramSeedsHydratePrioritizedInScope(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_root_prog")
	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.SetBountyScope(newTestBountyIndex(t))

	// Root domain seed.
	rootTask, err := pg.CreateTask("Acme Root", "Audit acme.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(rootTask.ID) })
	thRoot := taskFromPG(rootTask, pg.Exploration(rootTask.ExplorationID), nil)
	rootCharter := m.HydrateCharterFromBountyScope(rootTask.ID, thRoot, db.EngagementCharter{})
	if len(rootCharter.InScope) < 3 {
		t.Fatalf("expected root domain seed to hydrate InScope, got %v", rootCharter.InScope)
	}
	if rootCharter.InScope[0] != "payments.acme.com" {
		t.Fatalf("expected critical paid payments.acme.com first, got %v", rootCharter.InScope)
	}
	if !slices.Contains(rootCharter.OutOfScope, "status.acme.com") {
		t.Fatalf("expected OutOfScope merged, got %v", rootCharter.OutOfScope)
	}

	// Program name seed.
	progTask, err := pg.CreateTask("Acme Program", "Audit bug bounty program acme", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(progTask.ID) })
	thProg := taskFromPG(progTask, pg.Exploration(progTask.ExplorationID), nil)
	progCharter := m.HydrateCharterFromBountyScope(progTask.ID, thProg, db.EngagementCharter{})
	if len(progCharter.InScope) < 3 || !slices.Contains(progCharter.OutOfScope, "status.acme.com") {
		t.Fatalf("program name seed did not hydrate InScope/OutOfScope: %+v", progCharter)
	}
}

func TestBountyCharterNonInterferenceAndOperatorPrecedence(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_guard")
	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.SetBountyScope(newTestBountyIndex(t))

	// 1. Private/local targets never activate bounty scope.
	for _, goal := range []string{
		"Test http://127.0.0.1:8080/login (acme lab)",
		"Audit 10.0.0.5 internal service",
		"Check https://app.acme.internal and acme.local",
		"Audit app.acme.test",
		"Check http://localhost:3000",
	} {
		task, err := pg.CreateTask("Private Target", goal, nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)
		got := m.HydrateCharterFromBountyScope(task.ID, th, db.EngagementCharter{})
		_ = pg.DeleteTask(task.ID)
		if !got.IsEmpty() {
			t.Fatalf("private/local goal %q unexpectedly hydrated charter: %+v", goal, got)
		}
	}

	// 2. Conflicting explicit operator charter (private pentest) is never modified.
	task, err := pg.CreateTask("Private Pentest", "Audit acme.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)

	explicitPrivate := db.EngagementCharter{
		Program:            "Private Q4 Pentest",
		AuthorizationBasis: "Signed SOW private pentest contract",
		InScope:            []string{"status.acme.com"},
	}
	got := m.HydrateCharterFromBountyScope(task.ID, th, explicitPrivate)
	if got.Program != explicitPrivate.Program || len(got.OutOfScope) != 0 || !slices.Equal(got.InScope, explicitPrivate.InScope) {
		t.Fatalf("conflicting explicit operator charter was modified: got=%+v want=%+v", got, explicitPrivate)
	}

	// 3. Non-conflicting operator charter keeps explicit InScope precedence (never widened or blocked).
	explicitSub := db.EngagementCharter{
		InScope: []string{"status.acme.com"},
	}
	gotSub := m.HydrateCharterFromBountyScope(task.ID, th, explicitSub)
	if !slices.Equal(gotSub.InScope, []string{"status.acme.com"}) {
		t.Fatalf("operator explicit InScope was widened/altered: %v", gotSub.InScope)
	}
	if slices.Contains(gotSub.OutOfScope, "status.acme.com") {
		t.Fatalf("program OutOfScope must not conflict with explicit operator InScope: %v", gotSub.OutOfScope)
	}
	if !slices.Contains(gotSub.OutOfScope, "*.sandbox.acme.com") {
		t.Fatalf("expected non-conflicting OutOfScope preserved: %v", gotSub.OutOfScope)
	}
}

func TestBountyProgramLookupToolAndDeferredRegistration(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_tool")
	dir := t.TempDir()
	bountyDir := filepath.Join(dir, bountyTargetsSubdir)
	if err := os.MkdirAll(bountyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bountyDir, bountyscope.PlatformFiles[bountyscope.PlatformHackerOne]), []byte(testBountyH1JSON), 0o644); err != nil {
		t.Fatal(err)
	}

	enr := enrich.New(pg.Assets(), nil, 1)
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), enrich: enr, tasks: map[string]*Task{}}
	m.initBountyScope()
	t.Cleanup(func() {
		m.closeBountyScope()
		enr.Close()
	})
	if m.BountyScope().ProgramCount() != 1 {
		t.Fatalf("expected Manager.initBountyScope to load cached JSON from %s", bountyDir)
	}

	tool := m.toolBountyProgramLookup()
	if tool.Name() != bountyProgramLookupName {
		t.Fatalf("tool name = %q, want %q", tool.Name(), bountyProgramLookupName)
	}
	if targets := intercept.ExtractTargets(tool.Name(), []byte(`{"host":"https://payments.acme.com"}`)); len(targets) != 0 {
		t.Fatalf("bounty_program_lookup must declare no targets, got %+v", targets)
	}

	resultText := func(r actool.Result) string {
		if len(r.Content) == 0 {
			return ""
		}
		return r.Content[0].Text
	}
	if !tool.IsReadOnly(nil) || !tool.IsConcurrencySafe(nil) {
		t.Fatalf("bounty_program_lookup must be read-only and concurrency-safe")
	}
	// Host lookup: in_scope paid critical.
	res, err := tool.Call(context.Background(), json.RawMessage(`{"host":"https://payments.acme.com/v1"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("host lookup failed: err=%v res=%+v", err, res)
	}
	var payOut map[string]any
	if err := json.Unmarshal([]byte(resultText(res)), &payOut); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payOut["status"] != bountyscope.StatusInScope || payOut["eligible_for_bounty"] != true || payOut["max_severity"] != "critical" {
		t.Fatalf("unexpected paid lookup result: %+v", payOut)
	}

	// Host lookup: out_of_scope.
	resOOS, err := tool.Call(context.Background(), json.RawMessage(`{"host":"status.acme.com"}`), nil)
	if err != nil || resOOS.IsError {
		t.Fatalf("oos lookup failed: err=%v res=%+v", err, resOOS)
	}
	if txt := resultText(resOOS); !strings.Contains(txt, `"status":"out_of_scope"`) {
		t.Fatalf("expected out_of_scope, got %s", txt)
	}

	// Private target: non-interference guard.
	resPriv, err := tool.Call(context.Background(), json.RawMessage(`{"host":"192.168.1.10"}`), nil)
	if err != nil || resPriv.IsError {
		t.Fatalf("private lookup failed: err=%v res=%+v", err, resPriv)
	}
	if txt := resultText(resPriv); !strings.Contains(txt, `"status":"non_public"`) {
		t.Fatalf("expected non_public status, got %s", txt)
	}

	// Program lookup.
	resProg, err := tool.Call(context.Background(), json.RawMessage(`{"program":"acme"}`), nil)
	if err != nil || resProg.IsError {
		t.Fatalf("program lookup failed: err=%v res=%+v", err, resProg)
	}
	if txt := resultText(resProg); !strings.Contains(txt, `"handle":"acme"`) || !strings.Contains(txt, `"payments.acme.com"`) {
		t.Fatalf("unexpected program lookup output: %s", txt)
	}

	// Verify deferred tool wiring through wireAgentAugmentWithPool.
	managersByPG.Store(pg, m)
	t.Cleanup(func() { managersByPG.Delete(pg) })
	wireAgentAugmentWithPool(nil, pg, t.TempDir(), func() ([]actool.CoreTool, map[string][]string) {
		return nil, map[string][]string{}
	}, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })

	for _, role := range []string{"worker", "planner", "pentest"} {
		extra, def, cleanup := agent.ToolAugment()(context.Background(), role)
		if cleanup != nil {
			cleanup()
		}
		var hasTool bool
		for _, tl := range extra {
			if tl.Name() == bountyProgramLookupName {
				hasTool = true
				break
			}
		}
		if !hasTool {
			t.Fatalf("role %q missing %s in augmented tools", role, bountyProgramLookupName)
		}
		if !slices.Contains(def.Deferred, bountyProgramLookupName) || !slices.Contains(def.GlobalNames, bountyProgramLookupName) {
			t.Fatalf("role %q missing %s in Deferred/GlobalNames: def=%+v", role, bountyProgramLookupName, def)
		}
	}

	// Verify Manager's enrich engine received the live bounty scope evaluator hook.
	var httpxSeen []string
	mockRunner := func(_ context.Context, toolName string, _ []string, stdin []string) ([]string, error) {
		switch toolName {
		case "subfinder":
			return []string{"status.acme.com", "docs.acme.com", "payments.acme.com"}, nil
		case "dnsx":
			return stdin, nil
		case "httpx":
			httpxSeen = slices.Clone(stdin)
			return []string{"https://payments.acme.com", "https://docs.acme.com"}, nil
		}
		return nil, nil
	}
	_ = m.enrich.BootstrapPreReconTargets(context.Background(), 0, []enrich.BootstrapSeed{
		{Kind: "root_domain", Value: "acme.com"},
	}, mockRunner)
	if slices.Contains(httpxSeen, "status.acme.com") {
		t.Fatalf("Manager enrich hook failed to drop out_of_scope status.acme.com: %v", httpxSeen)
	}
	if len(httpxSeen) == 0 || httpxSeen[0] != "payments.acme.com" {
		t.Fatalf("Manager enrich hook failed to prioritize payments.acme.com first: %v", httpxSeen)
	}
}

func TestBountyCharterOverflowCompilesExtraOutOfScopeBlockRules(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_overflow_oos")
	task, err := pg.CreateTask("Big Program", "Audit bigcorp.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	var oos []bountyscope.TargetEntry
	for i := 1; i <= 16; i++ {
		oos = append(oos, bountyscope.TargetEntry{Raw: "oos" + strconv.Itoa(i) + ".bigcorp.com"})
	}
	idx := bountyscope.NewIndex()
	idx.LoadPrograms([]*bountyscope.Program{{
		Platform:       bountyscope.PlatformHackerOne,
		Handle:         "bigcorp",
		Name:           "BigCorp",
		URL:            "https://hackerone.com/bigcorp",
		OffersBounties: true,
		InScope:        []bountyscope.TargetEntry{{Raw: "*.bigcorp.com", EligibleForBounty: true, MaxSeverity: "high"}},
		OutOfScope:     oos,
	}})

	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.SetBountyScope(idx)
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)
	m.tasks[th.ID] = th

	hydrated := m.HydrateCharterFromBountyScope(task.ID, th, db.EngagementCharter{})
	if err := m.SetTaskEngagementCharter(th.ID, hydrated); err != nil {
		t.Fatalf("SetTaskEngagementCharter: %v", err)
	}
	blockRules, _, err := pg.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(blockRules) != 16 {
		t.Fatalf("expected all 16 out_of_scope block rules compiled despite 12-item charter cap, got %d", len(blockRules))
	}
}

func TestBountyWildcardPathExclusionDoesNotBlockWholeDomain(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_wc_path")
	task, err := pg.CreateTask("Acme App", "Assess https://app.acme.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	idx := bountyscope.NewIndex()
	idx.LoadPrograms([]*bountyscope.Program{{
		Platform:       bountyscope.PlatformHackerOne,
		Handle:         "acme",
		Name:           "Acme Corp",
		URL:            "https://hackerone.com/acme",
		OffersBounties: true,
		InScope:        []bountyscope.TargetEntry{{Raw: "*.acme.com", EligibleForBounty: true, MaxSeverity: "high"}},
		OutOfScope: []bountyscope.TargetEntry{
			{Raw: "https://*.acme.com/blog"},
			{Raw: "status.acme.com"},
		},
	}})

	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.SetBountyScope(idx)
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)
	m.tasks[th.ID] = th

	hydrated := m.HydrateCharterFromBountyScope(task.ID, th, db.EngagementCharter{})
	if err := m.SetTaskEngagementCharter(th.ID, hydrated); err != nil {
		t.Fatalf("SetTaskEngagementCharter: %v", err)
	}
	blockRules, _, err := pg.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range blockRules {
		if r.Kind == "fuzzy_domain" && r.Pattern == "acme.com" {
			t.Fatalf("path-scoped wildcard *.acme.com/blog compiled into whole-domain block rule: %+v", blockRules)
		}
	}
	if len(blockRules) != 1 || blockRules[0].Kind != "exact_domain" || blockRules[0].Pattern != "status.acme.com" {
		t.Fatalf("expected only status.acme.com block rule, got %+v", blockRules)
	}
}

func TestBountyPreReconRespectsConflictingOperatorCharterAndExplicitInScope(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_prerecon_prec")
	enr := enrich.New(pg.Assets(), nil, 1)
	defer enr.Close()
	m := &Manager{pg: pg, assets: pg.Assets(), enrich: enr, tasks: map[string]*Task{}}
	m.SetBountyScope(newTestBountyIndex(t))
	defer m.closeBountyScope()

	// Case 1: Conflicting private pentest charter authorizes status.acme.com -> pre-recon must NOT drop it.
	taskPriv, err := pg.CreateTask("Private Pentest", "Audit acme.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskPriv.ID) })
	thPriv := taskFromPG(taskPriv, pg.Exploration(taskPriv.ExplorationID), nil)
	m.tasks[thPriv.ID] = thPriv
	thPriv.SetEngagementCharter(db.EngagementCharter{
		Program:            "Private Q4 Pentest",
		AuthorizationBasis: "Signed SOW private pentest contract",
		InScope:            []string{"status.acme.com"},
	})

	var httpxPriv []string
	mockRunner := func(dst *[]string) enrich.BootToolRunner {
		return func(_ context.Context, toolName string, _ []string, stdin []string) ([]string, error) {
			switch toolName {
			case "subfinder":
				return []string{"status.acme.com", "payments.acme.com"}, nil
			case "dnsx":
				return stdin, nil
			case "httpx":
				*dst = slices.Clone(stdin)
				return []string{"https://status.acme.com", "https://payments.acme.com"}, nil
			}
			return nil, nil
		}
	}
	_ = m.enrich.BootstrapPreReconTargets(context.Background(), taskPriv.ID, []enrich.BootstrapSeed{
		{Kind: "root_domain", Value: "acme.com"},
	}, mockRunner(&httpxPriv))
	if !slices.Contains(httpxPriv, "status.acme.com") {
		t.Fatalf("private pentest charter must prevent pre-recon from dropping status.acme.com, got %v", httpxPriv)
	}

	// Case 2: Non-conflicting charter with explicit operator InScope=["status.acme.com"] -> pre-recon must NOT drop it.
	taskExpl, err := pg.CreateTask("Explicit Status Audit", "Audit status.acme.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskExpl.ID) })
	thExpl := taskFromPG(taskExpl, pg.Exploration(taskExpl.ExplorationID), nil)
	m.tasks[thExpl.ID] = thExpl
	thExpl.SetEngagementCharter(db.EngagementCharter{
		InScope: []string{"status.acme.com"},
	})
	var httpxExpl []string
	_ = m.enrich.BootstrapPreReconTargets(context.Background(), taskExpl.ID, []enrich.BootstrapSeed{
		{Kind: "root_domain", Value: "acme.com"},
	}, mockRunner(&httpxExpl))
	if !slices.Contains(httpxExpl, "status.acme.com") {
		t.Fatalf("explicit operator InScope must prevent pre-recon from dropping status.acme.com, got %v", httpxExpl)
	}
}

func TestBountyOverflowRespectsPlatformSuffix(t *testing.T) {
	pg := openScratchPGForServerTest(t, "bounty_plat_suffix")
	task, err := pg.CreateTask("Dual Platform", "Audit dual.com", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	var h1OOS, bcOOS []bountyscope.TargetEntry
	for i := 1; i <= 14; i++ {
		h1OOS = append(h1OOS, bountyscope.TargetEntry{Raw: "h1-" + strconv.Itoa(i) + ".dual.com"})
		bcOOS = append(bcOOS, bountyscope.TargetEntry{Raw: "bc-" + strconv.Itoa(i) + ".dual.com"})
	}
	idx := bountyscope.NewIndex()
	idx.LoadPrograms([]*bountyscope.Program{
		{
			Platform:       bountyscope.PlatformHackerOne,
			Handle:         "dual",
			Name:           "Dual Corp",
			URL:            "https://hackerone.com/dual",
			OffersBounties: true,
			InScope:        []bountyscope.TargetEntry{{Raw: "*.dual.com", EligibleForBounty: true, MaxSeverity: "critical"}},
			OutOfScope:     h1OOS,
		},
		{
			Platform:       bountyscope.PlatformBugcrowd,
			Handle:         "dual",
			Name:           "Dual Corp",
			URL:            "https://bugcrowd.com/engagements/dual",
			OffersBounties: true,
			InScope:        []bountyscope.TargetEntry{{Raw: "*.dual.com", EligibleForBounty: true, MaxSeverity: "high"}},
			OutOfScope:     bcOOS,
		},
	})

	m := &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}}
	m.SetBountyScope(idx)
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)
	m.tasks[th.ID] = th

	bcCharter := db.EngagementCharter{
		Program:            "Dual Corp (bugcrowd)",
		AuthorizationBasis: "Public bug bounty program (eligible_for_bounty=true); platform=bugcrowd",
		OutOfScope:         []string{"bc-1.dual.com"},
	}
	if err := m.SetTaskEngagementCharter(th.ID, bcCharter); err != nil {
		t.Fatalf("SetTaskEngagementCharter: %v", err)
	}
	blockRules, _, err := pg.Assets().TaskInterceptRulesSplit(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(blockRules) != 14 {
		t.Fatalf("expected 14 bugcrowd out_of_scope rules, got %d", len(blockRules))
	}
	for _, r := range blockRules {
		if !strings.HasPrefix(r.Pattern, "bc-") {
			t.Fatalf("expected bugcrowd OOS rule, got wrong platform rule: %+v", r)
		}
	}
}
