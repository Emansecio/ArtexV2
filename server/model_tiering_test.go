package server

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

func TestClassifyModelTierAndIntentComplexity(t *testing.T) {
	cases := []struct {
		model string
		want  ModelTier
	}{
		{"gpt-4o-mini", TierFast},
		{"claude-3-5-haiku-latest", TierFast},
		{"gemini-2.5-flash", TierFast},
		{"claude-opus-4-6", TierDeep},
		{"gpt-5.4", TierDeep},
		{"o3-pro", TierDeep},
		{"gpt-4o", TierBalanced},
		{"deepseek-v3", TierBalanced},
	}
	for _, tc := range cases {
		if got := classifyModelTier(tc.model, "openai"); got != tc.want {
			t.Errorf("classifyModelTier(%q) = %q, want %q", tc.model, got, tc.want)
		}
	}

	passivePayload, _ := json.Marshal(map[string]any{"mode": agent.IntentModePassiveDiscovery})
	if got := intentComplexityTier(&db.Node{Priority: 5, Payload: passivePayload}); got != TierFast {
		t.Fatalf("passive_discovery tier = %q, want fast", got)
	}
	chainPayload, _ := json.Marshal(map[string]any{"mode": agent.IntentModeActiveVerification, "parent_ids": []int64{10}})
	if got := intentComplexityTier(&db.Node{Priority: 6, Payload: chainPayload}); got != TierDeep {
		t.Fatalf("chained intent tier = %q, want deep", got)
	}
	if got := intentComplexityTier(&db.Node{Priority: 9}); got != TierDeep {
		t.Fatalf("priority>=8 intent tier = %q, want deep", got)
	}
	if got := intentComplexityTier(&db.Node{Priority: 5}); got != TierBalanced {
		t.Fatalf("default intent tier = %q, want balanced", got)
	}
}

func TestPoolForTaskChainSharesRankForSameTier(t *testing.T) {
	pg := openTestPGForAutonomous(t)

	var createdIDs []int64
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		}
	})
	mkProf := func(suffix, model string) int64 {
		var id int64
		name := fmt.Sprintf("tier-rank-%s-%d", suffix, time.Now().UnixNano())
		if err := pg.QueryRow(`INSERT INTO llm_profiles(name, format, model, api_key) VALUES ($1, 'openai', $2, 'sk-test') RETURNING id`, name, model).Scan(&id); err != nil {
			t.Fatalf("seed profile %s: %v", suffix, err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}

	deep1 := mkProf("deep1", "gpt-5.4")
	deep2 := mkProf("deep2", "claude-opus-4-6")
	fast1 := mkProf("fast1", "gpt-4o-mini")

	m := &Manager{pg: pg}
	s := &Server{m: m}
	headProv, headCfg, ok := s.providerForProfile(deep1)
	if !ok {
		t.Fatal("providerForProfile(deep1) failed")
	}
	prov := s.poolForTaskChain([]int64{deep1, deep2, fast1}, headProv, headCfg)
	pool, ok := prov.(*llmpool.Pool)
	if !ok {
		t.Fatalf("expected *llmpool.Pool, got %T", prov)
	}
	members := pool.Members()
	if len(members) < 3 {
		t.Fatalf("expected >=3 pool members, got %d", len(members))
	}
	// deep1 and deep2 share TierDeep -> same RankActive (enables adaptive P90 hedging).
	if members[0].Rank != llmpool.RankActive || members[1].Rank != llmpool.RankActive {
		t.Fatalf("same-tier chain members should share RankActive: m0=%d m1=%d", members[0].Rank, members[1].Rank)
	}
	// fast1 is a different tier -> strictly lower rank.
	if members[2].Rank >= llmpool.RankActive {
		t.Fatalf("different-tier member should have lower rank than RankActive: m2=%d", members[2].Rank)
	}
	var _ llm.Provider = pool
}

func TestCompactionWindowUsesActiveProfileNotMinFallback(t *testing.T) {
	pg := openTestPGForAutonomous(t)

	var createdIDs []int64
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		}
	})
	mkProf := func(suffix, model string, winK int) int64 {
		var id int64
		name := fmt.Sprintf("win-active-%s-%d", suffix, time.Now().UnixNano())
		if err := pg.QueryRow(`INSERT INTO llm_profiles(name, format, model, api_key, context_window_k) VALUES ($1, 'openai', $2, 'sk-test', $3) RETURNING id`, name, model, winK).Scan(&id); err != nil {
			t.Fatalf("seed profile %s: %v", suffix, err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}

	bigID := mkProf("big", "gpt-5.4", 400)
	smallID := mkProf("small", "gpt-4o-mini", 64)

	task, err := pg.CreateTask("compaction window active test", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	m := &Manager{pg: pg, tasks: map[string]*Task{}}
	if _, err := m.ReplaceTaskLLMProfiles(fmt.Sprintf("%d", task.ID), []int64{bigID, smallID}, 0); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	rt := &taskLLMRuntime{s: s, taskID: fmt.Sprintf("%d", task.ID), agentKey: "worker"}
	if got := rt.CompactionWindow(); got != 400000 {
		t.Fatalf("CompactionWindow() = %d, want active profile 400000 (not min fallback 64000)", got)
	}
}
