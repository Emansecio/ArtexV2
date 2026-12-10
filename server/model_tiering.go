package server

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// ModelTier classifies LLM profiles by relative capability/latency tier for
// automatic intent routing, speculative compaction, and pool rank grouping.
type ModelTier string

const (
	TierFast     ModelTier = "fast"
	TierBalanced ModelTier = "balanced"
	TierDeep     ModelTier = "deep"
)

func tierOrder(t ModelTier) int {
	switch t {
	case TierFast:
		return 0
	case TierBalanced:
		return 1
	case TierDeep:
		return 2
	default:
		return 1
	}
}

// classifyModelTier infers a profile's tier from its model name (pure, zero I/O).
func classifyModelTier(model, _ string) ModelTier {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return TierBalanced
	}
	for _, fast := range []string{"mini", "haiku", "flash", "nano", "lite", "small", "8b", "7b", "3b", "instant", "fast"} {
		if strings.Contains(m, fast) {
			return TierFast
		}
	}
	for _, deep := range []string{"opus", "o1", "o3", "o4", "gpt-5", "sonnet-4", "claude-4", "thinking", "r1", "reasoner", "codex", "-pro", "pro-"} {
		if strings.Contains(m, deep) {
			return TierDeep
		}
	}
	return TierBalanced
}

// intentComplexityTier maps a worker intent to its target ModelTier.
func intentComplexityTier(intent *db.Node) ModelTier {
	if intent == nil {
		return TierBalanced
	}
	var payload struct {
		Mode      string  `json:"mode"`
		Source    string  `json:"source"`
		ParentIDs []int64 `json:"parent_ids"`
	}
	_ = json.Unmarshal(intent.Payload, &payload)
	mode := strings.ToLower(strings.TrimSpace(payload.Mode))
	if mode == agent.IntentModePassiveDiscovery || mode == agent.IntentModeReporting {
		return TierFast
	}
	if intent.Priority >= 8 ||
		strings.Contains(strings.ToLower(intent.Origin), "chain") ||
		strings.Contains(strings.ToLower(payload.Source), "chain") ||
		len(payload.ParentIDs) > 0 {
		return TierDeep
	}
	return TierBalanced
}

// selectProfileForTier picks the best healthy profile from candidateIDs for the
// requested tier, falling back to the closest available tier in candidate order.
func (s *Server) selectProfileForTier(tier ModelTier, candidateIDs []int64) (int64, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || len(candidateIDs) == 0 {
		return 0, false
	}
	wantOrd := tierOrder(tier)
	bestID := int64(0)
	bestDist := 99
	for _, id := range candidateIDs {
		if id <= 0 {
			continue
		}
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil {
			continue
		}
		if s.llmHealth != nil && s.llmHealth.IsOpen(id) {
			continue
		}
		dist := tierOrder(classifyModelTier(p.Model, p.Format)) - wantOrd
		if dist < 0 {
			dist = -dist
		}
		if bestID == 0 || dist < bestDist {
			bestID = id
			bestDist = dist
			if dist == 0 {
				break
			}
		}
	}
	return bestID, bestID > 0
}

// selectIntentTierProfile selects a tier-appropriate profile pin for a worker
// intent when the task uses a multi-profile chain without a fixed worker role override.
func (s *Server) selectIntentTierProfile(taskID string, intent *db.Node) (int64, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || intent == nil {
		return 0, false
	}
	tid, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || tid <= 0 {
		return 0, false
	}
	pt, err := s.m.pg.GetTask(tid)
	if err != nil || pt == nil {
		return 0, false
	}
	if _, hasWorkerRole := taskRoleOverrideProfileID(pt.RoleLLMProfiles, "worker"); hasWorkerRole {
		return 0, false
	}
	if len(pt.ReadyLLMProfileIDs) < 2 {
		return 0, false
	}
	tier := intentComplexityTier(intent)
	return s.selectProfileForTier(tier, pt.ReadyLLMProfileIDs)
}

// resolveEffectiveSummaryProvider returns the explicit ARTEX_SUMMARY_LLM_MODEL
// provider when configured, or automatically selects a healthy TierFast profile
// from llm_profiles (pool-backed when LLMPool is active) to enable
// SpeculativePreCompact and low-cost cold compaction without manual config.
func (s *Server) resolveEffectiveSummaryProvider() (llm.Provider, string, bool) {
	if s == nil {
		return nil, "", false
	}
	if prov, model, ok := agent.SummaryProviderFromEnvWithOAuth(s.ensureOAuth()); ok && prov != nil {
		return prov, model, true
	}
	if s.m == nil || s.m.pg == nil {
		return nil, "", false
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil || len(profs) < 2 {
		return nil, "", false
	}
	var fastIDs []int64
	for _, p := range profs {
		if p != nil && classifyModelTier(p.Model, p.Format) == TierFast {
			fastIDs = append(fastIDs, p.ID)
		}
	}
	if len(fastIDs) == 0 {
		return nil, "", false
	}
	id, ok := s.selectProfileForTier(TierFast, fastIDs)
	if !ok {
		return nil, "", false
	}
	prov, cfg, ok := s.providerForProfile(id)
	if !ok || prov == nil {
		return nil, "", false
	}
	return s.poolForBinding(id, prov, cfg), cfg.Model, true
}
