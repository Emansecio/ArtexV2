package server

import (
	"fmt"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type taskLLMResolution struct {
	ProfileID *int64 `json:"profile_id,omitempty"`
	Name      string `json:"name"`
	Format    string `json:"format"`
	Model     string `json:"model"`
	Source    string `json:"source"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
}

func (s *Server) resolutionFromProfile(p *db.LLMProfile, source string) taskLLMResolution {
	if p == nil {
		return taskLLMResolution{Source: source, Reason: "LLM profile does not exist"}
	}
	id := p.ID
	result := taskLLMResolution{
		ProfileID: &id,
		Name:      p.Name,
		Format:    p.Format,
		Model:     p.Model,
		Source:    source,
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	if p.APIKey == "" && cfg.NeedsAPIKey() {
		result.Reason = "LLM profile has no API Key set"
		return result
	}
	if _, _, ok := s.providerForProfile(p.ID); !ok {
		if cfg.OAuthProvider() != "" {
			result.Reason = "OAuth provider is not signed in"
		} else {
			result.Reason = "LLM profile format or parameters are invalid"
		}
		return result
	}
	result.Available = true
	return result
}

// resolveTaskRoleLLM mirrors taskLLMRuntime.currentFor without creating a provider:
// 1. Task per-role override (task_role; "goals" inherits "planner")
// 2. Explicit task chain (task_chain)
// 3. Global role binding (agent_binding; "goals" falls back to "planner")
// 4. Global active profile / environment config.
// Database failures are returned rather than represented as an unavailable model.
func (s *Server) resolveTaskRoleLLM(t *Task, agentKey string) (taskLLMResolution, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return taskLLMResolution{}, fmt.Errorf("database unavailable")
	}
	state := t.llmStateSnapshot()
	// 1. Task per-role override.
	if roleID, hasOverride := taskRoleOverrideProfileID(state.RoleProfiles, agentKey); hasOverride {
		p, err := s.m.pg.ProfileByID(roleID)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load task role LLM profile: %w", err)
		}
		return s.resolutionFromProfile(p, "task_role"), nil
	}
	// 2. Task general LLM chain.
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID == nil {
			return taskLLMResolution{Source: "task_chain", Reason: "task LLM profile chain quota exhausted"}, nil
		}
		p, err := s.m.pg.ProfileByID(*state.ActiveID)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load task LLM profile: %w", err)
		}
		return s.resolutionFromProfile(p, "task_chain"), nil
	}
	// 3. Global role binding (agents.llm_profile_id), with "goals" -> "planner" fallback.
	lookupKeys := []string{agentKey}
	if agentKey == "goals" {
		lookupKeys = append(lookupKeys, "planner")
	}
	for _, key := range lookupKeys {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load agent %q: %w", key, err)
		}
		if a != nil && a.LLMProfileID != nil {
			p, err := s.m.pg.ProfileByID(*a.LLMProfileID)
			if err != nil {
				return taskLLMResolution{}, fmt.Errorf("load agent LLM profile: %w", err)
			}
			if p != nil {
				resolved := s.resolutionFromProfile(p, "agent_binding")
				if resolved.Available {
					return resolved, nil
				}
			}
		}
	}
	// 4. Global active profile / environment config.
	p, err := s.m.pg.ActiveProfile()
	if err != nil {
		return taskLLMResolution{}, fmt.Errorf("load global LLM profile: %w", err)
	}
	if p != nil {
		resolved := s.resolutionFromProfile(p, "global_profile")
		if resolved.Available {
			return resolved, nil
		}
	}
	s.cfgMu.Lock()
	on, name, cfg := s.llmOn, s.llmProf, s.llmCfg
	s.cfgMu.Unlock()
	if on {
		if name == "" {
			name = "global configuration"
		}
		return taskLLMResolution{
			Name: name, Format: cfg.Provider(), Model: cfg.Model,
			Source: "environment", Available: true,
		}, nil
	}
	return taskLLMResolution{Source: "global", Reason: "no available LLM profile"}, nil
}

func (s *Server) taskLLMResolutionHandler(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	roles := map[string]taskLLMResolution{}
	for responseKey, agentKey := range map[string]string{
		"mainagent": "mainagent",
		"planner":   "planner",
		"worker":    "worker",
	} {
		resolved, err := s.resolveTaskRoleLLM(t, agentKey)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		roles[responseKey] = resolved
	}
	writeJSON(w, http.StatusOK, roles)
}
