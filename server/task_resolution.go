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
	res := taskLLMResolution{ProfileID: &id, Name: p.Name, Format: p.Format, Model: p.Model, Source: source}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	if p.APIKey == "" && cfg.NeedsAPIKey() {
		res.Reason = "LLM profile has no API Key set"
		return res
	}
	if _, _, ok := s.providerForProfile(p.ID); !ok {
		if cfg.OAuthProvider() != "" {
			res.Reason = "OAuth provider is not signed in"
		} else {
			res.Reason = "LLM profile format or parameters are invalid"
		}
		return res
	}
	res.Available = true
	return res
}

// Mirrors taskLLMRuntime.currentFor: task_role -> task_chain -> agent_binding -> global/env.
func (s *Server) resolveTaskRoleLLM(t *Task, agentKey string) (taskLLMResolution, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return taskLLMResolution{}, fmt.Errorf("database unavailable")
	}
	state := t.llmStateSnapshot()
	if roleID, hasOverride := taskRoleOverrideProfileID(state.RoleProfiles, agentKey); hasOverride {
		p, err := s.m.pg.ProfileByID(roleID)
		if err != nil {
			return taskLLMResolution{}, fmt.Errorf("load task role LLM profile: %w", err)
		}
		return s.resolutionFromProfile(p, "task_role"), nil
	}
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
				if resolved := s.resolutionFromProfile(p, "agent_binding"); resolved.Available {
					return resolved, nil
				}
			}
		}
	}
	p, err := s.m.pg.ActiveProfile()
	if err != nil {
		return taskLLMResolution{}, fmt.Errorf("load global LLM profile: %w", err)
	}
	if p != nil {
		if resolved := s.resolutionFromProfile(p, "global_profile"); resolved.Available {
			return resolved, nil
		}
	}
	s.cfgMu.Lock()
	on, name, cfg := s.llmOn, s.llmProf, s.llmCfg
	s.cfgMu.Unlock()
	if on {
		return taskLLMResolution{Name: firstNonEmpty(name, "global configuration"), Format: cfg.Provider(), Model: cfg.Model, Source: "environment", Available: true}, nil
	}
	return taskLLMResolution{Source: "global", Reason: "no available LLM profile"}, nil
}

func (s *Server) taskLLMResolutionHandler(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.requireTask(w, r); ok {
		roles := make(map[string]taskLLMResolution, 3)
		for _, k := range []string{"mainagent", "planner", "worker"} {
			resolved, err := s.resolveTaskRoleLLM(t, k)
			if checkErr(w, err) {
				return
			}
			roles[k] = resolved
		}
		writeJSON(w, http.StatusOK, roles)
	}
}
