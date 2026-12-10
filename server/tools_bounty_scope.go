package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/bountyscope"
	actool "github.com/Autumn-27/norma/tool"
)

const bountyProgramLookupName = "bounty_program_lookup"

const bountyProgramLookupDescription = `Query the local offline bug bounty scope index (zero external network traffic) for a public host, domain, URL, or program handle. Returns whether the host is in_scope, out_of_scope, or eligible_for_bounty (paid vs VDP), along with max_severity, program URL, and official out_of_scope exclusions. Never matches private/RFC1918/loopback or *.local/*.test/*.internal targets.`

var bountyProgramLookupDefaultAgents = []string{"worker", "planner", "reporter", "retester", "pentest"}

func (s *Server) toolBountyProgramLookup() actool.CoreTool {
	if s == nil {
		return (*Manager)(nil).toolBountyProgramLookup()
	}
	return s.m.toolBountyProgramLookup()
}

func (m *Manager) toolBountyProgramLookup() actool.CoreTool {
	return roTool(bountyProgramLookupName, bountyProgramLookupDescription, objSchema(map[string]any{
		"host":    strParam("Public hostname, domain, or URL to evaluate against the local bug bounty catalog (e.g. \"api.example.com\" or \"https://app.example.com\")."),
		"program": strParam("Optional bug bounty program handle or name to inspect (e.g. \"example\")."),
		"limit":   intParam("Maximum in_scope / out_of_scope entries to return (default 25, max 100)."),
	}), func(_ context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			Host    string `json:"host"`
			Program string `json:"program"`
			Limit   int    `json:"limit"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
		}
		hostQ := strings.TrimSpace(in.Host)
		progQ := strings.TrimSpace(in.Program)
		if hostQ == "" && progQ == "" {
			return actool.Errorf("host or program is required"), nil
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 25
		}
		if limit > 100 {
			limit = 100
		}

		// Non-interference guard runs even before inspecting the index.
		if hostQ != "" && bountyscope.IsPrivateOrLocal(hostQ) {
			return jsonResult(map[string]any{
				"matched": false,
				"status":  bountyscope.StatusNonPublic,
				"query":   hostQ,
				"note":    "Private, loopback, or local target — public bug bounty scope lookup does not apply.",
			})
		}

		idx := m.BountyScope()
		if idx == nil || idx.ProgramCount() == 0 {
			return jsonResult(map[string]any{
				"matched":       false,
				"index_loaded":  false,
				"program_count": 0,
				"note":          "Local bug bounty scope index is empty (not synced yet or offline).",
			})
		}

		if hostQ != "" {
			match := idx.EvaluateHost(hostQ)
			resp := map[string]any{
				"matched":             match.Matched,
				"index_loaded":        true,
				"query":               hostQ,
				"host":                match.Host,
				"root_domain":         match.RootDomain,
				"status":              match.Status,
				"eligible_for_bounty": match.EligibleForBounty,
				"priority_score":      match.PriorityScore,
			}
			if match.MaxSeverity != "" {
				resp["max_severity"] = match.MaxSeverity
			}
			if match.MatchedPattern != "" {
				resp["matched_pattern"] = match.MatchedPattern
			}
			if match.Program != nil {
				resp["program"] = summarizeBountyProgram(match.Program)
				oos := bountyscope.OutOfScopePatterns(match.Program, match.RootDomain)
				if len(oos) > limit {
					oos = oos[:limit]
				}
				resp["out_of_scope"] = oos
				ranked := bountyscope.RankedInScopeEntries(match.Program)
				if len(ranked) > limit {
					ranked = ranked[:limit]
				}
				resp["in_scope_top"] = summarizeBountyTargets(ranked)
			}
			return jsonResult(resp)
		}

		progs := idx.LookupProgram(progQ)
		if len(progs) == 0 {
			return jsonResult(map[string]any{
				"matched":       false,
				"index_loaded":  true,
				"query":         progQ,
				"program_count": idx.ProgramCount(),
			})
		}
		if len(progs) > 5 {
			progs = progs[:5]
		}
		items := make([]map[string]any, 0, len(progs))
		for _, p := range progs {
			ranked := bountyscope.RankedInScopeEntries(p)
			if len(ranked) > limit {
				ranked = ranked[:limit]
			}
			oos := bountyscope.OutOfScopePatterns(p, "")
			if len(oos) > limit {
				oos = oos[:limit]
			}
			item := summarizeBountyProgram(p)
			item["in_scope"] = summarizeBountyTargets(ranked)
			item["out_of_scope"] = oos
			items = append(items, item)
		}
		return jsonResult(map[string]any{
			"matched":      true,
			"index_loaded": true,
			"query":        progQ,
			"count":        len(items),
			"programs":     items,
		})
	})
}

func summarizeBountyProgram(p *bountyscope.Program) map[string]any {
	if p == nil {
		return nil
	}
	return map[string]any{
		"platform":        p.Platform,
		"handle":          p.Handle,
		"name":            p.Name,
		"url":             p.URL,
		"offers_bounties": p.OffersBounties,
	}
}

func summarizeBountyTargets(entries []bountyscope.TargetEntry) []map[string]any {
	out := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		item := map[string]any{
			"pattern":             e.Pattern,
			"eligible_for_bounty": e.EligibleForBounty,
			"priority_score":      bountyscope.PriorityScore(true, e.EligibleForBounty, e.MaxSeverity),
		}
		if e.MaxSeverity != "" {
			item["max_severity"] = e.MaxSeverity
		}
		if e.AssetType != "" {
			item["asset_type"] = e.AssetType
		}
		out = append(out, item)
	}
	return out
}
