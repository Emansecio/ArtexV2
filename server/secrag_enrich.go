package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	secragAdvisoryRe = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,7}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|OSV-[0-9a-z-]+)\b`)
	secragDocRefRe   = regexp.MustCompile(`doc_id=(\d+)[^\n]{0,40}section_id=(\d+)`)
)

// parseSecragCVEOutput extracts deterministic advisory IDs and doc_id:section_id
// refs from a kb_check_package tool response. Returns ok=false when no matches
// are reported so negative lookups never pollute the exploration graph.
func parseSecragCVEOutput(raw string) (advisories, docRefs []string, ok bool) {
	if idx := strings.Index(strings.ToLower(raw), "## unparsed / indeterminate ranges"); idx >= 0 {
		raw = raw[:idx]
	}
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "" || strings.Contains(low, "no known vulnerabilit") || strings.Contains(low, "no matching advisories") || strings.Contains(low, "0 results") {
		return nil, nil, false
	}
	seenAdv := map[string]bool{}
	for _, m := range secragAdvisoryRe.FindAllString(raw, 12) {
		up := strings.ToUpper(m)
		if !seenAdv[up] {
			seenAdv[up] = true
			advisories = append(advisories, up)
		}
	}
	docRefs = parseSecragDocRefs(raw, 5)
	return advisories, docRefs, len(advisories) > 0
}

func parseSecragDocRefs(raw string, limit int) []string {
	if limit <= 0 {
		limit = 3
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range secragDocRefRe.FindAllStringSubmatch(raw, limit*3) {
		if len(m) < 3 {
			continue
		}
		ref := m[1] + ":" + m[2]
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

func (s *Server) callSecragMCPTool(ctx context.Context, toolName string, args map[string]any) (string, bool) {
	if s == nil || s.m == nil || s.m.pg == nil || s.mcpPool == nil {
		return "", false
	}
	mcps, err := s.m.pg.ListMCP()
	if err != nil {
		return "", false
	}
	var secragSrv *db.MCPServer
	for _, m := range mcps {
		if m != nil && m.Name == "secrag" && m.Enabled {
			secragSrv = m
			break
		}
	}
	if secragSrv == nil {
		return "", false
	}
	tools, err := s.mcpPool.Acquire(ctx, secragSrv, s.execPriv)
	if err != nil {
		return "", false
	}
	var target actool.CoreTool
	for _, t := range tools {
		if t != nil && t.Name() == toolName {
			target = t
			break
		}
	}
	if target == nil {
		return "", false
	}
	rawIn, err := json.Marshal(args)
	if err != nil {
		return "", false
	}
	res, err := target.Call(ctx, rawIn, &actool.ToolContext{})
	if err != nil || res.IsError {
		return "", false
	}
	return res.Flatten(), true
}

// triggerSecragPackageEnrich schedules zero-turn background CVE lookups via
// secrag MCP whenever exact package@version strings are discovered on a task.
func (s *Server) triggerSecragPackageEnrich(taskID, assetID int64, technologies []string) {
	if s == nil || s.m == nil || taskID <= 0 || len(technologies) == 0 {
		return
	}
	pkgs := agent.ExtractVersionedPackages(technologies)
	if len(pkgs) == 0 {
		return
	}
	for _, h := range pkgs {
		dedupKey := fmt.Sprintf("%d\x00%s\x00%s", taskID, strings.ToLower(h.Package), strings.ToLower(h.Version))
		if _, seen := s.secragPkgSeen.Load(dedupKey); seen {
			continue
		}
		hint := h
		s.goBG(func() {
			baseCtx := s.ctx
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, cancel := context.WithTimeout(baseCtx, 8*time.Second)
			defer cancel()
			args := map[string]any{
				"package": hint.Package,
				"version": hint.Version,
			}
			if hint.Ecosystem != "" {
				args["ecosystem"] = hint.Ecosystem
			}
			raw, ok := s.callSecragMCPTool(ctx, "mcp__secrag__kb_check_package", args)
			if !ok {
				return
			}
			if _, loaded := s.secragPkgSeen.LoadOrStore(dedupKey, true); !loaded {
				if s.secragPkgSeenCount.Add(1) > 4096 {
					s.secragPkgSeen.Clear()
					s.secragPkgSeenCount.Store(1)
					s.secragPkgSeen.Store(dedupKey, true)
				}
			}
			advisories, docRefs, matched := parseSecragCVEOutput(raw)
			if !matched {
				return
			}
			t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
			if !ok || t == nil || t.Store == nil || isTerminalStatus(t.lifecycleSnapshot().Status) {
				return
			}
			var anchors []int64
			if assetID > 0 {
				anchors = []int64{assetID}
			}
			summary := fmt.Sprintf("SecRAG zero-turn CVE match for %s@%s: %s", hint.Package, hint.Version, strings.Join(advisories, ", "))
			if len(docRefs) > 0 {
				summary += fmt.Sprintf(" (kb_read_section refs: %s)", strings.Join(docRefs, ", "))
			}
			payload := map[string]any{
				"summary":    summary,
				"source":     "third_party_intel",
				"confidence": "inferred",
				"package":    hint.Package,
				"version":    hint.Version,
				"advisories": advisories,
				"kb_refs":    docRefs,
			}
			if _, err := t.Store.AddNode(db.KindFact, payload, 7, "confirmed", "secrag_auto_cve", anchors); err != nil {
				log.Printf("[secrag-enrich] task %d record CVE fact for %s@%s failed: %v", taskID, hint.Package, hint.Version, err)
				return
			}
			t.Notify()
		})
	}
}

// lookupStagnationKBRefs runs a bounded SecRAG bounty search when the planner
// hits stagnation_warning, returning up to 3 doc_id:section_id suggestions.
func (s *Server) lookupStagnationKBRefs(ctx context.Context, query string) []string {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, ok := s.callSecragMCPTool(qCtx, "mcp__secrag__kb_search", map[string]any{
		"query": query,
		"focus": "bounty",
		"limit": 3,
	})
	if !ok {
		return nil
	}
	return parseSecragDocRefs(raw, 3)
}
