package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const plantedArtifactOrigin = "planted_artifact"

type plantedArtifactPayload struct {
	Summary         string `json:"summary"`
	ArtifactKind    string `json:"artifact_kind"`
	Host            string `json:"host"`
	Location        string `json:"location"`
	AccessHandle    string `json:"access_handle,omitempty"`
	CleanupCmd      string `json:"cleanup_cmd,omitempty"`
	Status          string `json:"status"`
	CleanupEvidence string `json:"cleanup_evidence,omitempty"`
}

func (p plantedArtifactPayload) toMap() map[string]any {
	m := map[string]any{
		"summary":       p.Summary,
		"artifact_kind": p.ArtifactKind,
		"host":          p.Host,
		"location":      p.Location,
		"status":        p.Status,
	}
	if p.AccessHandle != "" {
		m["access_handle"] = p.AccessHandle
	}
	if p.CleanupCmd != "" {
		m["cleanup_cmd"] = p.CleanupCmd
	}
	if p.CleanupEvidence != "" {
		m["cleanup_evidence"] = p.CleanupEvidence
	}
	return m
}

func normalizeArtifactKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "webshell", "file", "account", "scheduled_task", "vm_extension", "app_secret", "ssh_key", "tunnel", "other":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "other"
	}
}

func (t *ToolSet) recordPlantedArtifact() actool.CoreTool {
	type in struct {
		ArtifactKind string `json:"artifact_kind"`
		Host         string `json:"host"`
		Location     string `json:"location"`
		AccessHandle string `json:"access_handle"`
		CleanupCmd   string `json:"cleanup_cmd"`
		Summary      string `json:"summary"`
	}
	return writeTool(
		"record_planted_artifact",
		"Record (or update) an artifact planted on a target host during this engagement (webshell, uploaded file, created account, scheduled task, VM extension, app secret, SSH key, or tunnel) so other workers reuse existing access instead of uploading duplicates and cleanup can remove it cleanly.\n"+
			"Idempotent by (host, location). Returns: {id, artifact_kind, host, location, status}.",
		obj(map[string]any{
			"artifact_kind": str("webshell | file | account | scheduled_task | vm_extension | app_secret | ssh_key | tunnel | other"),
			"host":          str("target hostname or IP where the artifact was created (required)"),
			"location":      str("path, URL path, account name, or resource ID identifying the artifact (required)"),
			"access_handle": str("optional reusable URL, command, or handle to reuse this access"),
			"cleanup_cmd":   str("optional exact command or API call to remove this artifact during cleanup"),
			"summary":       str("optional concise description of what was planted"),
		}, "artifact_kind", "host", "location"),
		strictJSONTool("invalid input: ", func(_ context.Context, a in) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("record_planted_artifact is not enabled: ExplorationStore is not initialized"), nil
			}
			host := strings.TrimSpace(a.Host)
			loc := strings.TrimSpace(a.Location)
			if host == "" || loc == "" {
				return actool.Errorf("host and location are required"), nil
			}
			kind := normalizeArtifactKind(a.ArtifactKind)
			summary := strings.TrimSpace(a.Summary)
			if summary == "" {
				summary = fmt.Sprintf("Planted %s on %s at %s", kind, host, loc)
			}
			payload := plantedArtifactPayload{
				Summary:      summary,
				ArtifactKind: kind,
				Host:         host,
				Location:     loc,
				AccessHandle: strings.TrimSpace(a.AccessHandle),
				CleanupCmd:   strings.TrimSpace(a.CleanupCmd),
				Status:       "active",
			}
			// Idempotent update when same (host, location) already exists.
			if nodes, err := t.ts.ListNodesByOrigin(db.KindFact, plantedArtifactOrigin, 500); err == nil {
				for _, n := range nodes {
					var cur plantedArtifactPayload
					if json.Unmarshal(n.Payload, &cur) != nil {
						continue
					}
					if strings.EqualFold(cur.Host, host) && strings.EqualFold(cur.Location, loc) {
						if err := t.ts.UpdateNodePayload(n.ID, payload); err != nil {
							return actool.Errorf("update planted artifact failed: " + err.Error()), nil
						}
						t.writes.Facts++
						return jsonResult(map[string]any{"id": n.ID, "artifact_kind": kind, "host": host, "location": loc, "status": "active", "updated": true})
					}
				}
			}
			id, err := t.ts.AddNode(db.KindFact, payload.toMap(), 8, "confirmed", plantedArtifactOrigin, nil)
			if err != nil {
				return actool.Errorf("record_planted_artifact failed: " + err.Error()), nil
			}
			t.writes.Facts++
			return jsonResult(map[string]any{"id": id, "artifact_kind": kind, "host": host, "location": loc, "status": "active"})
		}))
}

func (t *ToolSet) listPlantedArtifacts() actool.CoreTool {
	type in struct {
		Status string `json:"status"`
	}
	return readTool(
		"list_planted_artifacts",
		"List artifacts planted during this task (webshells, files, accounts, tunnels, etc.). Check this BEFORE uploading another webshell or creating duplicate access on a host. Filter by status: active (default), cleaned, or all.",
		obj(map[string]any{
			"status": str("active (default) | cleaned | all"),
		}),
		jsonTool(func(_ context.Context, a in) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("list_planted_artifacts is not enabled: ExplorationStore is not initialized"), nil
			}
			want := strings.ToLower(strings.TrimSpace(a.Status))
			if want == "" {
				want = "active"
			}
			nodes, err := t.ts.ListNodesByOrigin(db.KindFact, plantedArtifactOrigin, 500)
			if err != nil {
				return actool.Errorf("list_planted_artifacts failed: " + err.Error()), nil
			}
			out := make([]map[string]any, 0)
			for _, n := range nodes {
				var p plantedArtifactPayload
				if json.Unmarshal(n.Payload, &p) != nil {
					continue
				}
				st := strings.ToLower(strings.TrimSpace(p.Status))
				if st == "" {
					st = "active"
				}
				if want != "all" && st != want {
					continue
				}
				item := map[string]any{
					"id":            n.ID,
					"artifact_kind": p.ArtifactKind,
					"host":          p.Host,
					"location":      p.Location,
					"status":        st,
				}
				if p.AccessHandle != "" {
					item["access_handle"] = p.AccessHandle
				}
				if p.CleanupCmd != "" {
					item["cleanup_cmd"] = p.CleanupCmd
				}
				if p.CleanupEvidence != "" {
					item["cleanup_evidence"] = p.CleanupEvidence
				}
				out = append(out, item)
			}
			return jsonResult(map[string]any{"artifacts": out})
		}))
}

func (t *ToolSet) markArtifactCleaned() actool.CoreTool {
	type in struct {
		ID       int64  `json:"id"`
		Evidence string `json:"evidence"`
	}
	return writeTool(
		"mark_artifact_cleaned",
		"Mark a previously recorded planted artifact node as cleaned after verifying its removal from the target.",
		obj(map[string]any{
			"id":       intp("node id returned by record_planted_artifact or list_planted_artifacts"),
			"evidence": str("concise verification output proving the artifact was removed"),
		}, "id"),
		strictJSONTool("invalid input: ", func(_ context.Context, a in) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("mark_artifact_cleaned is not enabled: ExplorationStore is not initialized"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id must be positive"), nil
			}
			n, err := t.ts.GetNode(a.ID)
			if err != nil || n == nil || n.Origin != plantedArtifactOrigin {
				return actool.Errorf("planted artifact node not found"), nil
			}
			var p plantedArtifactPayload
			if err := json.Unmarshal(n.Payload, &p); err != nil {
				return actool.Errorf("corrupt planted artifact payload: " + err.Error()), nil
			}
			p.Status = "cleaned"
			p.CleanupEvidence = strings.TrimSpace(a.Evidence)
			if err := t.ts.UpdateNodePayload(n.ID, p); err != nil {
				return actool.Errorf("mark_artifact_cleaned failed: " + err.Error()), nil
			}
			t.writes.Facts++
			return jsonResult(map[string]any{"id": n.ID, "status": "cleaned", "host": p.Host, "location": p.Location})
		}))
}

func (t *ToolSet) plantedArtifactsOverview() []map[string]any {
	if t.ts == nil {
		return nil
	}
	nodes, err := t.ts.ListNodesByOrigin(db.KindFact, plantedArtifactOrigin, 50)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	var out []map[string]any
	for _, n := range nodes {
		var p plantedArtifactPayload
		if json.Unmarshal(n.Payload, &p) != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(p.Status), "cleaned") {
			continue
		}
		item := map[string]any{
			"id":            n.ID,
			"artifact_kind": p.ArtifactKind,
			"host":          p.Host,
			"location":      p.Location,
		}
		if p.AccessHandle != "" {
			item["access_handle"] = p.AccessHandle
		}
		out = append(out, item)
		if len(out) >= 15 {
			break
		}
	}
	return out
}
