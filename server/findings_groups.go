package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const maxFindingFollowUpRunes = 4000

func findingPaginationParam(raw string, fallback, upperBound int) int {
	v := atoiDefault(raw, fallback)
	if v <= 0 {
		v = fallback
	}
	if upperBound > 0 {
		v = min(v, upperBound)
	}
	return v
}

func findingFilterFromQuery(q url.Values) db.FindingFilter {
	eq := strings.TrimSpace(q.Get("exclude_quarantined"))
	return db.FindingFilter{
		Severity: normFilter(q.Get("severity")), Status: normFilter(q.Get("status")),
		ReportState: normFilter(q.Get("report_state")), VerificationStatus: normFilter(q.Get("verification_status")),
		VulnClass: normFilter(q.Get("vulnclass")), TaskID: normFilter(q.Get("task_id")),
		Query: q.Get("q"), Sort: q.Get("sort"), AssetScope: strings.TrimSpace(q.Get("asset_scope")),
		ExcludeQuarantined: strings.EqualFold(eq, "true") || eq == "1",
	}
}

func (s *Server) findingAssetTree(w http.ResponseWriter, r *http.Request) {
	tree, err := s.m.pg.BuildFindingAssetTree(findingFilterFromQuery(r.URL.Query()))
	writeJSONOrErr(w, 200, tree, err)
}

func (s *Server) findingGroups(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, limit := findingPaginationParam(q.Get("page"), 1, 0), findingPaginationParam(q.Get("limit"), 10, 100)
	groups, total, findingTotal, err := s.m.pg.ListFindingGroups(findingFilterFromQuery(q), page, limit)
	if checkErr(w, err) {
		return
	}
	if s.engine != nil {
		for i := range groups {
			if groups[i].TaskID != nil {
				if task, ok := s.m.Task(i64s(*groups[i].TaskID)); ok {
					groups[i].TaskStatus = s.resolvedTaskStatus(task)
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{"items": groups, "total": total, "finding_total": findingTotal, "page": page, "page_size": limit})
}

func (s *Server) deepenFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := requirePathID(w, r, "id", "finding id")
	if !ok {
		return
	}
	req, ok := decodeJSON[struct {
		Description string `json:"description"`
	}](w, r, 32<<10)
	if !ok {
		return
	}
	description := strings.TrimSpace(req.Description)
	if checkCond(w, 400, description == "", "description is required") ||
		checkCond(w, 400, utf8.RuneCountInString(description) > maxFindingFollowUpRunes, fmt.Sprintf("description must be at most %d characters", maxFindingFollowUpRunes)) {
		return
	}
	finding, err := s.m.pg.GetFinding(id)
	if !checkFound(w, finding, err, "finding not found") || checkCond(w, 409, finding.TaskID == nil || finding.NodeID == nil, "finding origin task or node is no longer available") {
		return
	}
	t, ok := s.m.Task(i64s(*finding.TaskID))
	if checkCond(w, 409, !ok || t == nil, "finding origin task is no longer available") || checkCond(w, 409, !s.engine.beginTaskOperation(t.ID), "task is being deleted") {
		return
	}
	defer s.engine.decInflight(t.ID)
	audit := db.Activity{Worker: "system", Kind: "text", Summary: "manually submitted vulnerability deep-exploitation intent", Detail: description}
	intentID, audit, err := t.Store.AddFindingFollowUpIntent(id, *finding.NodeID, description, audit)
	if err != nil {
		writeMappedErr(w, err, 500, errRule{db.ErrFindingOriginUnavailable, 409, "finding origin task or node is no longer available"})
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := t.Store.DiscardOpenIntent(intentID); rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("discard follow-up intent %d: %w", intentID, rollbackErr))
		}
		writeErr(w, 500, err.Error())
		return
	}
	// Publish the exact DB-committed audit row so DB and SSE stay 1:1.
	s.engine.Broadcaster().Publish(t.ID, audit)
	s.engine.touch(t.ID)
	state := "open"
	if current, stateErr := t.Store.GetNode(intentID); stateErr == nil && current != nil {
		state = current.State
	}
	writeJSON(w, 200, map[string]any{"task_id": t.ID, "intent_id": i64s(intentID), "state": state, "queued": queued})
}
