package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) updateTaskStopLoss(w http.ResponseWriter, r *http.Request) {
	t, req, ok := taskDecode[struct {
		Seconds         *int    `json:"seconds"`
		Tokens          *int64  `json:"tokens"`
		MinFindings     *int    `json:"min_findings"`
		MinSeverity     *string `json:"min_severity"`
		RequireVerified *bool   `json:"require_verified"`
		Action          *string `json:"action"`
		ResetWindow     bool    `json:"reset_window"`
	}](s, w, r, 0)
	if !ok {
		return
	}
	cur := t.lifecycleSnapshot().StopLoss
	if req.Seconds != nil {
		cur.Seconds = *req.Seconds
	}
	if req.Tokens != nil {
		cur.Tokens = *req.Tokens
	}
	if req.MinFindings != nil {
		cur.MinFindings = *req.MinFindings
	}
	if req.MinSeverity != nil {
		cur.MinSeverity = *req.MinSeverity
	}
	if req.RequireVerified != nil {
		cur.RequireVerified = *req.RequireVerified
	}
	if req.Action != nil {
		cur.Action = *req.Action
	}
	norm, err := db.NormalizeStopLossConfig(cur)
	if checkStatusErr(w, 400, err) {
		return
	}
	updated, err := s.m.UpdateTaskStopLoss(t.ID, norm, req.ResetWindow)
	if checkErr(w, err) {
		return
	}
	if updated == nil {
		updated = t
	}
	if s.engine != nil {
		if lc := updated.lifecycleSnapshot(); !isTerminalStatus(lc.Status) && norm.Enabled() {
			if lc.Status == "running" {
				s.engine.stampFirstRun(updated)
			}
			ctx := s.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			s.engine.startDeadlineCoordinator(ctx, updated)
		}
	}
	writeJSON(w, 200, s.taskDTO(updated))
}

func (s *Server) resumeStopLossTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.requireTask(w, r)
	if !ok {
		return
	}
	var req struct {
		Disable bool `json:"disable"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	lc := t.lifecycleSnapshot()
	if checkCond(w, 409, lc.EndReason != db.EndReasonNoResult && lc.EndReason != db.EndReasonNoResultPaused, "task is not stopped or paused by stop-loss") {
		return
	}
	if req.Disable {
		cur := lc.StopLoss
		cur.Seconds, cur.Tokens = 0, 0
		updated, err := s.m.UpdateTaskStopLoss(t.ID, cur, true)
		if checkErr(w, err) {
			return
		}
		if updated != nil {
			t = updated
		}
	}
	if queued, err := s.admitTask(t, "resume"); !checkStatusErr(w, 409, err) {
		writeJSON(w, 200, map[string]any{"id": t.ID, "status": s.resolvedTaskStatus(t), "queued": queued, "task": s.taskDTO(t)})
	}
}
