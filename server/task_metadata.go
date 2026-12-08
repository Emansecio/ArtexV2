package server

import (
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	t, req, ok := taskDecode[struct {
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
		TargetGate    *bool   `json:"target_gate"`
	}](s, w, r, maxTaskMetadataRequestSize)
	if !ok || checkCond(w, 400, req.Name == nil && req.Pinned == nil && req.PlanQuietMode == nil && req.TargetGate == nil, "at least one of name, pinned, plan_quiet_mode or target_gate must be provided") {
		return
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if checkCond(w, 400, name == "", "task name cannot be empty") ||
			checkCond(w, 400, utf8.RuneCountInString(name) > maxTaskNameRunes, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes)) {
			return
		}
		req.Name = &name
	}
	if task, err := s.m.UpdateTaskMetadata(t.ID, db.TaskPatch{Name: req.Name, Pinned: req.Pinned, PlanQuietMode: req.PlanQuietMode, TargetGate: req.TargetGate}); checkFound(w, task, err, "task not found") {
		writeJSON(w, 200, s.taskDTO(task))
	}
}
