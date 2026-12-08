package server

import (
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Human goal CRUD: add/edit revive the task, delete does not.

func decodeGoalInput(w http.ResponseWriter, r *http.Request) (text, vulnClass string, ok bool) {
	body, ok := decodeJSON[struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}](w, r, 0)
	if !ok {
		return "", "", false
	}
	text = strings.TrimSpace(body.Text)
	if checkCond(w, 400, text == "", "Goal text cannot be empty") {
		return "", "", false
	}
	return text, strings.TrimSpace(body.VulnClass), true
}

func requireGoalNode(w http.ResponseWriter, t *Task, gid int64) (*db.Node, bool) {
	node, err := t.Store.GetNode(gid)
	if checkErr(w, err) || checkCond(w, 404, node == nil || node.Kind != db.KindGoal, "goal not found") {
		return nil, false
	}
	return node, true
}

func (s *Server) listGoals(w http.ResponseWriter, r *http.Request) {
	if t, ok := s.requireTask(w, r); ok {
		goals, err := t.Store.ListByKind(db.KindGoal, 10000)
		writeJSONOrErr(w, 200, map[string]any{"goals": goalDTOs(goals)}, err)
	}
}

func (s *Server) addGoal(w http.ResponseWriter, r *http.Request) {
	t, done, ok := s.withTaskOp(w, r, "add goal")
	if !ok {
		return
	}
	defer done()
	text, vc, ok := decodeGoalInput(w, r)
	if !ok {
		return
	}
	payload := map[string]any{"text": text}
	if vc != "" {
		payload["vulnclass"] = vc
	}
	id, err := t.Store.AddGoal(payload, "human")
	if checkErr(w, err) {
		return
	}
	if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
		_ = t.Store.Link(of, db.RelSpawns, id)
	}
	t.NotifyGoal([]string{text})
	s.reviveTask(t)
	if node, _ := t.Store.GetNode(id); !checkCond(w, 500, node == nil, "failed to read the goal back after writing") {
		writeJSON(w, 200, goalDTO(node))
	}
}

func (s *Server) editGoal(w http.ResponseWriter, r *http.Request) {
	t, done, ok := s.withTaskOp(w, r, "edit goal")
	if !ok {
		return
	}
	defer done()
	gid, ok := requirePathID(w, r, "gid", "goal id")
	if !ok {
		return
	}
	text, vc, ok := decodeGoalInput(w, r)
	if !ok {
		return
	}
	if node, ok := requireGoalNode(w, t, gid); ok && !checkErr(w, t.Store.UpdateGoalPayload(gid, text, vc)) {
		t.NotifyGoalEdited(goalDTO(node).Text, text)
		s.reviveTask(t)
		if updated, _ := t.Store.GetNode(gid); !checkCond(w, 500, updated == nil, "failed to read the goal back after update") {
			writeJSON(w, 200, goalDTO(updated))
		}
	}
}

func (s *Server) deleteGoal(w http.ResponseWriter, r *http.Request) {
	t, done, ok := s.withTaskOp(w, r, "delete goal")
	if !ok {
		return
	}
	defer done()
	if gid, ok := requirePathID(w, r, "gid", "goal id"); ok {
		if node, ok := requireGoalNode(w, t, gid); ok && !checkErr(w, t.Store.DeleteGoal(gid)) {
			t.NotifyGoalDeleted(goalDTO(node).Text)
			writeOK(w)
		}
	}
}
