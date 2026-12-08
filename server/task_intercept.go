package server

import (
	"fmt"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// Task-level asset intercept/allow rules (enforced in db.EvaluateAssetGate).

type taskInterceptRuleReq struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"` // block | allow
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

func validateTaskInterceptRuleReq(req *taskInterceptRuleReq) error {
	if req.Action = firstNonEmpty(req.Action, "block"); req.Action != "block" && req.Action != "allow" {
		return fmt.Errorf("action must be block or allow")
	}
	v := assetInterceptRuleReq{Enabled: req.Enabled, Kind: req.Kind, Pattern: req.Pattern, Note: req.Note}
	if err := validateAssetInterceptRuleReq(&v); err != nil {
		return err
	}
	req.Pattern = v.Pattern
	return nil
}

func buildTaskInterceptRules(reqs []taskInterceptRuleReq) ([]db.TaskInterceptRuleInput, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	out := make([]db.TaskInterceptRuleInput, 0, len(reqs))
	for _, rq := range reqs {
		if err := validateTaskInterceptRuleReq(&rq); err != nil {
			return nil, err
		}
		out = append(out, db.TaskInterceptRuleInput{Enabled: rq.Enabled, Action: rq.Action, Kind: rq.Kind, Pattern: rq.Pattern, Note: rq.Note})
	}
	return out, nil
}

func (s *Server) taskInterceptRuleIDs(w http.ResponseWriter, r *http.Request) (*db.DB, int64, int64, bool) {
	pg, taskID, ok := s.pgAndID(w, r, "id", "bad task id", true)
	if !ok {
		return nil, 0, 0, false
	}
	ruleID, ok := requirePathID(w, r, "rid", "rule id")
	return pg, taskID, ruleID, ok
}

func (s *Server) taskInterceptListRules(w http.ResponseWriter, r *http.Request) {
	if pg, taskID, ok := s.pgAndID(w, r, "id", "bad task id", true); ok {
		rules, err := pg.Assets().ListTaskInterceptRules(taskID)
		writeSliceKey(w, "rules", rules, err)
	}
}

func (s *Server) taskInterceptCreateRule(w http.ResponseWriter, r *http.Request) {
	if pg, taskID, req, ok := pgIDDecode[taskInterceptRuleReq](s, w, r, "id", "bad task id", true, 0); ok && !checkStatusErr(w, 400, validateTaskInterceptRuleReq(&req)) {
		rule, err := pg.Assets().CreateTaskInterceptRule(taskID, req.Action, req.Kind, req.Pattern, req.Note, req.Enabled)
		writeJSONOrErr(w, 200, rule, err)
	}
}

func (s *Server) taskInterceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	if pg, taskID, ruleID, ok := s.taskInterceptRuleIDs(w, r); ok {
		if req, ok := decodeJSON[taskInterceptRuleReq](w, r, 0); ok && !checkStatusErr(w, 400, validateTaskInterceptRuleReq(&req)) {
			rule, err := pg.Assets().UpdateTaskInterceptRule(taskID, ruleID, req.Action, req.Kind, req.Pattern, req.Note, req.Enabled)
			writeJSONOrErr(w, 200, rule, err)
		}
	}
}

func (s *Server) taskInterceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	if pg, taskID, ruleID, ok := s.taskInterceptRuleIDs(w, r); ok {
		deleted, err := pg.Assets().DeleteTaskInterceptRule(taskID, ruleID)
		writeJSONOrErr(w, 200, map[string]any{"deleted": deleted}, err)
	}
}

func (s *Server) taskInterceptToggleRule(w http.ResponseWriter, r *http.Request) {
	if pg, taskID, ruleID, ok := s.taskInterceptRuleIDs(w, r); ok {
		if req, ok := decodeJSON[toggleEnabledReq](w, r, 0); ok {
			writeJSONOrErr(w, 200, map[string]any{"ok": true, "enabled": req.Enabled}, pg.Assets().ToggleTaskInterceptRule(taskID, ruleID, req.Enabled))
		}
	}
}
