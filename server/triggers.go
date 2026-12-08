package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) pgListTriggers(w http.ResponseWriter, r *http.Request) {
	if pg, a, ok := s.agentByKey(w, r); ok {
		trs, err := pg.ListTriggersFor(a.Key)
		writeJSONOrErr(w, 200, map[string]any{"triggers": trs}, err)
	}
}

type triggerReq struct {
	Enabled            bool     `json:"enabled"`
	IntervalSec        int      `json:"interval_sec"`
	OnFinding          bool     `json:"on_finding"`
	OnGoalMet          bool     `json:"on_goal_met"`
	OnTaskTimeout      bool     `json:"on_task_timeout"`
	OnToolCall         bool     `json:"on_tool_call"`
	OnTaskCreate       bool     `json:"on_task_create"`
	IntervalMessage    string   `json:"interval_message"`
	FindingMessage     string   `json:"finding_message"`
	GoalMessage        string   `json:"goal_message"`
	TaskTimeoutMessage string   `json:"task_timeout_message"`
	ToolCallMessage    string   `json:"tool_call_message"`
	TaskCreateMessage  string   `json:"task_create_message"`
	ToolNames          []string `json:"tool_names"`
}

func validateTrigger(req *triggerReq) string {
	if req.IntervalSec == 0 && !req.OnFinding && !req.OnGoalMet && !req.OnTaskTimeout && !req.OnToolCall && !req.OnTaskCreate {
		return "select at least one trigger condition (interval/finding/goal met/task timeout/tool call/task create)"
	}
	if req.OnToolCall && len(req.ToolNames) == 0 {
		return "tool-call trigger requires selecting at least one tool"
	}
	return ""
}

func decodeTriggerReq(w http.ResponseWriter, r *http.Request, id int64, agentKey string) (*db.AgentTrigger, bool) {
	req, ok := decodeJSON[triggerReq](w, r, 0)
	if !ok {
		return nil, false
	}
	req.IntervalSec = max(req.IntervalSec, 0)
	if msg := validateTrigger(&req); checkCond(w, 400, msg != "", msg) {
		return nil, false
	}
	return &db.AgentTrigger{
		ID: id, AgentKey: agentKey, Enabled: req.Enabled, IntervalSec: req.IntervalSec,
		OnFinding: req.OnFinding, OnGoalMet: req.OnGoalMet, OnTaskTimeout: req.OnTaskTimeout, OnToolCall: req.OnToolCall, OnTaskCreate: req.OnTaskCreate,
		IntervalMessage: req.IntervalMessage, FindingMessage: req.FindingMessage, GoalMessage: req.GoalMessage,
		TaskTimeoutMessage: req.TaskTimeoutMessage, ToolCallMessage: req.ToolCallMessage, TaskCreateMessage: req.TaskCreateMessage, ToolNames: req.ToolNames,
	}, true
}

func (s *Server) pgCreateTrigger(w http.ResponseWriter, r *http.Request) {
	if pg, a, ok := s.agentByKey(w, r); ok && !checkCond(w, 400, a.Builtin, "triggers are only supported for custom agents") {
		if tr, ok := decodeTriggerReq(w, r, 0, a.Key); ok {
			created, err := pg.CreateTrigger(tr)
			writeJSONOrErr(w, 200, created, err)
		}
	}
}

func (s *Server) pgUpdateTrigger(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad trigger id", false); ok {
		if tr, ok := decodeTriggerReq(w, r, id, ""); ok {
			writeOKOrErr(w, pg.UpdateTrigger(tr))
		}
	}
}

func (s *Server) pgDeleteTrigger(w http.ResponseWriter, r *http.Request) {
	if pg, id, ok := s.pgAndID(w, r, "id", "bad trigger id", false); ok {
		writeJSONOrErr(w, 200, map[string]any{"deleted": id}, pg.DeleteTrigger(id))
	}
}
