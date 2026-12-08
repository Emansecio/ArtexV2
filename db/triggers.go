package db

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// AgentTrigger is one trigger attached to a custom agent.
type AgentTrigger struct {
	ID                 int64      `json:"id"`
	AgentKey           string     `json:"agent_key"`
	Enabled            bool       `json:"enabled"`
	IntervalSec        int        `json:"interval_sec"`
	OnFinding          bool       `json:"on_finding"`
	OnGoalMet          bool       `json:"on_goal_met"`
	OnTaskTimeout      bool       `json:"on_task_timeout"`
	OnToolCall         bool       `json:"on_tool_call"`
	OnTaskCreate       bool       `json:"on_task_create"`
	IntervalMessage    string     `json:"interval_message"`
	FindingMessage     string     `json:"finding_message"`
	GoalMessage        string     `json:"goal_message"`
	TaskTimeoutMessage string     `json:"task_timeout_message"`
	ToolCallMessage    string     `json:"tool_call_message"`
	TaskCreateMessage  string     `json:"task_create_message"`
	ToolNames          []string   `json:"tool_names"`
	LastFire           *time.Time `json:"last_fire,omitempty"`
}

const triggerCols = `id, agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names, last_fire`

func marshalToolNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	b, err := json.Marshal(names)
	if err != nil {
		return ""
	}
	return string(b)
}

func scanTrigger(sc rowScanner) (*AgentTrigger, error) {
	var t AgentTrigger
	var lf sql.NullTime
	var toolNames string
	if err := sc.Scan(&t.ID, &t.AgentKey, &t.Enabled, &t.IntervalSec, &t.OnFinding, &t.OnGoalMet, &t.OnTaskTimeout, &t.OnToolCall, &t.OnTaskCreate,
		&t.IntervalMessage, &t.FindingMessage, &t.GoalMessage, &t.TaskTimeoutMessage, &t.ToolCallMessage, &t.TaskCreateMessage, &toolNames, &lf); err != nil {
		return nil, err
	}
	t.ToolNames = []string{}
	if toolNames != "" {
		_ = json.Unmarshal([]byte(toolNames), &t.ToolNames)
	}
	t.LastFire = nullPtrTime(lf)
	return &t, nil
}

// CreateTrigger inserts a trigger for agentKey and returns it.
func (d *DB) CreateTrigger(t *AgentTrigger) (*AgentTrigger, error) {
	return scanTrigger(d.QueryRow(`
INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout, on_tool_call, on_task_create, interval_message, finding_message, goal_message, task_timeout_message, tool_call_message, task_create_message, tool_names)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+triggerCols,
		t.AgentKey, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames)))
}

// UpdateTrigger updates a trigger's fields (not last_fire).
func (d *DB) UpdateTrigger(t *AgentTrigger) error {
	return execIgnore(d, `UPDATE agent_triggers SET enabled=$2, interval_sec=$3, on_finding=$4, on_goal_met=$5, on_task_timeout=$6, on_tool_call=$7, on_task_create=$8, interval_message=$9, finding_message=$10, goal_message=$11, task_timeout_message=$12, tool_call_message=$13, task_create_message=$14, tool_names=$15 WHERE id=$1`,
		t.ID, t.Enabled, t.IntervalSec, t.OnFinding, t.OnGoalMet, t.OnTaskTimeout, t.OnToolCall, t.OnTaskCreate,
		t.IntervalMessage, t.FindingMessage, t.GoalMessage, t.TaskTimeoutMessage, t.ToolCallMessage, t.TaskCreateMessage, marshalToolNames(t.ToolNames))
}

// DeleteTrigger removes a trigger.
func (d *DB) DeleteTrigger(id int64) error {
	return execIgnore(d, `DELETE FROM agent_triggers WHERE id=$1`, id)
}

// ListTriggersFor returns an agent's triggers.
func (d *DB) ListTriggersFor(agentKey string) ([]*AgentTrigger, error) {
	out, err := querySlice(d, scanTrigger, `SELECT `+triggerCols+` FROM agent_triggers WHERE agent_key=$1 ORDER BY id`, agentKey)
	return nonNil(out), err
}

// ListEnabledTriggers returns all enabled triggers (for the scheduler).
func (d *DB) ListEnabledTriggers() ([]*AgentTrigger, error) {
	out, err := querySlice(d, scanTrigger, `SELECT `+triggerCols+` FROM agent_triggers WHERE enabled ORDER BY id`)
	return nonNil(out), err
}

// TouchTriggerFire records an interval trigger's fire time (now).
func (d *DB) TouchTriggerFire(id int64) error {
	return execIgnore(d, `UPDATE agent_triggers SET last_fire=now() WHERE id=$1`, id)
}

// DeleteTriggersForAgent removes all triggers of an agent.
func (d *DB) DeleteTriggersForAgent(agentKey string) error {
	return execIgnore(d, `DELETE FROM agent_triggers WHERE agent_key=$1`, agentKey)
}

func (d *DB) GetSchedState(key string) (string, error) {
	v, err := queryScalar[string](d, `SELECT value FROM scheduler_state WHERE key=$1`, key)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (d *DB) SetSchedState(key, value string) error {
	return execIgnore(d, `INSERT INTO scheduler_state(key,value) VALUES ($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key, value)
}

// TaskEvent is a finding/goal/task/tool event carrying owning task info for triggers.
type TaskEvent struct {
	NodeID     int64  `json:"node_id"`
	TaskID     int64  `json:"task_id"`
	TaskDesc   string `json:"task_description"`
	TaskGoal   string `json:"task_goal"`
	Summary    string `json:"summary"`
	VulnClass  string `json:"vulnclass"`
	Severity   string `json:"severity"`
	Tool       string `json:"tool"`
	ToolInput  string `json:"tool_input"`
	ToolOutput string `json:"tool_output"`
	ToolIsErr  bool   `json:"tool_is_err"`
}

func scanTaskRowEvent(r rowScanner) (TaskEvent, error) {
	var e TaskEvent
	err := r.Scan(&e.NodeID, &e.TaskDesc, &e.TaskGoal)
	e.TaskID, e.Summary = e.NodeID, e.TaskGoal
	return e, err
}

// NewFindingsSince returns visible (non-quarantined or promoted-to-verified)
// finding events with notification_events.id > lastID across all live tasks.
func (d *DB) NewFindingsSince(lastID int64) ([]TaskEvent, error) {
	out, err := querySlice(d, func(r rowScanner) (TaskEvent, error) {
		var e TaskEvent
		if err := r.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &e.VulnClass, &e.Severity, &e.Summary); err != nil {
			return e, err
		}
		return e, nil
	}, `SELECT e.id, t.id, t.description, t.goal, COALESCE(f.vulnclass,''), COALESCE(f.severity,''), COALESCE(f.summary,'')
FROM notification_events e
JOIN findings f ON f.id = e.finding_id
JOIN tasks t ON t.id = f.task_id
WHERE e.kind = $1 AND e.id > $2 AND t.deleted_at IS NULL
ORDER BY e.id`, notify.EventFindingCreated, lastID)
	return nonNil(out), err
}

// TimedOutTasks returns all live tasks that reached status='timeout'.
func (d *DB) TimedOutTasks() ([]TaskEvent, error) { return d.TimedOutTasksSince(0) }

// TimedOutTasksSince returns timed-out tasks with id > lastID.
func (d *DB) TimedOutTasksSince(lastID int64) ([]TaskEvent, error) {
	out, err := querySlice(d, scanTaskRowEvent, `
SELECT id, description, goal FROM tasks
WHERE status='timeout' AND COALESCE(end_reason,'') <> $1 AND deleted_at IS NULL AND id > $2 ORDER BY id`, EndReasonNoResult, lastID)
	return nonNil(out), err
}

// NewTasksSince returns non-deleted tasks created with id > lastID.
func (d *DB) NewTasksSince(lastID int64) ([]TaskEvent, error) {
	out, err := querySlice(d, scanTaskRowEvent, `SELECT id, description, goal FROM tasks WHERE deleted_at IS NULL AND id > $1 ORDER BY id`, lastID)
	return nonNil(out), err
}

// NewToolCallsSince returns completed tool calls with activity id > lastID across live tasks.
func (d *DB) NewToolCallsSince(lastID int64) ([]TaskEvent, error) {
	out, err := querySlice(d, func(r rowScanner) (TaskEvent, error) {
		var e TaskEvent
		return e, r.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &e.Tool, &e.ToolInput, &e.ToolOutput, &e.ToolIsErr)
	}, `
SELECT r.id, t.id, t.description, t.goal, r.tool, COALESCE(u.detail,''), COALESCE(r.detail,''), r.is_error
FROM activity r
JOIN tasks t ON t.exploration_id = r.exploration_id
LEFT JOIN activity u ON u.exploration_id = r.exploration_id AND u.tool_use_id = r.tool_use_id AND u.kind='tool_use'
WHERE r.kind='tool_result' AND r.id > $1 AND r.tool <> '' AND t.deleted_at IS NULL ORDER BY r.id`, lastID)
	return nonNil(out), err
}

// MetGoals returns all met goals across live tasks.
func (d *DB) MetGoals() ([]TaskEvent, error) {
	out, err := querySlice(d, func(r rowScanner) (TaskEvent, error) {
		var e TaskEvent
		var payload []byte
		if err := r.Scan(&e.NodeID, &e.TaskID, &e.TaskDesc, &e.TaskGoal, &payload); err != nil {
			return e, err
		}
		var p struct{ Text, Summary string }
		_ = json.Unmarshal(payload, &p)
		e.Summary = firstNonEmpty(p.Text, p.Summary)
		return e, nil
	}, `SELECT n.id, t.id, t.description, t.goal, n.payload
FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
WHERE n.kind='goal' AND n.state='met' AND t.deleted_at IS NULL ORDER BY n.id`)
	return nonNil(out), err
}
