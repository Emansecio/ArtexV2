package db

import (
	"database/sql"
	"strings"
	"time"
)

// SkillUsage is one Skill() invocation in the always-on skill call ledger.
type SkillUsage struct {
	Skill         string `json:"skill"`
	AgentKey      string `json:"agent_key"`
	TaskID        int64  `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	IntentID      int64  `json:"intent_id"`
	SessionID     string `json:"session_id"`
	ArgsLen       int    `json:"args_len"`
	Found         bool   `json:"found"`
	MissReason    string `json:"miss_reason,omitempty"`
}

// InsertSkillUsage appends one ledger row.
func (d *DB) InsertSkillUsage(u *SkillUsage) error {
	return execIgnore(d, `
INSERT INTO skill_usage(skill, agent_key, task_id, exploration_id, intent_id, session_id, args_len, found, miss_reason)
VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''), $7, $8, $9)`,
		u.Skill, u.AgentKey, nullIfZero(u.TaskID), nullIfZero(u.ExplorationID),
		nullIfZero(u.IntentID), u.SessionID, u.ArgsLen, u.Found, u.MissReason)
}

func nullIfZero(v int64) any {
	if v > 0 {
		return v
	}
	return nil
}

// SkillStat is one skill's aggregate usage.
type SkillStat struct {
	Skill    string     `json:"skill"`
	Calls    int        `json:"calls"`
	Tasks    int        `json:"tasks"`
	Agents   []string   `json:"agents"`
	LastUsed *time.Time `json:"last_used"`
}

func scanSkillStat(r rowScanner) (SkillStat, error) {
	var s SkillStat
	var agents string
	var lastUsed sql.NullTime
	if err := r.Scan(&s.Skill, &s.Calls, &s.Tasks, &agents, &lastUsed); err != nil {
		return s, err
	}
	if agents != "" {
		s.Agents = strings.Split(agents, ",")
	} else {
		s.Agents = []string{}
	}
	s.LastUsed = nullPtrTime(lastUsed)
	return s, nil
}

// SkillStats aggregates resolved skill calls grouped by skill, most-used first.
func (d *DB) SkillStats() ([]SkillStat, error) {
	out, err := querySlice(d, scanSkillStat, `
SELECT skill, COUNT(*) AS calls, COUNT(DISTINCT task_id) AS tasks,
       COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents, MAX(ts) AS last_used
FROM skill_usage WHERE found GROUP BY skill ORDER BY COUNT(*) DESC, skill`)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	return mergeArchivedSkillStats(nonNil(out), archived, false), nil
}

// MissingSkillStats returns requested skill names that do not exist, most-requested first.
func (d *DB) MissingSkillStats(limit int) ([]SkillStat, error) {
	if limit <= 0 || limit > 200 {
		limit = 20
	}
	out, err := querySlice(d, scanSkillStat, `
SELECT skill, COUNT(*) AS calls, 0,
       COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents, MAX(ts) AS last_used
FROM skill_usage WHERE NOT found GROUP BY skill ORDER BY COUNT(*) DESC, skill`)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	out = mergeArchivedSkillStats(nonNil(out), archived, true)
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// SkillCall is one row of a skill's recent-call list.
type SkillCall struct {
	TS        time.Time `json:"ts"`
	AgentKey  string    `json:"agent_key"`
	TaskID    int64     `json:"task_id"`
	SessionID string    `json:"session_id"`
	ArgsLen   int       `json:"args_len"`
}

// RecentSkillCalls returns the most recent invocations of one skill, newest first.
func (d *DB) RecentSkillCalls(skill string, limit int) ([]SkillCall, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	out, err := querySlice(d, func(r rowScanner) (SkillCall, error) {
		var c SkillCall
		return c, r.Scan(&c.TS, &c.AgentKey, &c.TaskID, &c.SessionID, &c.ArgsLen)
	}, `SELECT ts, COALESCE(agent_key,''), COALESCE(task_id,0), COALESCE(session_id,''), args_len
FROM skill_usage WHERE skill = $1 AND found ORDER BY ts DESC LIMIT $2`, skill, limit)
	return nonNil(out), err
}

// SkillCallsByTask counts a task's skill loads, most-used first.
func (d *DB) SkillCallsByTask(taskID int64) ([]SkillStat, error) {
	out, err := querySlice(d, scanSkillStat, `
SELECT skill, COUNT(*) AS calls, 0, '', MAX(ts) AS last_used
FROM skill_usage WHERE task_id = $1 AND found GROUP BY skill ORDER BY COUNT(*) DESC, skill`, taskID)
	return nonNil(out), err
}
