package db

import (
	"sort"
	"strconv"
	"time"
)

// LLMUsage is one lightweight LLM-call metering row in the always-on usage ledger.
type LLMUsage struct {
	TaskID        string `json:"task_id"`
	ExplorationID int64  `json:"exploration_id"`
	Worker        string `json:"worker"`
	Model         string `json:"model"`
	ProfileName   string `json:"profile_name"`
	LatencyMs     int    `json:"latency_ms"`
	TTFTMs        *int   `json:"ttft_ms,omitempty"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	CacheRead     int    `json:"cache_read"`
	CacheWrite    int    `json:"cache_write"`
	Status        string `json:"status"` // ok | error
}

// EnsureLLMUsageTable creates the llm_usage metering table (including ttft_ms) if it does not exist.
func (d *DB) EnsureLLMUsageTable() error {
	return d.execEmbeddedMigration(llmUsageMigration, llmThinkingTTFTMigration)
}

// TaskLLMSpend returns planner/worker/judge/compactor token and turn totals for a task.
func (d *DB) TaskLLMSpend(taskID string) (tokens, turns int64, err error) {
	if d == nil || taskID == "" {
		return 0, 0, nil
	}
	err = d.QueryRow(`SELECT COALESCE(SUM(input_tokens + output_tokens), 0), COUNT(*)
FROM llm_usage WHERE task_id=$1 AND worker IN ('planner', 'worker', 'judge', 'compactor')`, taskID).Scan(&tokens, &turns)
	return tokens, turns, err
}

// InsertLLMUsage appends one metering row.
func (d *DB) InsertLLMUsage(u *LLMUsage) error {
	var expID any
	if u.ExplorationID > 0 {
		expID = u.ExplorationID
	}
	return execIgnore(d, `
INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, ttft_ms, input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,$12)`,
		u.TaskID, expID, u.Worker, u.Model, u.ProfileName,
		u.LatencyMs, u.TTFTMs, u.InputTokens, u.OutputTokens, u.CacheRead, u.CacheWrite, u.Status)
}

// TokenByModel aggregates a task's LLM token usage grouped by model, most-used first.
func (d *DB) TokenByModel(taskID string) ([]ModelTokenStat, error) {
	// Keep the predicate sargable for non-empty task IDs so idx_llm_usage_model is used.
	const sel = `SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage `
	const tail = ` GROUP BY model ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`
	scan := func(r rowScanner) (ModelTokenStat, error) {
		var m ModelTokenStat
		return m, r.Scan(&m.Model, &m.Calls, &m.InputTokens, &m.OutputTokens, &m.CacheReadTokens, &m.CacheWriteTokens)
	}
	var out []ModelTokenStat
	var err error
	if taskID == "" {
		out, err = querySlice(d, scan, sel+`WHERE task_id IS NULL OR task_id = ''`+tail)
	} else {
		out, err = querySlice(d, scan, sel+`WHERE task_id = $1`+tail, taskID)
	}
	return nonNil(out), err
}

// ProfileUsage aggregates global token spend for one LLM profile.
type ProfileUsage struct {
	ProfileName      string   `json:"profile_name"`
	Calls            int      `json:"calls"`
	Tasks            int      `json:"tasks"`
	InputTokens      int      `json:"input_tokens"`
	OutputTokens     int      `json:"output_tokens"`
	CacheReadTokens  int      `json:"cache_read_tokens"`
	CacheWriteTokens int      `json:"cache_write_tokens"`
	CostEur          *float64 `json:"cost_eur,omitempty"`
}

// UsageByProfile returns global token spend grouped by profile name, most-used first.
func (d *DB) UsageByProfile() ([]ProfileUsage, error) {
	out, err := querySlice(d, func(r rowScanner) (ProfileUsage, error) {
		var p ProfileUsage
		return p, r.Scan(&p.ProfileName, &p.Calls, &p.Tasks, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens, &p.CacheWriteTokens)
	}, `SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls, COUNT(DISTINCT task_id) AS tasks,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage GROUP BY profile_name ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]ProfileUsage, len(out))
	for _, cur := range out {
		byName[cur.ProfileName] = cur
	}
	for _, agg := range archived {
		for _, cold := range agg.TokenProfiles {
			cur := byName[cold.ProfileName]
			cur.ProfileName = cold.ProfileName
			cur.Calls += cold.Calls
			cur.Tasks += cold.Tasks
			cur.InputTokens += cold.InputTokens
			cur.OutputTokens += cold.OutputTokens
			cur.CacheReadTokens += cold.CacheReadTokens
			cur.CacheWriteTokens += cold.CacheWriteTokens
			byName[cold.ProfileName] = cur
		}
	}
	out = make([]ProfileUsage, 0, len(byName))
	for _, cur := range byName {
		out = append(out, cur)
	}
	if err := applyCostEur(d, out); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		l, r := out[i].InputTokens+out[i].OutputTokens, out[j].InputTokens+out[j].OutputTokens
		if l != r {
			return l > r
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// ProfileDayUsage is one (profile, UTC calendar day) token bucket.
type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"` // YYYY-MM-DD (UTC)
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

// UsageDaily returns per-(profile, day) token buckets for the past `days` days (default 365).
func (d *DB) UsageDaily(days int) ([]ProfileDayUsage, error) {
	if days <= 0 {
		days = 365
	}
	out, err := querySlice(d, func(r rowScanner) (ProfileDayUsage, error) {
		var p ProfileDayUsage
		return p, r.Scan(&p.ProfileName, &p.Date, &p.InputTokens, &p.OutputTokens, &p.CacheReadTokens)
	}, `SELECT COALESCE(profile_name,'') AS profile_name, to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(cache_read),0)
FROM llm_usage WHERE ts >= now() - ($1 * interval '1 day') GROUP BY profile_name, day ORDER BY day`, days)
	if err != nil {
		return nil, err
	}
	archived, err := d.archivedTaskAggregates()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02")
	byKey := make(map[string]ProfileDayUsage, len(out))
	for _, cur := range out {
		byKey[cur.ProfileName+"\x00"+cur.Date] = cur
	}
	for _, agg := range archived {
		for _, cold := range agg.TokenDaily {
			if cold.Date < cutoff {
				continue
			}
			key := cold.ProfileName + "\x00" + cold.Date
			cur := byKey[key]
			cur.ProfileName, cur.Date = cold.ProfileName, cold.Date
			cur.InputTokens += cold.InputTokens
			cur.OutputTokens += cold.OutputTokens
			cur.CacheReadTokens += cold.CacheReadTokens
			byKey[key] = cur
		}
	}
	out = make([]ProfileDayUsage, 0, len(byKey))
	for _, cur := range byKey {
		out = append(out, cur)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].ProfileName < out[j].ProfileName
	})
	return out, nil
}

// JudgeDayUsage is one UTC-day token bucket for the intercept fallback judge.
type JudgeDayUsage struct {
	Date         string `json:"date"` // YYYY-MM-DD (UTC)
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

// JudgeUsage is the cumulative token spend of the intercept fallback judge plus a daily series.
type JudgeUsage struct {
	Calls            int             `json:"calls"`
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

// JudgeUsageStats returns the fallback judge's all-time totals and recent daily series.
func (d *DB) JudgeUsageStats(days int) (JudgeUsage, error) {
	if days <= 0 {
		days = 30
	}
	var u JudgeUsage
	if err := d.QueryRow(`
SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0),
       COALESCE(SUM(cache_read),0), COALESCE(SUM(cache_write),0)
FROM llm_usage WHERE worker = 'judge'`).Scan(&u.Calls, &u.InputTokens, &u.OutputTokens, &u.CacheReadTokens, &u.CacheWriteTokens); err != nil {
		return JudgeUsage{}, err
	}
	daily, err := querySlice(d, func(r rowScanner) (JudgeDayUsage, error) {
		var day JudgeDayUsage
		return day, r.Scan(&day.Date, &day.Calls, &day.InputTokens, &day.OutputTokens)
	}, `SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day, COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0)
FROM llm_usage WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day') GROUP BY day ORDER BY day`, days)
	if err != nil {
		return JudgeUsage{}, err
	}
	u.Daily = nonNil(daily)
	return u, nil
}

// ParseExpID turns an exploration-id string into an int64 (0 when empty/invalid).
func ParseExpID(s string) int64 {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n >= 0 {
		return n
	}
	return 0
}

func applyCostEur(d *DB, out []ProfileUsage) error {
	type prices struct {
		name             string
		in, outp, cr, cw float64
	}
	rows, err := querySlice(d, func(r rowScanner) (prices, error) {
		var pr prices
		return pr, r.Scan(&pr.name, &pr.in, &pr.outp, &pr.cr, &pr.cw)
	}, `SELECT name, COALESCE(price_input_per_m,0), COALESCE(price_output_per_m,0), COALESCE(price_cache_read_per_m,0), COALESCE(price_cache_write_per_m,0) FROM llm_profiles`)
	if err != nil {
		return err
	}
	byName := make(map[string]prices, len(rows))
	for _, pr := range rows {
		if _, ok := byName[pr.name]; !ok {
			byName[pr.name] = pr
		}
	}
	for i := range out {
		pr, ok := byName[out[i].ProfileName]
		if !ok || (pr.in == 0 && pr.outp == 0 && pr.cr == 0 && pr.cw == 0) {
			continue
		}
		fresh := max(0, out[i].InputTokens-out[i].CacheReadTokens-out[i].CacheWriteTokens)
		c := float64(fresh)/1e6*pr.in + float64(out[i].OutputTokens)/1e6*pr.outp +
			float64(out[i].CacheReadTokens)/1e6*pr.cr + float64(out[i].CacheWriteTokens)/1e6*pr.cw
		out[i].CostEur = &c
	}
	return nil
}
