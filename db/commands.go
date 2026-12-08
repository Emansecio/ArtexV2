package db

import (
	"database/sql"
	"fmt"
	"time"
)

// CommandRecord is a paired tool_use + tool_result from the activity table.
type CommandRecord struct {
	ID        int64     `json:"id"`
	ExpID     int64     `json:"exploration_id"`
	Worker    string    `json:"worker"`
	Tool      string    `json:"tool"`
	Command   string    `json:"command"`
	Output    string    `json:"output"`
	IsError   bool      `json:"is_error"`
	CreatedAt time.Time `json:"created_at"`
}

func commandFilter(expID *int64, q string) (string, []any, int) {
	where, args, argN := `WHERE u.kind = 'tool_use'`, []any{}, 1
	if expID != nil {
		where += fmt.Sprintf(` AND u.exploration_id = $%d`, argN)
		args, argN = append(args, *expID), argN+1
	}
	if q != "" {
		where += fmt.Sprintf(` AND (u.tool ILIKE $%d OR u.detail ILIKE $%d)`, argN, argN)
		args, argN = append(args, "%"+q+"%"), argN+1
	}
	return where, args, argN
}

// ToolStat is one tool's execution tally for the usage summary.
type ToolStat struct {
	Tool   string `json:"tool"`
	Total  int    `json:"total"`
	Errors int    `json:"errors"`
}

// ToolStats counts executions grouped by tool under the same filters ListCommands takes.
func (d *DB) ToolStats(expID *int64, q string) ([]ToolStat, error) {
	where, args, _ := commandFilter(expID, q)
	out, err := querySlice(d, func(r rowScanner) (ToolStat, error) {
		var s ToolStat
		return s, r.Scan(&s.Tool, &s.Total, &s.Errors)
	}, `
SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool, COUNT(*) AS total,
       COUNT(*) FILTER (WHERE COALESCE(r.is_error,false)) AS errors
FROM activity u
LEFT JOIN activity r ON r.exploration_id = u.exploration_id AND r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
`+where+` GROUP BY 1 ORDER BY total DESC, tool ASC`, args...)
	return nonNil(out), err
}

// ListCommands returns paginated tool executions (tool_use + paired tool_result).
func (d *DB) ListCommands(expID *int64, q string, page, size int) ([]CommandRecord, int, error) {
	if size <= 0 {
		size = 50
	}
	page = max(0, page)
	where, args, argN := commandFilter(expID, q)
	total, err := queryScalar[int](d, `SELECT COUNT(*) FROM activity u `+where, args...)
	if err != nil {
		return nil, 0, err
	}
	args = append(args, size, page*size)
	out, err := querySlice(d, func(r rowScanner) (CommandRecord, error) {
		var c CommandRecord
		return c, r.Scan(&c.ID, &c.ExpID, &c.Worker, &c.Tool, &c.Command, &c.Output, &c.IsError, &c.CreatedAt)
	}, fmt.Sprintf(`
SELECT u.id, u.exploration_id, COALESCE(u.worker,''), COALESCE(u.tool,''), COALESCE(u.detail,''),
       COALESCE(r.detail,''), COALESCE(r.is_error, false), u.created_at
FROM activity u
LEFT JOIN activity r ON r.exploration_id = u.exploration_id AND r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
%s ORDER BY u.id DESC LIMIT $%d OFFSET $%d`, where, argN, argN+1), args...)
	return nonNil(out), total, err
}

// LLMRecord is one recorded LLM API call (request + response).
type LLMRecord struct {
	ID           int64     `json:"id"`
	Ts           time.Time `json:"ts"`
	Model        string    `json:"model"`
	ProfileName  string    `json:"profile_name"`
	SessionID    string    `json:"session_id"`
	TaskID       string    `json:"task_id"`
	Worker       string    `json:"worker"`
	LatencyMs    int       `json:"latency_ms"`
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
	CacheRead    int       `json:"cache_read"`
	CacheWrite   int       `json:"cache_write"`
	Status       string    `json:"status"`
	Error        string    `json:"error,omitempty"`
	RequestBody  string    `json:"request_body,omitempty"`
	ResponseBody string    `json:"response_body,omitempty"`
	RawRequest   string    `json:"raw_request,omitempty"`
	RawResponse  string    `json:"raw_response,omitempty"`
}

// EnsureLLMRecordsTable creates the llm_records table if it does not exist.
func (d *DB) EnsureLLMRecordsTable() error { return d.execEmbeddedMigration(llmRecordsMigration) }

// InsertLLMRecord stores one LLM call record.
func (d *DB) InsertLLMRecord(r *LLMRecord) error {
	return execIgnore(d, `
INSERT INTO llm_records(model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
		utf8Clean(r.Model), nullIfEmpty(utf8Clean(r.ProfileName)), utf8Clean(r.SessionID), nullIfEmpty(utf8Clean(r.TaskID)), nullIfEmpty(utf8Clean(r.Worker)),
		r.LatencyMs, r.InputTokens, r.OutputTokens, r.CacheRead, r.CacheWrite,
		utf8Clean(r.Status), nullIfEmpty(utf8Clean(r.Error)), nullIfEmpty(utf8Clean(r.RequestBody)), nullIfEmpty(utf8Clean(r.ResponseBody)),
		nullIfEmpty(utf8Clean(r.RawRequest)), nullIfEmpty(utf8Clean(r.RawResponse)))
}

const llmRecordListCols = `id, ts, COALESCE(model,''), COALESCE(profile_name,''), COALESCE(session_id,''), COALESCE(task_id,''), COALESCE(worker,''),
	COALESCE(latency_ms,0), COALESCE(input_tokens,0), COALESCE(output_tokens,0), COALESCE(cache_read,0), COALESCE(cache_write,0),
	COALESCE(status,''), COALESCE(error,'')`

// ListLLMRecords returns paginated LLM records with optional filters.
func (d *DB) ListLLMRecords(model, session, task string, page, size int) ([]LLMRecord, int, error) {
	if size <= 0 {
		size = 50
	}
	page = max(0, page)
	where, args, argN := `WHERE true`, []any{}, 1
	add := func(cond string, val any) {
		where += fmt.Sprintf(cond, argN)
		args, argN = append(args, val), argN+1
	}
	if model != "" {
		add(` AND model = $%d`, model)
	}
	if session != "" {
		add(` AND session_id ILIKE $%d`, "%"+session+"%")
	}
	if task != "" {
		add(` AND task_id = $%d`, task)
	}
	total, err := queryScalar[int](d, `SELECT COUNT(*) FROM llm_records `+where, args...)
	if err != nil {
		return nil, 0, err
	}
	args = append(args, size, page*size)
	out, err := querySlice(d, func(sc rowScanner) (LLMRecord, error) {
		var r LLMRecord
		return r, sc.Scan(&r.ID, &r.Ts, &r.Model, &r.ProfileName, &r.SessionID, &r.TaskID, &r.Worker, &r.LatencyMs,
			&r.InputTokens, &r.OutputTokens, &r.CacheRead, &r.CacheWrite, &r.Status, &r.Error)
	}, fmt.Sprintf(`SELECT %s FROM llm_records %s ORDER BY id DESC LIMIT $%d OFFSET $%d`, llmRecordListCols, where, argN, argN+1), args...)
	return nonNil(out), total, err
}

// ModelTokenStat is one model's aggregated token usage for a task.
type ModelTokenStat struct {
	Model            string `json:"model"`
	Calls            int    `json:"calls"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// LLMTask is one distinct task with its LLM-record count.
type LLMTask struct {
	TaskID string `json:"task_id"`
	Count  int    `json:"count"`
}

// LLMTasks returns distinct non-empty task_ids with record counts, most recent first.
func (d *DB) LLMTasks() ([]LLMTask, error) {
	return querySlice(d, func(r rowScanner) (LLMTask, error) {
		var t LLMTask
		return t, r.Scan(&t.TaskID, &t.Count)
	}, `SELECT task_id, COUNT(*) AS n FROM llm_records WHERE COALESCE(task_id,'') <> '' GROUP BY task_id ORDER BY MAX(id) DESC`)
}

// DeleteLLMRecords removes every LLM record for one exact task_id and returns rows deleted.
func (d *DB) DeleteLLMRecords(task string) (int64, error) {
	q := `DELETE FROM llm_records WHERE COALESCE(task_id,'') = $1`
	if task != "" {
		q = `DELETE FROM llm_records WHERE task_id = $1`
	}
	return execAffected(d, q, task)
}

// GetLLMRecord returns a single LLM record with full request/response bodies.
func (d *DB) GetLLMRecord(id int64) (*LLMRecord, error) {
	var r LLMRecord
	var reqBody, respBody, rawReq, rawResp sql.NullString
	err := d.QueryRow(`SELECT `+llmRecordListCols+`, request_body, response_body, raw_request, raw_response FROM llm_records WHERE id=$1`, id).
		Scan(&r.ID, &r.Ts, &r.Model, &r.ProfileName, &r.SessionID, &r.TaskID, &r.Worker, &r.LatencyMs,
			&r.InputTokens, &r.OutputTokens, &r.CacheRead, &r.CacheWrite, &r.Status, &r.Error,
			&reqBody, &respBody, &rawReq, &rawResp)
	if err != nil {
		return nil, err
	}
	r.RequestBody, r.ResponseBody, r.RawRequest, r.RawResponse = reqBody.String, respBody.String, rawReq.String, rawResp.String
	return &r, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
