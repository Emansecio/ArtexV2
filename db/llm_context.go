package db

import (
	"fmt"
	"strings"
)

// LLMContext is one opt-in context-size telemetry row.
type LLMContext struct {
	TaskID                 string `json:"task_id"`
	Worker                 string `json:"worker"`
	Model                  string `json:"model"`
	Profile                string `json:"profile"`
	ToolCount              int    `json:"tool_count"`
	MessageCount           int    `json:"message_count"`
	SystemStaticBytes      int64  `json:"system_static_bytes"`
	SystemDynamicBytes     int64  `json:"system_dynamic_bytes"`
	ToolsBytes             int64  `json:"tools_bytes"`
	MessagesUserBytes      int64  `json:"messages_user_bytes"`
	MessagesAssistantBytes int64  `json:"messages_assistant_bytes"`
	MessagesOtherBytes     int64  `json:"messages_other_bytes"`
	ToolResultBytes        int64  `json:"tool_result_bytes"`
	LastMessageBytes       int64  `json:"last_message_bytes"`
	InputTokens            int    `json:"input_tokens"`
	OutputTokens           int    `json:"output_tokens"`
	CacheRead              int    `json:"cache_read"`
	CacheWrite             int    `json:"cache_write"`
	Status                 string `json:"status"`
}

// TotalMeasuredBytes returns the partition sum of request section bytes.
func (c LLMContext) TotalMeasuredBytes() int64 {
	return c.SystemStaticBytes + c.SystemDynamicBytes + c.ToolsBytes +
		c.MessagesUserBytes + c.MessagesAssistantBytes + c.MessagesOtherBytes
}

// LLMContextSectionShares holds the pro-rata share (0..1) of real input_tokens per section.
type LLMContextSectionShares struct {
	SystemStatic     float64 `json:"system_static"`
	SystemDynamic    float64 `json:"system_dynamic"`
	Tools            float64 `json:"tools"`
	MessagesUser     float64 `json:"messages_user"`
	MessagesAsst     float64 `json:"messages_assistant"`
	MessagesOther    float64 `json:"messages_other"`
	ToolResultSubset float64 `json:"tool_result_subset"`
}

// ComputeLLMContextShares allocates each call's input_tokens across sections proportionally to bytes.
func ComputeLLMContextShares(rows []LLMContext) LLMContextSectionShares {
	var totInput float64
	var s LLMContextSectionShares
	for _, r := range rows {
		tb := r.TotalMeasuredBytes()
		if tb <= 0 || r.InputTokens <= 0 {
			continue
		}
		w := float64(r.InputTokens) / float64(tb)
		totInput += float64(r.InputTokens)
		s.SystemStatic += w * float64(r.SystemStaticBytes)
		s.SystemDynamic += w * float64(r.SystemDynamicBytes)
		s.Tools += w * float64(r.ToolsBytes)
		s.MessagesUser += w * float64(r.MessagesUserBytes)
		s.MessagesAsst += w * float64(r.MessagesAssistantBytes)
		s.MessagesOther += w * float64(r.MessagesOtherBytes)
		s.ToolResultSubset += w * float64(r.ToolResultBytes)
	}
	if totInput <= 0 {
		return LLMContextSectionShares{}
	}
	s.SystemStatic /= totInput
	s.SystemDynamic /= totInput
	s.Tools /= totInput
	s.MessagesUser /= totInput
	s.MessagesAsst /= totInput
	s.MessagesOther /= totInput
	s.ToolResultSubset /= totInput
	return s
}

// LLMContextGroupStat aggregates llm_context rows for one (worker, model) pair.
type LLMContextGroupStat struct {
	Worker              string                  `json:"worker"`
	Model               string                  `json:"model"`
	Calls               int                     `json:"calls"`
	InputTokensTotal    int64                   `json:"input_tokens_total"`
	OutputTokensTotal   int64                   `json:"output_tokens_total"`
	CacheReadTotal      int64                   `json:"cache_read_total"`
	CacheWriteTotal     int64                   `json:"cache_write_total"`
	CacheReadRatio      float64                 `json:"cache_read_ratio"`
	InputP50            float64                 `json:"input_p50"`
	InputP90            float64                 `json:"input_p90"`
	InputP99            float64                 `json:"input_p99"`
	InputMax            int                     `json:"input_max"`
	AvgToolCount        float64                 `json:"avg_tool_count"`
	AvgMessageCount     float64                 `json:"avg_message_count"`
	AvgLastMessageBytes float64                 `json:"avg_last_message_bytes"`
	Shares              LLMContextSectionShares `json:"shares"`
}

// LLMContextTaskStat summarizes context consumption for one task_id.
type LLMContextTaskStat struct {
	TaskID           string                  `json:"task_id"`
	Calls            int                     `json:"calls"`
	InputTokensTotal int64                   `json:"input_tokens_total"`
	CacheReadTotal   int64                   `json:"cache_read_total"`
	CacheReadRatio   float64                 `json:"cache_read_ratio"`
	InputP90         float64                 `json:"input_p90"`
	InputMax         int                     `json:"input_max"`
	Shares           LLMContextSectionShares `json:"shares"`
}

// LLMContextSummary is the aggregation output for Phase A context measurement.
type LLMContextSummary struct {
	ByWorkerModel []LLMContextGroupStat `json:"by_worker_model"`
	TopTasks      []LLMContextTaskStat  `json:"top_tasks"`
}

// LLMContextQuery scopes LLMContextSummary.
type LLMContextQuery struct {
	Days     int
	TaskID   string
	TopTasks int
}

// InsertLLMContext appends one context-telemetry row.
func (d *DB) InsertLLMContext(c *LLMContext) error {
	status := strings.TrimSpace(c.Status)
	if status == "" {
		status = "ok"
	}
	return execIgnore(d, `
INSERT INTO llm_context(
    task_id, worker, model, profile, tool_count, message_count,
    system_static_bytes, system_dynamic_bytes, tools_bytes,
    messages_user_bytes, messages_assistant_bytes, messages_other_bytes,
    tool_result_bytes, last_message_bytes, input_tokens, output_tokens, cache_read, cache_write, status
) VALUES (NULLIF($1,''),NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		c.TaskID, c.Worker, c.Model, c.Profile, c.ToolCount, c.MessageCount,
		c.SystemStaticBytes, c.SystemDynamicBytes, c.ToolsBytes,
		c.MessagesUserBytes, c.MessagesAssistantBytes, c.MessagesOtherBytes,
		c.ToolResultBytes, c.LastMessageBytes, c.InputTokens, c.OutputTokens, c.CacheRead, c.CacheWrite, status)
}

var llmContextSharesSelect = func() string {
	const tb = `(system_static_bytes + system_dynamic_bytes + tools_bytes + messages_user_bytes + messages_assistant_bytes + messages_other_bytes)`
	cols := []string{"system_static_bytes", "system_dynamic_bytes", "tools_bytes", "messages_user_bytes", "messages_assistant_bytes", "messages_other_bytes", "tool_result_bytes"}
	parts := make([]string, len(cols))
	for i, c := range cols {
		parts[i] = fmt.Sprintf(
			"COALESCE(SUM(CASE WHEN %s > 0 AND input_tokens > 0 THEN input_tokens * (%s::double precision / %s::double precision) ELSE 0 END) / NULLIF(SUM(CASE WHEN %s > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0), 0)",
			tb, c, tb, tb)
	}
	return strings.Join(parts, ",\n\t")
}()

// LLMContextSummary aggregates llm_context by (worker, model) and top tasks.
func (d *DB) LLMContextSummary(q LLMContextQuery) (*LLMContextSummary, error) {
	topLimit := q.TopTasks
	if topLimit <= 0 {
		topLimit = 20
	} else if topLimit > 100 {
		topLimit = 100
	}
	var conds []string
	var args []any
	addCond := func(expr string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf(expr, len(args)))
	}
	if q.Days > 0 {
		addCond("ts >= now() - make_interval(days => $%d)", q.Days)
	}
	if tid := strings.TrimSpace(q.TaskID); tid != "" {
		addCond("COALESCE(task_id,'') = $%d", tid)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	groups, err := querySlice(d, func(r rowScanner) (LLMContextGroupStat, error) {
		var g LLMContextGroupStat
		return g, r.Scan(
			&g.Worker, &g.Model, &g.Calls, &g.InputTokensTotal, &g.OutputTokensTotal, &g.CacheReadTotal, &g.CacheWriteTotal,
			&g.CacheReadRatio, &g.InputP50, &g.InputP90, &g.InputP99, &g.InputMax,
			&g.AvgToolCount, &g.AvgMessageCount, &g.AvgLastMessageBytes,
			&g.Shares.SystemStatic, &g.Shares.SystemDynamic, &g.Shares.Tools,
			&g.Shares.MessagesUser, &g.Shares.MessagesAsst, &g.Shares.MessagesOther, &g.Shares.ToolResultSubset)
	}, `
SELECT COALESCE(NULLIF(worker,''),'(unknown)') AS w, COALESCE(NULLIF(model,''),'(unknown)') AS m,
       COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0), COALESCE(SUM(cache_write), 0),
       COALESCE(SUM(cache_read)::double precision / NULLIF(SUM(input_tokens)::double precision, 0), 0),
       COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY input_tokens), 0),
       COALESCE(PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY input_tokens), 0),
       COALESCE(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY input_tokens), 0),
       COALESCE(MAX(input_tokens), 0), COALESCE(AVG(tool_count)::double precision, 0),
       COALESCE(AVG(message_count)::double precision, 0), COALESCE(AVG(last_message_bytes)::double precision, 0),`+llmContextSharesSelect+`
FROM llm_context`+where+` GROUP BY w, m ORDER BY SUM(input_tokens) DESC, w ASC, m ASC`, args...)
	if err != nil {
		return nil, err
	}
	taskConds := append(append([]string{}, conds...), "COALESCE(task_id,'') <> ''")
	taskArgs := append(append([]any{}, args...), topLimit)
	tasks, err := querySlice(d, func(r rowScanner) (LLMContextTaskStat, error) {
		var ts LLMContextTaskStat
		return ts, r.Scan(&ts.TaskID, &ts.Calls, &ts.InputTokensTotal, &ts.CacheReadTotal,
			&ts.CacheReadRatio, &ts.InputP90, &ts.InputMax,
			&ts.Shares.SystemStatic, &ts.Shares.SystemDynamic, &ts.Shares.Tools,
			&ts.Shares.MessagesUser, &ts.Shares.MessagesAsst, &ts.Shares.MessagesOther, &ts.Shares.ToolResultSubset)
	}, fmt.Sprintf(`
SELECT task_id, COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(cache_read), 0),
       COALESCE(SUM(cache_read)::double precision / NULLIF(SUM(input_tokens)::double precision, 0), 0),
       COALESCE(PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY input_tokens), 0), COALESCE(MAX(input_tokens), 0),%s
FROM llm_context WHERE %s GROUP BY task_id ORDER BY SUM(input_tokens) DESC, task_id ASC LIMIT $%d`,
		llmContextSharesSelect, strings.Join(taskConds, " AND "), len(taskArgs)), taskArgs...)
	if err != nil {
		return nil, err
	}
	return &LLMContextSummary{ByWorkerModel: nonNil(groups), TopTasks: nonNil(tasks)}, nil
}
