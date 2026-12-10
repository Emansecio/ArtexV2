package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// LLMProfile holds one configured LLM endpoint and its failover/retry/pricing policy.
type LLMProfile struct {
	ID                  int64         `json:"id"`
	Name                string        `json:"name"`
	Format              string        `json:"format"`
	BaseURL             string        `json:"base_url,omitempty"`
	Proxy               string        `json:"proxy,omitempty"`
	Model               string        `json:"model"`
	APIKey              string        `json:"-"`
	APIKeyHint          string        `json:"api_key_hint,omitempty"`
	ClearAPIKey         bool          `json:"-"`
	RatePerSecond       float64       `json:"rate_per_second"`
	RatePerMinute       float64       `json:"rate_per_minute"`
	ContextWindowK      int           `json:"context_window_k"`
	ThinkingType        string        `json:"thinking_type"`
	ThinkingBudget      int           `json:"thinking_budget"`
	ThinkingDisplay     string        `json:"thinking_display"`
	ReasoningEffort     string        `json:"reasoning_effort"`
	IsDefault           bool          `json:"is_default"`
	Priority            int           `json:"priority"`
	PoolExclude         bool          `json:"pool_exclude"`
	Streaming           bool          `json:"streaming"`
	MaxTokens           int           `json:"max_tokens"`
	MaxTokensField      string        `json:"max_tokens_field"`
	SessionHeaderKey    string        `json:"session_header_key"`
	UserAgent           string        `json:"user_agent"`
	PriceInputPerM      float64       `json:"price_input_per_m,omitempty"`
	PriceOutputPerM     float64       `json:"price_output_per_m,omitempty"`
	PriceCacheReadPerM  float64       `json:"price_cache_read_per_m,omitempty"`
	PriceCacheWritePerM float64       `json:"price_cache_write_per_m,omitempty"`
	Retry               RetryOverride `json:"retry"`
}

// RetryOverride overrides connect/empty/stream retry rules per profile (zero inherits global).
type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

const (
	profileRetryCols = `COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0)`
	profileTailCols  = `,rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(thinking_budget,0),COALESCE(thinking_display,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),` + profileRetryCols + `,COALESCE(price_input_per_m,0),COALESCE(price_output_per_m,0),COALESCE(price_cache_read_per_m,0),COALESCE(price_cache_write_per_m,0),COALESCE(user_agent,'')`
	profileCols      = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key_hint,'')` + profileTailCols
	profileColsKey   = `id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key,'')` + profileTailCols
)

func scanProfile(sc rowScanner, into *string, p *LLMProfile) error {
	err := sc.Scan(&p.ID, &p.Name, &p.Format, &p.BaseURL, &p.Proxy, &p.Model, into,
		&p.RatePerSecond, &p.RatePerMinute, &p.ContextWindowK, &p.ReasoningEffort, &p.IsDefault, &p.Priority, &p.PoolExclude, &p.ThinkingType, &p.ThinkingBudget, &p.ThinkingDisplay, &p.Streaming,
		&p.MaxTokens, &p.MaxTokensField, &p.SessionHeaderKey,
		&p.Retry.Connect.Attempts, &p.Retry.Connect.IntervalMS,
		&p.Retry.Empty.Attempts, &p.Retry.Empty.IntervalMS,
		&p.Retry.Stream.Attempts, &p.Retry.Stream.IntervalMS,
		&p.PriceInputPerM, &p.PriceOutputPerM, &p.PriceCacheReadPerM, &p.PriceCacheWritePerM,
		&p.UserAgent)
	if err != nil {
		return err
	}
	if p.Proxy, err = openSecret(colLLMProxy, p.Proxy); err != nil || into != &p.APIKey {
		return err
	}
	p.APIKey, err = openSecret(colLLMKey, p.APIKey)
	return err
}

func scanProfileHint(r rowScanner) (*LLMProfile, error) {
	var p LLMProfile
	return &p, scanProfile(r, &p.APIKeyHint, &p)
}

func scanProfileKey(r rowScanner) (*LLMProfile, error) {
	var p LLMProfile
	return &p, scanProfile(r, &p.APIKey, &p)
}

func (d *DB) ListProfiles() ([]*LLMProfile, error) {
	return querySlice(d, scanProfileHint, `SELECT `+profileCols+` FROM llm_profiles ORDER BY id`)
}

// ActiveProfile returns the default profile with its api key, or nil.
func (d *DB) ActiveProfile() (*LLMProfile, error) {
	p, err := scanProfileKey(d.QueryRow(`SELECT ` + profileColsKey + ` FROM llm_profiles WHERE is_default LIMIT 1`))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// ProfileByID returns one profile with its api key by id, or nil if not found.
func (d *DB) ProfileByID(id int64) (*LLMProfile, error) {
	p, err := scanProfileKey(d.QueryRow(`SELECT `+profileColsKey+` FROM llm_profiles WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// ProfilesWithKeysByFormats returns keyed profiles matching formats (default first, then newest).
func (d *DB) ProfilesWithKeysByFormats(formats ...string) ([]*LLMProfile, error) {
	if len(formats) == 0 {
		return nil, nil
	}
	return querySlice(d, scanProfileKey, `SELECT `+profileColsKey+` FROM llm_profiles WHERE format = ANY($1::text[]) AND COALESCE(api_key,'') <> '' ORDER BY is_default DESC, id DESC`, formats)
}

// KeylessProfilesByFormats returns keyless profiles matching formats.
func (d *DB) KeylessProfilesByFormats(formats ...string) ([]*LLMProfile, error) {
	if len(formats) == 0 {
		return nil, nil
	}
	return querySlice(d, scanProfileKey, `SELECT `+profileColsKey+` FROM llm_profiles WHERE format = ANY($1::text[]) AND COALESCE(api_key,'') = '' ORDER BY id ASC`, formats)
}

// SetProfileAPIKeyIfEmpty seals apiKey and writes api_key/api_key_hint only if currently empty.
func (d *DB) SetProfileAPIKeyIfEmpty(id int64, apiKey string) error {
	apiKey = strings.TrimSpace(apiKey)
	if id <= 0 || apiKey == "" {
		return nil
	}
	hint := ""
	if len(apiKey) >= 4 {
		hint = "…" + apiKey[len(apiKey)-4:]
	}
	sealed, err := sealSecret(colLLMKey, apiKey)
	if err != nil {
		return err
	}
	return execIgnore(d, `UPDATE llm_profiles SET api_key=NULLIF($1,''), api_key_hint=NULLIF($2,'') WHERE id=$3 AND COALESCE(api_key,'') = ''`, sealed, hint, id)
}

// PoolProfiles returns the failover chain in priority order (default first).
func (d *DB) PoolProfiles() ([]*LLMProfile, error) {
	return querySlice(d, scanProfileKey, `SELECT `+profileColsKey+` FROM llm_profiles
		WHERE (COALESCE(api_key,'') <> '' OR format IN ('ollama','chatgpt','devin','antigravity-cli','claude-cli','qoder-cli'))
		  AND (is_default OR NOT pool_exclude)
		ORDER BY is_default DESC, priority DESC, id ASC`)
}

// SaveProfile inserts (id==0) or updates a profile.
func (d *DB) SaveProfile(p *LLMProfile) (int64, error) {
	p.APIKey = strings.TrimSpace(p.APIKey)
	hint := p.APIKeyHint
	if len(p.APIKey) >= 4 {
		hint = "…" + p.APIKey[len(p.APIKey)-4:]
	} else if p.ClearAPIKey && p.APIKey == "" {
		hint = ""
	}
	key, err := sealSecret(colLLMKey, p.APIKey)
	if err != nil {
		return 0, err
	}
	proxy, err := sealSecret(colLLMProxy, p.Proxy)
	if err != nil {
		return 0, err
	}
	r := p.Retry.Clamped()
	id := p.ID
	err = withTx(d, func(tx *sql.Tx) error {
		if p.ID == 0 {
			var err error
			id, err = queryScalar[int64](tx, `INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,thinking_budget,thinking_display,streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms,user_agent)
				VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27) RETURNING id`,
				p.Name, p.Format, p.BaseURL, proxy, p.Model, key, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.ThinkingBudget, p.ThinkingDisplay, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
				r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent)
			if err != nil {
				return err
			}
		} else {
			var n int64
			var err error
			if p.APIKey == "" && !p.ClearAPIKey {
				n, err = execAffected(tx, `UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,priority=$10,pool_exclude=$11,thinking_type=$12,thinking_budget=$13,thinking_display=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,retry_connect_attempts=$19,retry_connect_interval_ms=$20,retry_empty_attempts=$21,retry_empty_interval_ms=$22,retry_stream_attempts=$23,retry_stream_interval_ms=$24,user_agent=$25 WHERE id=$26`,
					p.Name, p.Format, p.BaseURL, proxy, p.Model, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.ThinkingBudget, p.ThinkingDisplay, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
					r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, p.ID)
			} else {
				n, err = execAffected(tx, `UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=NULLIF($6,''),api_key_hint=NULLIF($7,''),rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,thinking_type=$14,thinking_budget=$15,thinking_display=$16,streaming=$17,max_tokens=$18,max_tokens_field=$19,session_header_key=$20,retry_connect_attempts=$21,retry_connect_interval_ms=$22,retry_empty_attempts=$23,retry_empty_interval_ms=$24,retry_stream_attempts=$25,retry_stream_interval_ms=$26,user_agent=$27 WHERE id=$28`,
					p.Name, p.Format, p.BaseURL, proxy, p.Model, key, hint, p.RatePerSecond, p.RatePerMinute, p.ContextWindowK, p.ReasoningEffort, p.Priority, p.PoolExclude, p.ThinkingType, p.ThinkingBudget, p.ThinkingDisplay, p.Streaming, p.MaxTokens, p.MaxTokensField, p.SessionHeaderKey,
					r.Connect.Attempts, r.Connect.IntervalMS, r.Empty.Attempts, r.Empty.IntervalMS, r.Stream.Attempts, r.Stream.IntervalMS, p.UserAgent, p.ID)
			}
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrLLMProfileNotFound
			}
		}
		_, err := saveProfilePrices(tx, id, p)
		return err
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

func saveProfilePrices(q execer, id int64, p *LLMProfile) (sql.Result, error) {
	return q.Exec(`UPDATE llm_profiles SET price_input_per_m=($1),price_output_per_m=($2),price_cache_read_per_m=($3),price_cache_write_per_m=($4) WHERE id=$5`,
		p.PriceInputPerM, p.PriceOutputPerM, p.PriceCacheReadPerM, p.PriceCacheWritePerM, id)
}

var (
	ErrActiveLLMProfileDelete      = errors.New("cannot delete the active LLM profile; activate another profile first")
	ErrLLMProfileReferencesChanged = errors.New("LLM profile references changed while deleting; retry the request")
	ErrLLMProfileNotFound          = errors.New("LLM profile not found")
)

func (d *DB) DeleteProfile(id int64) error {
	return d.DeleteProfileContext(context.Background(), id)
}

// DeleteProfileContext removes a non-default profile while advancing task failover cursors.
func (d *DB) DeleteProfileContext(ctx context.Context, id int64) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for attempt := 0; attempt < 8; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := d.deleteProfile(ctx, id)
		if err != nil || !retry {
			return err
		}
	}
	return fmt.Errorf("%w: profile %d", ErrLLMProfileReferencesChanged, id)
}

const taskProfileRefWhere = `t.llm_profile_id=$1 OR t.active_llm_profile_id=$1
   OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)
   OR (t.role_llm_profiles <> '{}'::jsonb AND EXISTS (SELECT 1 FROM jsonb_each(t.role_llm_profiles) AS e(k, v) WHERE v = to_jsonb($1::bigint)))`

func (d *DB) deleteProfile(ctx context.Context, id int64) (bool, error) {
	var needRetry bool
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		// Lock order: tasks -> agents -> conversations -> llm_profiles (matches setters).
		lockedTasks, err := lockProfileReferenceRows(ctx, tx, `SELECT t.id FROM tasks t WHERE `+taskProfileRefWhere+` ORDER BY t.id FOR UPDATE OF t`, id)
		if err != nil {
			return err
		}
		lockedAgents, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM agents WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE`, id)
		if err != nil {
			return err
		}
		lockedConvs, err := lockProfileReferenceRows(ctx, tx, `SELECT id FROM conversations WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE`, id)
		if err != nil {
			return err
		}

		var isDefault bool
		if err := tx.QueryRowContext(ctx, `SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE`, id).Scan(&isDefault); err != nil {
			if err == sql.ErrNoRows {
				return ErrLLMProfileNotFound
			}
			return err
		}
		if isDefault {
			return ErrActiveLLMProfileDelete
		}

		type refRow struct {
			kind  string
			rowID int64
		}
		refs, err := querySliceCtx(ctx, tx, func(r rowScanner) (refRow, error) {
			var rr refRow
			return rr, r.Scan(&rr.kind, &rr.rowID)
		}, `SELECT ref_kind, ref_id FROM (
			SELECT 'task'::text AS ref_kind, t.id AS ref_id FROM tasks t WHERE `+taskProfileRefWhere+`
			UNION ALL SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=$1
			UNION ALL SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=$1
		) refs ORDER BY ref_kind, ref_id`, id)
		if err != nil {
			return err
		}
		for _, rr := range refs {
			var locked bool
			switch rr.kind {
			case "task":
				_, locked = lockedTasks[rr.rowID]
			case "agent":
				_, locked = lockedAgents[rr.rowID]
			case "conversation":
				_, locked = lockedConvs[rr.rowID]
			}
			if !locked {
				needRetry = true
				return nil
			}
		}

		type affectedTask struct {
			id        int64
			position  int
			wasActive bool
		}
		affected, err := querySliceCtx(ctx, tx, func(r rowScanner) (affectedTask, error) {
			var t affectedTask
			return t, r.Scan(&t.id, &t.position, &t.wasActive)
		}, `SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=$1, false)
			FROM task_llm_profiles x JOIN tasks t ON t.id=x.task_id WHERE x.profile_id=$1 ORDER BY x.task_id`, id)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM llm_profiles WHERE id=$1`, id); err != nil {
			return err
		}
		if len(lockedTasks) > 0 {
			lockedTaskIDs := make([]int64, 0, len(lockedTasks))
			for taskID := range lockedTasks {
				lockedTaskIDs = append(lockedTaskIDs, taskID)
			}
			slices.Sort(lockedTaskIDs)
			if _, err := tx.ExecContext(ctx, `
				UPDATE tasks SET role_llm_profiles = COALESCE(
					(SELECT jsonb_object_agg(k, v) FROM jsonb_each(role_llm_profiles) AS e(k, v) WHERE v <> to_jsonb($1::bigint)), '{}'::jsonb
				), llm_chain_revision = llm_chain_revision + 1
				WHERE id = ANY($2::bigint[]) AND role_llm_profiles <> '{}'::jsonb
				  AND EXISTS (SELECT 1 FROM jsonb_each(role_llm_profiles) AS e(k, v) WHERE v = to_jsonb($1::bigint))`, id, lockedTaskIDs); err != nil {
				return err
			}
		}
		for _, task := range affected {
			if !task.wasActive {
				if _, err := tx.ExecContext(ctx, `UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); err != nil {
					return err
				}
				continue
			}
			var next int64
			err := tx.QueryRowContext(ctx, `SELECT profile_id FROM task_llm_profiles WHERE task_id=$1 AND position>$2 AND status='ready' ORDER BY position LIMIT 1`, task.id, task.position).Scan(&next)
			if err != nil && err != sql.ErrNoRows {
				return err
			}
			if err == sql.ErrNoRows {
				if _, err := tx.ExecContext(ctx, `DELETE FROM task_llm_profiles WHERE task_id=$1`, task.id); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `UPDATE tasks SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1 WHERE id=$1`, task.id, next); err != nil {
				return err
			}
		}
		return nil
	})
	return needRetry, err
}

func lockProfileReferenceRows(ctx context.Context, tx *sql.Tx, query string, profileID int64) (map[int64]struct{}, error) {
	ids, err := querySliceCtx(ctx, tx, func(r rowScanner) (int64, error) {
		var id int64
		return id, r.Scan(&id)
	}, query, profileID)
	if err != nil {
		return nil, err
	}
	locked := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		locked[id] = struct{}{}
	}
	return locked, nil
}

// SetActiveProfile makes one profile the global default.
func (d *DB) SetActiveProfile(id int64) error {
	return withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `UPDATE llm_profiles SET is_default=false WHERE is_default`); err != nil {
			return err
		}
		n, err := execAffected(tx, `UPDATE llm_profiles SET is_default=true WHERE id=$1`, id)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrLLMProfileNotFound
		}
		return nil
	})
}

// Agent describes a builtin or custom agent configuration.
type Agent struct {
	ID                        int64  `json:"id"`
	Key                       string `json:"key"`
	Name                      string `json:"name"`
	Description               string `json:"description"`
	Role                      string `json:"role"`
	Builtin                   bool   `json:"builtin"`
	Enabled                   bool   `json:"enabled"`
	LLMProfileID              *int64 `json:"llm_profile_id"`
	MaxTurns                  int    `json:"max_turns"`
	RunSecs                   int    `json:"run_seconds"`
	WebSearch                 bool   `json:"web_search"`
	InteractiveShell          bool   `json:"interactive_shell"`
	WrapupPrompt              string `json:"wrapup_prompt"`
	WrapupMaxTurns            int    `json:"wrapup_max_turns"`
	TaskTimeoutWrapupPrompt   string `json:"task_timeout_wrapup_prompt"`
	TaskTimeoutWrapupMaxTurns int    `json:"task_timeout_wrapup_max_turns"`
	TriggerRunMode            string `json:"trigger_run_mode"`
	TriggerMergeMode          string `json:"trigger_merge_mode"`
	TriggerMaxParallel        int    `json:"trigger_max_parallel"`
}

const agentCols = `id,key,name,COALESCE(description,''),role,builtin,enabled,COALESCE(max_turns,0),COALESCE(run_seconds,600),COALESCE(web_search,false),COALESCE(interactive_shell,false),COALESCE(wrapup_prompt,''),COALESCE(wrapup_max_turns,0),COALESCE(task_timeout_wrapup_prompt,''),COALESCE(task_timeout_wrapup_max_turns,0),COALESCE(trigger_run_mode,'serial'),COALESCE(trigger_merge_mode,'all'),COALESCE(trigger_max_parallel,5),llm_profile_id`

func scanAgent(sc rowScanner) (*Agent, error) {
	var a Agent
	var prof sql.NullInt64
	err := sc.Scan(&a.ID, &a.Key, &a.Name, &a.Description, &a.Role, &a.Builtin, &a.Enabled, &a.MaxTurns, &a.RunSecs, &a.WebSearch, &a.InteractiveShell, &a.WrapupPrompt, &a.WrapupMaxTurns, &a.TaskTimeoutWrapupPrompt, &a.TaskTimeoutWrapupMaxTurns, &a.TriggerRunMode, &a.TriggerMergeMode, &a.TriggerMaxParallel, &prof)
	a.LLMProfileID = nullPtrInt64(prof)
	return &a, err
}

func (d *DB) ListAgents() ([]*Agent, error) {
	return querySlice(d, scanAgent, `SELECT `+agentCols+` FROM agents ORDER BY id`)
}

func (d *DB) GetAgentByKey(key string) (*Agent, error) {
	a, err := scanAgent(d.QueryRow(`SELECT `+agentCols+` FROM agents WHERE key=$1`, key))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

// AgentBindingCounts returns per-agent MCP, skill, and tool binding counts.
func (d *DB) AgentBindingCounts() (mcp map[int64]int, skill map[int64]int, tools map[string]int, err error) {
	if mcp, err = queryMap[int64, int](d, `SELECT agent_id, count(DISTINCT resource_id) FROM agent_visibility WHERE resource_kind='mcp' AND enabled GROUP BY agent_id`); err != nil {
		return
	}
	if skill, err = queryMap[int64, int](d, `SELECT agent_id, count(*) FROM agent_skill_visibility WHERE enabled GROUP BY agent_id`); err != nil {
		return
	}
	tools, err = queryMap[string, int](d, `SELECT elem, count(*) FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem`)
	return
}

// CreateAgent inserts a custom conversational agent with role 'assistant'.
func (d *DB) CreateAgent(key, name, description string) (*Agent, error) {
	return scanAgent(d.QueryRow(`INSERT INTO agents(key, name, description, role, builtin, enabled) VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true) RETURNING `+agentCols, key, name, description))
}

func (d *DB) UpdateAgentMeta(key, name, description string) error {
	return execIgnore(d, `UPDATE agents SET name=$2, description=NULLIF($3,'') WHERE key=$1 AND builtin=false`, key, name, description)
}

func (d *DB) DeleteAgent(key string) error {
	err := execIgnore(d, `DELETE FROM agents WHERE key=$1 AND builtin=false`, key)
	if err == nil {
		d.cfgRef().dropPrefix("vis:")
		d.cfgRef().dropPrefix("skills:")
		d.cfgRef().dropPrefix("prompt:")
	}
	return err
}

func (d *DB) SetAgentMaxTurns(key string, maxTurns int) error {
	return execIgnore(d, `UPDATE agents SET max_turns=$1 WHERE key=$2`, max(0, maxTurns), key)
}

// SetAgentLLMProfile binds or unbinds an agent's LLM profile in child->profile lock order.
func (d *DB) SetAgentLLMProfile(key string, id *int64) error {
	return withTx(d, func(tx *sql.Tx) error {
		var agentID int64
		if err := tx.QueryRow(`SELECT id FROM agents WHERE key=$1 FOR UPDATE`, key).Scan(&agentID); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return err
		}
		if err := lockLLMProfileForReference(tx, id); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE agents SET llm_profile_id=$1 WHERE id=$2`, id, agentID)
	})
}

func lockLLMProfileForReference(tx *sql.Tx, profileID *int64) error {
	if profileID == nil {
		return nil
	}
	if err := tx.QueryRow(`SELECT id FROM llm_profiles WHERE id=$1 FOR KEY SHARE`, *profileID).Scan(new(int64)); err != nil {
		if err == sql.ErrNoRows {
			return ErrLLMProfileNotFound
		}
		return err
	}
	return nil
}

func (d *DB) SetAgentWebSearch(key string, on bool) error {
	return execIgnore(d, `UPDATE agents SET web_search=$1 WHERE key=$2`, on, key)
}

func (d *DB) SetAgentInteractiveShell(key string, on bool) error {
	return execIgnore(d, `UPDATE agents SET interactive_shell=$1 WHERE key=$2`, on, key)
}

func (d *DB) SetAgentWrapupPrompt(key, prompt string) error {
	return execIgnore(d, `UPDATE agents SET wrapup_prompt=$1 WHERE key=$2`, prompt, key)
}

func (d *DB) SetAgentWrapupMaxTurns(key string, n int) error {
	return execIgnore(d, `UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2`, n, key)
}

func (d *DB) SetAgentTaskTimeoutWrapup(key, prompt string, maxTurns int) error {
	return execIgnore(d, `UPDATE agents SET task_timeout_wrapup_prompt=$1, task_timeout_wrapup_max_turns=$2 WHERE key=$3`, prompt, maxTurns, key)
}

func (d *DB) SetAgentRunSeconds(key string, runSecs int) error {
	return execIgnore(d, `UPDATE agents SET run_seconds=$1 WHERE key=$2`, max(0, runSecs), key)
}

func (d *DB) SetAgentTriggerBehavior(key, runMode, mergeMode string, maxParallel int) error {
	if runMode != "serial" && runMode != "parallel" {
		runMode = "serial"
	}
	if mergeMode != "by_task" && mergeMode != "all" && mergeMode != "none" {
		mergeMode = "by_task"
	}
	return execIgnore(d, `UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4`, runMode, mergeMode, max(0, maxParallel), key)
}

type PromptVar struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Example     string `json:"example"`
	Source      string `json:"source"`
}

func (d *DB) PromptVars(agentID int64) ([]PromptVar, error) {
	out, err := querySlice(d, func(r rowScanner) (PromptVar, error) {
		var v PromptVar
		return v, r.Scan(&v.Name, &v.Description, &v.Example, &v.Source)
	}, `SELECT var_name,COALESCE(description,''),COALESCE(example,''),source FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name`, agentID)
	return nonNil(out), err
}

// CurrentPrompt returns the agent's active template text (cached briefly).
func (d *DB) CurrentPrompt(agentID int64) (string, error) {
	cacheKey := "prompt:" + strconv.FormatInt(agentID, 10)
	if v, hit, gen := d.cfgRef().get(cacheKey); hit {
		return v.(string), nil
	} else {
		tmpl, err := queryScalar[sql.NullString](d, `SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, agentID)
		if err != nil && err != sql.ErrNoRows {
			return "", err
		}
		d.cfgRef().putIfGen(cacheKey, tmpl.String, gen)
		return tmpl.String, nil
	}
}

func (d *DB) CurrentPromptUpdatedBy(agentID int64) (string, error) {
	by, err := queryScalar[sql.NullString](d, `SELECT COALESCE(p.updated_by,'') FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`, agentID)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return by.String, err
}

func (d *DB) SeedPromptIfEmpty(agentID int64, tmpl string) error {
	cur, err := queryScalar[sql.NullInt64](d, `SELECT current_prompt_id FROM agents WHERE id=$1`, agentID)
	if err != nil || cur.Valid {
		return err
	}
	_, err = d.SavePrompt(agentID, tmpl, "built-in default", "system")
	return err
}

func (d *DB) ResetPromptToDefault(agentID int64, tmpl string) (int, error) {
	return d.SavePrompt(agentID, tmpl, "restore to built-in default", "system")
}

// SavePrompt appends a new version and points current_prompt_id at it.
func (d *DB) SavePrompt(agentID int64, template, note, by string) (int, error) {
	var ver int
	err := withTx(d, func(tx *sql.Tx) error {
		var err error
		if ver, err = queryScalar[int](tx, `SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1`, agentID); err != nil {
			return err
		}
		pid, err := queryScalar[int64](tx, `INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id`, agentID, ver, template, note, by)
		if err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID)
	})
	if err != nil {
		return 0, err
	}
	d.cfgRef().drop("prompt:" + strconv.FormatInt(agentID, 10))
	return ver, nil
}

// RollbackPromptVersion moves agents.current_prompt_id to the existing row for
// (agentID, version) without creating a new version and invalidates the prompt cache.
func (d *DB) RollbackPromptVersion(agentID int64, version int) (int, error) {
	if agentID <= 0 || version <= 0 {
		return 0, fmt.Errorf("agent_id and positive prompt version are required")
	}
	err := withTx(d, func(tx *sql.Tx) error {
		pid, err := queryScalar[int64](tx, `SELECT id FROM agent_prompts WHERE agent_id=$1 AND version=$2`, agentID, version)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("prompt version %d not found for agent %d", version, agentID)
		}
		if err != nil {
			return err
		}
		n, err := execAffected(tx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, agentID)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("agent %d not found", agentID)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	d.cfgRef().drop("prompt:" + strconv.FormatInt(agentID, 10))
	return version, nil
}

type PromptVersion struct {
	Version   int       `json:"version"`
	Template  string    `json:"template_text"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"ts"`
}

func (d *DB) ListPromptVersions(agentID int64) ([]PromptVersion, error) {
	out, err := querySlice(d, func(r rowScanner) (PromptVersion, error) {
		var v PromptVersion
		return v, r.Scan(&v.Version, &v.Template, &v.Note, &v.CreatedAt)
	}, `SELECT version,template_text,COALESCE(note,''),created_at FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC`, agentID)
	return nonNil(out), err
}

// MCPServer describes one configured MCP server and its cached tools.
type MCPServer struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Transport      string          `json:"transport"`
	Command        string          `json:"command,omitempty"`
	Args           json.RawMessage `json:"args"`
	Env            json.RawMessage `json:"env"`
	URL            string          `json:"url,omitempty"`
	Enabled        bool            `json:"enabled"`
	Insecure       bool            `json:"insecure"`
	TimeoutSeconds int             `json:"timeout_seconds"`
	LastConnectAt  *time.Time      `json:"last_connect_at,omitempty"`
	LastConnectOK  *bool           `json:"last_connect_ok,omitempty"`
	LastConnectErr *string         `json:"last_connect_err,omitempty"`
	Instructions   string          `json:"instructions,omitempty"`
	Tools          []string        `json:"tools,omitempty"`
}

func cloneMCPServers(src []*MCPServer) []*MCPServer {
	out := make([]*MCPServer, len(src))
	for i, m := range src {
		cp := *m
		out[i] = &cp
	}
	return out
}

// ListMCP returns every MCP server row ordered by id (cached briefly).
func (d *DB) ListMCP() ([]*MCPServer, error) {
	v, hit, gen := d.cfgRef().get("mcp:list")
	if hit {
		return cloneMCPServers(v.([]*MCPServer)), nil
	}
	out, err := querySlice(d, func(r rowScanner) (*MCPServer, error) {
		var m MCPServer
		var args, env []byte
		if err := r.Scan(&m.ID, &m.Name, &m.Transport, &m.Command, &args, &env, &m.URL, &m.Enabled, &m.Insecure, &m.TimeoutSeconds, &m.LastConnectAt, &m.LastConnectOK, &m.LastConnectErr, &m.Instructions); err != nil {
			return nil, err
		}
		plainEnv, err := openSecret(colMCPEnv, string(env))
		if err != nil {
			return nil, err
		}
		m.Args, m.Env = json.RawMessage(args), json.RawMessage(plainEnv)
		return &m, nil
	}, `SELECT id,name,transport,COALESCE(command,''),args,env,COALESCE(url,''),enabled,insecure,COALESCE(timeout_seconds,120),last_connect_at,last_connect_ok,last_connect_err,COALESCE(instructions,'') FROM mcp_servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	toolsOK := true
	if len(out) > 0 {
		type toolRow struct {
			sid  int64
			name string
		}
		titems, terr := querySlice(d, func(r rowScanner) (toolRow, error) {
			var t toolRow
			return t, r.Scan(&t.sid, &t.name)
		}, `SELECT server_id, tool_name FROM mcp_tools_cache ORDER BY server_id, tool_name`)
		if terr != nil {
			toolsOK = false
		} else {
			byServer := make(map[int64][]string, len(out))
			for _, t := range titems {
				byServer[t.sid] = append(byServer[t.sid], t.name)
			}
			for _, m := range out {
				m.Tools = byServer[m.ID]
			}
		}
	}
	if toolsOK {
		d.cfgRef().putIfGen("mcp:list", out, gen)
	}
	return cloneMCPServers(out), nil
}

func (d *DB) MCPToolNames(serverID int64) ([]string, error) {
	return queryScalars[string](d, `SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
}

// MCPTool is one cached tool of an MCP server.
type MCPTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

func (d *DB) MCPToolsDetailed(serverID int64) ([]MCPTool, error) {
	return querySlice(d, func(r rowScanner) (MCPTool, error) {
		var t MCPTool
		var schema, annotations []byte
		if err := r.Scan(&t.Name, &t.Description, &schema, &annotations); err != nil {
			return t, err
		}
		if len(schema) > 0 && string(schema) != "null" {
			t.InputSchema = json.RawMessage(schema)
		}
		if len(annotations) > 0 && string(annotations) != "null" {
			t.Annotations = json.RawMessage(annotations)
		}
		return t, nil
	}, `SELECT tool_name, COALESCE(description,''), COALESCE(schema, '{}'::jsonb), COALESCE(annotations, '{}'::jsonb) FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`, serverID)
}

func (d *DB) SaveMCPTools(serverID int64, tools []MCPTool) error {
	err := withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `DELETE FROM mcp_tools_cache WHERE server_id=$1`, serverID); err != nil {
			return err
		}
		for _, t := range tools {
			schema := string(t.InputSchema)
			if schema == "" || !json.Valid([]byte(schema)) {
				schema = "{}"
			}
			annotations := string(t.Annotations)
			if annotations == "" || !json.Valid([]byte(annotations)) {
				annotations = "{}"
			}
			if err := execIgnore(tx, `INSERT INTO mcp_tools_cache(server_id, tool_name, description, schema, annotations) VALUES ($1,$2,$3,$4::jsonb,$5::jsonb)
				ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description, schema=EXCLUDED.schema, annotations=EXCLUDED.annotations`, serverID, t.Name, t.Description, schema, annotations); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		d.cfgRef().drop("mcp:list")
	}
	return err
}

func (d *DB) UpdateMCPInstructions(id int64, instructions string) error {
	n, err := execAffected(d, `UPDATE mcp_servers SET instructions = $2 WHERE id = $1 AND instructions IS DISTINCT FROM $2`, id, instructions)
	if err == nil && n > 0 {
		d.cfgRef().drop("mcp:list")
	}
	return err
}

func (d *DB) UpdateMCPHealth(id int64, ok bool, errMsg string) error {
	n, err := execAffected(d, `UPDATE mcp_servers SET last_connect_at = now(), last_connect_ok = $2, last_connect_err = NULLIF($3, '')
		WHERE id = $1 AND (last_connect_ok IS DISTINCT FROM $2 OR last_connect_err IS DISTINCT FROM NULLIF($3, '') OR last_connect_at IS NULL)`, id, ok, errMsg)
	if err == nil && n > 0 {
		d.cfgRef().drop("mcp:list")
	}
	return err
}

func (d *DB) SaveMCP(m *MCPServer) (int64, error) {
	args, env := string(m.Args), string(m.Env)
	if args == "" {
		args = "[]"
	}
	if env == "" {
		env = "{}"
	}
	env, err := sealSecret(colMCPEnv, env)
	if err != nil {
		return 0, err
	}
	timeout := m.TimeoutSeconds
	if timeout <= 0 {
		timeout = 120
	}
	id := m.ID
	if m.ID == 0 {
		id, err = queryScalar[int64](d, `INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure,timeout_seconds) VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,''),$7,$8,$9) RETURNING id`,
			m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure, timeout)
	} else {
		err = execIgnore(d, `UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5,url=NULLIF($6,''),enabled=$7,insecure=$8,timeout_seconds=$9 WHERE id=$10`,
			m.Name, m.Transport, m.Command, args, env, m.URL, m.Enabled, m.Insecure, timeout, m.ID)
	}
	if err == nil {
		d.cfgRef().drop("mcp:list")
	}
	return id, err
}

func (d *DB) DeleteMCP(id int64) error {
	err := withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, id); err != nil {
			return err
		}
		return execIgnore(tx, `DELETE FROM mcp_servers WHERE id=$1`, id)
	})
	if err == nil {
		d.cfgRef().drop("mcp:list")
		d.cfgRef().dropPrefix("vis:")
	}
	return err
}

// AgentSkillNames returns skill directory names visible to an agent (cached briefly).
func (d *DB) AgentSkillNames(agentID int64) ([]string, error) {
	cacheKey := "skills:" + strconv.FormatInt(agentID, 10)
	v, hit, gen := d.cfgRef().get(cacheKey)
	if hit {
		return slices.Clone(v.([]string)), nil
	}
	out, err := queryScalars[string](d, `SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name`, agentID)
	if err != nil {
		return nil, err
	}
	d.cfgRef().putIfGen(cacheKey, out, gen)
	return slices.Clone(out), nil
}

func (d *DB) SkillAgents(skillName string) ([]int64, error) {
	return queryScalars[int64](d, `SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled`, skillName)
}

// SetAgentSkillVisibility replaces skill visibility (disabling instead of deleting so builtin seeds stay off).
func (d *DB) SetAgentSkillVisibility(agentID int64, names []string) error {
	err := withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `UPDATE agent_skill_visibility SET enabled=false WHERE agent_id=$1`, agentID); err != nil {
			return err
		}
		for _, name := range names {
			if err := execIgnore(tx, `INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true) ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`, agentID, name); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		d.cfgRef().drop("skills:" + strconv.FormatInt(agentID, 10))
	}
	return err
}

// ToggleSkillVisibility upserts enabled=on so explicit off is distinct from never-seeded.
func (d *DB) ToggleSkillVisibility(agentID int64, skillName string, on bool) error {
	err := execIgnore(d, `INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,$3) ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=EXCLUDED.enabled`, agentID, skillName, on)
	if err == nil {
		d.cfgRef().drop("skills:" + strconv.FormatInt(agentID, 10))
	}
	return err
}

func (d *DB) DeleteSkillVisibility(skillName string) error {
	err := execIgnore(d, `DELETE FROM agent_skill_visibility WHERE skill_name=$1`, skillName)
	if err == nil {
		d.cfgRef().dropPrefix("skills:")
	}
	return err
}

// AgentVisible returns visible resource ids of a kind for an agent (cached briefly).
func (d *DB) AgentVisible(agentID int64, kind string) ([]int64, error) {
	cacheKey := "vis:" + strconv.FormatInt(agentID, 10) + ":" + kind
	v, hit, gen := d.cfgRef().get(cacheKey)
	if hit {
		return slices.Clone(v.([]int64)), nil
	}
	out, err := queryScalars[int64](d, `SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled`, agentID, kind)
	if err != nil {
		return nil, err
	}
	d.cfgRef().putIfGen(cacheKey, out, gen)
	return slices.Clone(out), nil
}

func (d *DB) ResourceAgents(kind string, resourceID int64) ([]int64, error) {
	return queryScalars[int64](d, `SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled`, kind, resourceID)
}

func (d *DB) SetAgentVisibilityKind(agentID int64, kind string, resourceIDs []int64) error {
	err := withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2`, agentID, kind); err != nil {
			return err
		}
		for _, rid := range resourceIDs {
			if err := execIgnore(tx, `INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true) ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, rid); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		d.cfgRef().drop("vis:" + strconv.FormatInt(agentID, 10) + ":" + kind)
	}
	return err
}

func (d *DB) ToggleVisibility(agentID int64, kind string, resourceID int64, on bool) error {
	var err error
	if on {
		err = execIgnore(d, `INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true) ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`, agentID, kind, resourceID)
	} else {
		err = execIgnore(d, `DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3`, agentID, kind, resourceID)
	}
	if err == nil {
		d.cfgRef().drop("vis:" + strconv.FormatInt(agentID, 10) + ":" + kind)
	}
	return err
}
