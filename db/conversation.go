package db

import (
	"database/sql"
	"time"
)

// ConvTokenSummary is one conversation's summed result-row token usage.
type ConvTokenSummary struct {
	LLMProfileID     *int64 `json:"llm_profile_id"`
	CreatedAt        string `json:"created_at"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

// ConversationTokenSummaries returns one row per conversation with summed result-row usage.
func (d *DB) ConversationTokenSummaries() ([]ConvTokenSummary, error) {
	out, err := querySlice(d, func(r rowScanner) (ConvTokenSummary, error) {
		var s ConvTokenSummary
		var pid sql.NullInt64
		err := r.Scan(&pid, &s.CreatedAt, &s.InputTokens, &s.OutputTokens, &s.CacheReadTokens, &s.CacheWriteTokens)
		s.LLMProfileID = nullPtrInt64(pid)
		return s, err
	}, `
SELECT c.llm_profile_id, c.created_at::text,
       COALESCE(sum(ca.input_tokens),0), COALESCE(sum(ca.output_tokens),0),
       COALESCE(sum(ca.cache_read_tokens),0), COALESCE(sum(ca.cache_write_tokens),0)
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`)
	return nonNil(out), err
}

// Conversation is one chat thread bound to an agent key.
type Conversation struct {
	ID           int64      `json:"id"`
	AgentKey     string     `json:"agent_key"`
	Title        string     `json:"title"`
	LLMProfileID *int64     `json:"llm_profile_id,omitempty"`
	Pinned       bool       `json:"pinned"`
	PinnedAt     *time.Time `json:"pinned_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	TargetGate   bool       `json:"target_gate"`
}

// ConversationPatch updates only the fields whose pointers are non-nil.
type ConversationPatch struct {
	Title      *string
	Pinned     *bool
	TargetGate *bool
}

const (
	convCols         = `id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at, target_gate`
	convActivityCols = `id, COALESCE(worker,''), COALESCE(kind,''), COALESCE(tool,''), COALESCE(tool_use_id,''), is_error, COALESCE(summary,''), created_at, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`
)

func scanConv(row rowScanner) (Conversation, error) {
	var c Conversation
	var pinnedAt sql.NullTime
	err := row.Scan(&c.ID, &c.AgentKey, &c.Title, &c.LLMProfileID, &pinnedAt, &c.CreatedAt, &c.UpdatedAt, &c.TargetGate)
	if pinnedAt.Valid {
		c.Pinned, c.PinnedAt = true, &pinnedAt.Time
	}
	return c, err
}

func scanConvPtr(row rowScanner) (*Conversation, error) {
	c, err := scanConv(row)
	return &c, err
}

func scanConvActivity(r rowScanner) (Activity, error) {
	var a Activity
	return a, r.Scan(&a.ID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt,
		&a.InputTokens, &a.OutputTokens, &a.CacheReadTokens, &a.CacheWriteTokens)
}

// CreateConversation opens a new chat thread for agentKey with an initial title.
func (d *DB) CreateConversation(agentKey, title string, llmProfileID *int64) (*Conversation, error) {
	return d.CreateConversationGated(agentKey, title, llmProfileID, false)
}

// CreateConversationGated is CreateConversation with target-gate opt-in set at creation.
func (d *DB) CreateConversationGated(agentKey, title string, llmProfileID *int64, targetGate bool) (*Conversation, error) {
	var c Conversation
	err := withTx(d, func(tx *sql.Tx) error {
		// Child-row -> profile-row lock order matches DeleteProfile.
		var err error
		c, err = scanConv(tx.QueryRow(`
INSERT INTO conversations(agent_key, title, llm_profile_id, target_gate) VALUES ($1, $2, NULL, $3)
RETURNING `+convCols, agentKey, title, targetGate))
		if err != nil {
			return err
		}
		if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
			return err
		}
		if llmProfileID != nil {
			c, err = scanConv(tx.QueryRow(`UPDATE conversations SET llm_profile_id=$2 WHERE id=$1 RETURNING `+convCols, c.ID, llmProfileID))
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// UpdateConversationProfile sets (or clears) the LLM profile override for a conversation.
func (d *DB) UpdateConversationProfile(id int64, llmProfileID *int64) error {
	return withTx(d, func(tx *sql.Tx) error {
		var lockedID int64
		if err := tx.QueryRow(`SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, id).Scan(&lockedID); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return err
		}
		if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, id, llmProfileID)
	})
}

// ListConversations returns all threads, pinned then most-recently-updated first.
func (d *DB) ListConversations() ([]*Conversation, error) {
	out, err := querySlice(d, scanConvPtr, `SELECT `+convCols+` FROM conversations
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC`)
	return nonNil(out), err
}

// GetConversation returns one thread (nil, nil if absent).
func (d *DB) GetConversation(id int64) (*Conversation, error) {
	return queryOne(d, scanConv, `SELECT `+convCols+` FROM conversations WHERE id=$1`, id)
}

// UpdateConversation applies a partial title/pin/target-gate mutation and returns the updated row.
func (d *DB) UpdateConversation(id int64, patch ConversationPatch) (*Conversation, error) {
	return queryOne(d, scanConv, `UPDATE conversations SET
	title = CASE WHEN $2::boolean THEN $3 ELSE title END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END,
	target_gate = CASE WHEN $5::boolean THEN $6 ELSE target_gate END
WHERE id=$1 RETURNING `+convCols, id, patch.Title != nil, patch.Title, patch.Pinned, patch.TargetGate != nil, patch.TargetGate)
}

// RenameConversation sets a thread's title.
func (d *DB) RenameConversation(id int64, title string) error {
	_, err := d.UpdateConversation(id, ConversationPatch{Title: &title})
	return err
}

// TouchConversation bumps updated_at so the thread floats to the top.
func (d *DB) TouchConversation(id int64) error {
	return execIgnore(d, `UPDATE conversations SET updated_at=now() WHERE id=$1`, id)
}

// DeleteConversation removes a thread and revokes its target pins in one transaction.
func (d *DB) DeleteConversation(id int64) error {
	return withTx(d, func(tx *sql.Tx) error {
		// Lock order: conversations (cascading intercept_pending) -> target_pins.
		if err := execIgnore(tx, `DELETE FROM conversations WHERE id=$1`, id); err != nil {
			return err
		}
		if err := execIgnore(tx, `DELETE FROM pending_chat_turns WHERE conv_id=$1`, id); err != nil {
			return err
		}
		return revokeConversationPins(tx, []int64{id})
	})
}

// DeleteConversations removes existing threads and revokes their target pins.
func (d *DB) DeleteConversations(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return []int64{}, nil
	}
	var deleted []int64
	err := withTx(d, func(tx *sql.Tx) error {
		var err error
		deleted, err = queryScalars[int64](tx, `DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id`, ids)
		if err != nil {
			return err
		}
		if err := execIgnore(tx, `DELETE FROM pending_chat_turns WHERE conv_id=ANY($1::bigint[])`, ids); err != nil {
			return err
		}
		return revokeConversationPins(tx, deleted)
	})
	return nonNil(deleted), err
}

// AppendConvActivity records one step of a conversation and returns its id.
func (d *DB) AppendConvActivity(convID int64, a Activity) (int64, error) {
	return queryScalar[int64](d, `
INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
RETURNING id`, convID, utf8Clean(a.Worker), utf8Clean(a.Kind), utf8Clean(a.Tool), utf8Clean(a.ToolUseID), a.IsError,
		utf8Clean(a.Summary), utf8Clean(a.Detail), a.InputTokens, a.OutputTokens, a.CacheReadTokens, a.CacheWriteTokens)
}

// ConvActivityList returns a conversation's steps after sinceID (exclusive).
func (d *DB) ConvActivityList(convID, sinceID int64, limit int) ([]Activity, int64, error) {
	if limit <= 0 {
		limit = 500
	}
	out, err := querySlice(d, scanConvActivity, `SELECT `+convActivityCols+`
FROM conversation_activities WHERE conversation_id=$1 AND id>$2 ORDER BY id LIMIT $3`, convID, sinceID, limit)
	if err != nil {
		return nil, sinceID, err
	}
	return nonNil(out), activityCursor(out, sinceID), nil
}

// ConvActivityPage returns one newest-first page ending before `before`, reversed to ascending order.
func (d *DB) ConvActivityPage(convID, before int64, limit int) ([]Activity, bool, error) {
	if limit <= 0 {
		limit = 200
	}
	desc, err := querySlice(d, scanConvActivity, `SELECT `+convActivityCols+`
FROM conversation_activities WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
ORDER BY id DESC LIMIT $3`, convID, before, limit+1)
	if err != nil {
		return nil, false, err
	}
	out, hasMore := reverseActivityPage(desc, limit)
	return out, hasMore, nil
}

// ConvActivityDetail lazily returns the full detail blob for one step.
func (d *DB) ConvActivityDetail(convID, id int64) (string, error) {
	var s sql.NullString
	err := d.QueryRow(`SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2`, id, convID).Scan(&s)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return s.String, err
}
