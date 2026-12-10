package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"time"
)

// TargetScopeRef binds a target pin or approval request to exactly one task or conversation.
type TargetScopeRef struct {
	TaskID         int64
	ConversationID int64
}

func (s TargetScopeRef) check() error {
	if (s.TaskID > 0) == (s.ConversationID > 0) {
		return fmt.Errorf("target scope must name one task or one conversation, got task %d and conversation %d", s.TaskID, s.ConversationID)
	}
	return nil
}

func (s TargetScopeRef) pendingScope() (taskID *string, convID *int64) {
	if s.TaskID > 0 {
		v := strconv.FormatInt(s.TaskID, 10)
		return &v, nil
	}
	return nil, &s.ConversationID
}

func TargetKey(host string, port int) string { return host + ":" + strconv.Itoa(port) }

const (
	TargetPinActive     = "active"
	TargetPinSuperseded = "superseded"
	TargetPinRevoked    = "revoked"

	TargetPinRevokedByOperator         = "operator"
	TargetPinRevokedTaskDeleted        = "task_deleted"
	TargetPinRevokedConversationDelete = "conversation_deleted"
)

type TargetPin struct {
	ID                int64      `json:"id"`
	TaskID            *int64     `json:"task_id"`
	ConversationID    *int64     `json:"conversation_id"`
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	Version           int        `json:"version"`
	PinnedIPs         []string   `json:"pinned_ips"`
	Resolver          string     `json:"resolver"`
	ResolvedAt        time.Time  `json:"resolved_at"`
	Status            string     `json:"status"`
	InterceptID       *int64     `json:"intercept_id"`
	DecidedBy         string     `json:"decided_by"`
	DecidedFrom       string     `json:"decided_from"`
	NameOnlyEffective bool       `json:"name_only_effective"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevokedReason     string     `json:"revoked_reason,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

const (
	targetPinCols  = `id, task_id, conversation_id, host, port, version, array_to_json(pinned_ips)::text, resolver, resolved_at, status, intercept_id, decided_by, decided_from, name_only_effective, revoked_at, revoked_reason, created_at`
	targetPinScope = `COALESCE(task_id,0)=$1 AND COALESCE(conversation_id,0)=$2`
)

func scanTargetPin(row rowScanner) (*TargetPin, error) {
	var p TargetPin
	var ips string
	if err := row.Scan(&p.ID, &p.TaskID, &p.ConversationID, &p.Host, &p.Port, &p.Version, &ips, &p.Resolver, &p.ResolvedAt,
		&p.Status, &p.InterceptID, &p.DecidedBy, &p.DecidedFrom, &p.NameOnlyEffective, &p.RevokedAt, &p.RevokedReason, &p.CreatedAt); err != nil {
		return nil, err
	}
	return &p, json.Unmarshal([]byte(ips), &p.PinnedIPs)
}

func (d *DB) ActiveTargetPins(scope TargetScopeRef, host string, port int) ([]*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	out, err := querySlice(d, scanTargetPin, `SELECT `+targetPinCols+` FROM target_pins WHERE `+targetPinScope+` AND host=$3 AND port IN ($4, 0) AND status='active' ORDER BY port DESC`, scope.TaskID, scope.ConversationID, host, port)
	return nonNil(out), err
}

func (d *DB) ListTargetPins(scope TargetScopeRef) ([]*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	out, err := querySlice(d, scanTargetPin, `SELECT `+targetPinCols+` FROM target_pins WHERE `+targetPinScope+` ORDER BY id DESC`, scope.TaskID, scope.ConversationID)
	return nonNil(out), err
}

func (d *DB) RevokeTargetPin(scope TargetScopeRef, pinID int64) (*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	if err := execIgnore(d, `UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$4 WHERE `+targetPinScope+` AND id=$3 AND status='active'`, scope.TaskID, scope.ConversationID, pinID, TargetPinRevokedByOperator); err != nil {
		return nil, err
	}
	p, err := scanTargetPin(d.QueryRow(`SELECT `+targetPinCols+` FROM target_pins WHERE `+targetPinScope+` AND id=$3`, scope.TaskID, scope.ConversationID, pinID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

func revokeTaskPins(tx *sql.Tx, taskID int64) error {
	return execIgnore(tx, `UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$2 WHERE task_id=$1 AND status='active'`, taskID, TargetPinRevokedTaskDeleted)
}

func revokeConversationPins(tx *sql.Tx, convIDs []int64) error {
	return execIgnore(tx, `UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$2 WHERE conversation_id=ANY($1::bigint[]) AND status='active'`, convIDs, TargetPinRevokedConversationDelete)
}

func settleTaskTargetRequests(tx *sql.Tx, taskID int64) error {
	return execIgnore(tx, `UPDATE intercept_pending SET status='denied', decided_at=NOW(), decided_by='system',
		audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || '{"effective_action":"deny","decision_reason":"task deleted","execution_status":"not_executed"}'::jsonb END
		WHERE COALESCE(task_id,'')=$1 AND status='pending' AND target_key IS NOT NULL`, strconv.FormatInt(taskID, 10))
}

type TargetRequest struct {
	Scope     TargetScopeRef
	Host      string
	Port      int
	RuleID    int64
	AgentName string
	ToolName  string
	ToolInput []byte
	Reason    string
	Audit     *InterceptAudit
}

func (d *DB) FindOrCreateTargetRequest(r TargetRequest) (id int64, created bool, err error) {
	if err := r.Scope.check(); err != nil {
		return 0, false, err
	}
	var ruleID *int64
	if r.RuleID != 0 {
		ruleID = &r.RuleID
	}
	taskID, convID := r.Scope.pendingScope()
	key := utf8Clean(TargetKey(r.Host, r.Port))
	id, err = queryScalar[int64](d, `INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit, target_key)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'target', $8, $9)
		ON CONFLICT (COALESCE(task_id,''), COALESCE(conversation_id,0), target_key) WHERE status = 'pending' AND target_key IS NOT NULL
		DO NOTHING RETURNING id`,
		ruleID, convID, taskID, utf8Clean(r.AgentName), utf8Clean(r.ToolName), cleanInterceptInput(r.ToolInput), utf8Clean(r.Reason), firstAudit([]*InterceptAudit{r.Audit}), key)
	if err == nil {
		return id, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, err
	}
	taskKey := ""
	if taskID != nil {
		taskKey = *taskID
	}
	id, err = queryScalar[int64](d, `SELECT id FROM intercept_pending WHERE COALESCE(task_id,'')=$1 AND COALESCE(conversation_id,0)=$2 AND target_key=$3 AND status='pending'`, taskKey, r.Scope.ConversationID, key)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	return id, false, err
}

func (d *DB) TargetRequestKey(id int64) (string, error) {
	key, err := queryScalar[sql.NullString](d, `SELECT target_key FROM intercept_pending WHERE id=$1`, id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return key.String, err
}

// ResolveTargetRequest settles an open target request atomically, writing a pin when allowed.
func (d *DB) ResolveTargetRequest(id int64, allowed bool, approver, remoteAddr string) (pin *TargetPin, ok bool, err error) {
	err = withTx(d, func(tx *sql.Tx) error {
		var taskID sql.NullString
		var convID sql.NullInt64
		var raw []byte
		err := tx.QueryRow(`SELECT task_id, conversation_id, audit FROM intercept_pending WHERE id=$1 AND status='pending' AND target_key IS NOT NULL FOR UPDATE`, id).Scan(&taskID, &convID, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var audit InterceptAudit
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &audit); err != nil {
				return err
			}
		}
		status, action, reason, execution := "denied", "deny", "user rejected the target; nothing was pinned", "not_executed"
		if allowed {
			if len(audit.Targets) != 1 {
				return fmt.Errorf("target request %d records %d targets, want 1", id, len(audit.Targets))
			}
			scope := TargetScopeRef{ConversationID: convID.Int64}
			if taskID.Valid {
				if scope.TaskID, err = strconv.ParseInt(taskID.String, 10, 64); err != nil {
					return fmt.Errorf("target request %d: task id %q: %w", id, taskID.String, err)
				}
			}
			if pin, err = writeTargetPin(tx, scope, id, &audit.Targets[0], approver, remoteAddr); err != nil {
				return err
			}
			status, action, reason, execution = "allowed", "allow", "user approved the target; the displayed addresses were pinned", "unknown"
			if audit.MergedAsk && audit.Correlation == "exact" {
				execution = "awaiting_result"
			}
		} else if len(audit.Targets) == 1 {
			audit.Targets[0].Outcome = "denied"
		}
		fields := map[string]any{"effective_action": action, "decision_reason": reason, "execution_status": execution, "targets": audit.Targets}
		if approver != "" {
			fields["approver"] = approver
		}
		if remoteAddr != "" {
			fields["approver_addr"] = remoteAddr
		}
		patch, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		if err := execIgnore(tx, `UPDATE intercept_pending SET status=$2, decided_at=NOW(), decided_by='human', audit=COALESCE(audit,'{}'::jsonb) || $3::jsonb WHERE id=$1`, id, status, jsonbClean(patch)); err != nil {
			return err
		}
		ok = true
		return nil
	})
	return
}

var ErrTargetPinEmpty = errors.New("the target request lists no resolved address; an approval never pins an empty address list")

func writeTargetPin(tx *sql.Tx, scope TargetScopeRef, interceptID int64, t *InterceptTarget, approver, remoteAddr string) (*TargetPin, error) {
	if err := scope.check(); err != nil {
		return nil, err
	}
	version, err := queryScalar[int](tx, `SELECT COALESCE(max(version),0)+1 FROM target_pins WHERE `+targetPinScope+` AND host=$3 AND port=$4`, scope.TaskID, scope.ConversationID, t.Host, t.Port)
	if err != nil {
		return nil, err
	}
	ips := map[string]bool{}
	for _, ip := range t.ResolvedIPs {
		if ip != "" {
			ips[ip] = true
		}
	}
	if len(ips) == 0 {
		return nil, ErrTargetPinEmpty
	}
	prev, err := scanTargetPin(tx.QueryRow(`SELECT `+targetPinCols+` FROM target_pins WHERE `+targetPinScope+` AND host=$3 AND port=$4 AND status='active' FOR UPDATE`, scope.TaskID, scope.ConversationID, t.Host, t.Port))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil {
		for _, ip := range prev.PinnedIPs {
			ips[ip] = true
		}
		if err := execIgnore(tx, `UPDATE target_pins SET status='superseded' WHERE id=$1`, prev.ID); err != nil {
			return nil, err
		}
	}
	pinned := make([]string, 0, len(ips))
	for ip := range ips {
		pinned = append(pinned, ip)
	}
	sort.Strings(pinned)
	var taskID, convID *int64
	if scope.TaskID > 0 {
		taskID = &scope.TaskID
	} else {
		convID = &scope.ConversationID
	}
	resolvedAt := t.ResolvedAt
	if resolvedAt.IsZero() {
		resolvedAt = time.Now().UTC()
	}
	pin, err := scanTargetPin(tx.QueryRow(`INSERT INTO target_pins(task_id, conversation_id, host, port, version, pinned_ips, resolver, resolved_at, intercept_id, decided_by, decided_from, name_only_effective)
		VALUES ($1, $2, $3, $4, $5, $6::text[], $7, $8, $9, $10, $11, $12) RETURNING `+targetPinCols,
		taskID, convID, t.Host, t.Port, version, pinned, t.Resolver, resolvedAt, interceptID, approver, remoteAddr, t.NameOnlyEffective))
	if err != nil {
		return nil, err
	}
	t.Outcome, t.PinID, t.PinVersion, t.PinnedIPs = "pinned", pin.ID, pin.Version, pin.PinnedIPs
	return pin, nil
}

type TargetDecision struct {
	Scope     TargetScopeRef
	AgentName string
	ToolName  string
	ToolInput []byte
	Status    string
	Reason    string
	Audit     *InterceptAudit
}

func (d *DB) LogTargetDecision(r TargetDecision) (int64, error) {
	if err := r.Scope.check(); err != nil {
		return 0, err
	}
	taskID, convID := r.Scope.pendingScope()
	return queryScalar[int64](d, `INSERT INTO intercept_pending(conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit, decided_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), 'target', $8, 'system') RETURNING id`,
		convID, taskID, utf8Clean(r.AgentName), utf8Clean(r.ToolName), cleanInterceptInput(r.ToolInput), r.Status, utf8Clean(r.Reason), firstAudit([]*InterceptAudit{r.Audit}))
}

// AutoPinTarget records an audited charter-authorized target approval and writes
// the corresponding active pin atomically (used in unattended mode for targets
// explicitly covered by the task's EngagementCharter).
func (d *DB) AutoPinTarget(scope TargetScopeRef, t *InterceptTarget, reason string) (*TargetPin, error) {
	if t == nil {
		return nil, ErrTargetPinEmpty
	}
	if err := scope.check(); err != nil {
		return nil, err
	}
	var pin *TargetPin
	err := withTx(d, func(tx *sql.Tx) error {
		taskID, convID := scope.pendingScope()
		audit := &InterceptAudit{
			EffectiveAction: "allow",
			DecisionReason:  utf8Clean(reason),
			ExecutionStatus: "unknown",
			Targets:         []InterceptTarget{*t},
		}
		auditID, err := queryScalar[int64](tx, `INSERT INTO intercept_pending(conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit, decided_by)
			VALUES ($1, $2, 'charter', 'target_gate', '{}', 'allowed', $3, NOW(), 'target', $4, 'charter') RETURNING id`,
			convID, taskID, utf8Clean(reason), firstAudit([]*InterceptAudit{audit}))
		if err != nil {
			return err
		}
		pin, err = writeTargetPin(tx, scope, auditID, t, "charter", "unattended")
		return err
	})
	return pin, err
}

const SettingTargetExemptHosts = "target_gate_exempt_hosts"

type TargetExemption struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	Note string `json:"note,omitempty"`
}

func (d *DB) TargetExemptions() (list []TargetExemption, raw string, err error) {
	raw, ok, err := d.GetSetting(SettingTargetExemptHosts)
	if err != nil || !ok {
		return nil, "", err
	}
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, raw, fmt.Errorf("stored target-gate exemption list: %w", err)
	}
	return list, raw, nil
}

func (d *DB) ReplaceTargetExemptions(list []TargetExemption, changedBy, digest string) error {
	if list == nil {
		list = []TargetExemption{}
	}
	after, err := json.Marshal(list)
	if err != nil {
		return err
	}
	err = withTx(d, func(tx *sql.Tx) error {
		var before *string
		if stored, err := queryScalar[string](tx, `SELECT value FROM settings WHERE key=$1 FOR UPDATE`, SettingTargetExemptHosts); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		} else if err == nil && json.Valid([]byte(stored)) {
			before = &stored
		}
		if err := execIgnore(tx, `INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, SettingTargetExemptHosts, string(after)); err != nil {
			return err
		}
		return execIgnore(tx, `INSERT INTO target_gate_exemption_log(changed_by, before, after, digest) VALUES ($1, $2::jsonb, $3::jsonb, $4)`, changedBy, before, string(after), digest)
	})
	if err == nil {
		d.cfgRef().drop("set:" + SettingTargetExemptHosts)
	}
	return err
}

type TargetExemptionChange struct {
	ID        int64           `json:"id"`
	ChangedAt time.Time       `json:"changed_at"`
	ChangedBy string          `json:"changed_by"`
	Before    json.RawMessage `json:"before"`
	After     json.RawMessage `json:"after"`
	Digest    string          `json:"digest"`
}

func (d *DB) ListTargetExemptionLog(limit int) ([]TargetExemptionChange, error) {
	out, err := querySlice(d, func(r rowScanner) (TargetExemptionChange, error) {
		var c TargetExemptionChange
		var before, after []byte
		err := r.Scan(&c.ID, &c.ChangedAt, &c.ChangedBy, &before, &after, &c.Digest)
		c.Before, c.After = before, after
		return c, err
	}, `SELECT id, changed_at, changed_by, before, after, digest FROM target_gate_exemption_log ORDER BY id DESC LIMIT $1`, limit)
	return nonNil(out), err
}

func (d *DB) seedTargetGateExemptions() error {
	if v, _, _ := d.GetSetting("target_gate_exempt_seed_v1"); v == "done" {
		return nil
	}
	raw, err := json.Marshal([]TargetExemption{
		{Host: "pypi.org", Port: 443, Note: "[built-in] Python package index"},
		{Host: "files.pythonhosted.org", Port: 443, Note: "[built-in] Python package files"},
		{Host: "registry.npmjs.org", Port: 443, Note: "[built-in] npm registry"},
		{Host: "deb.debian.org", Port: 80, Note: "[built-in] Debian packages"},
		{Host: "deb.debian.org", Port: 443, Note: "[built-in] Debian packages"},
	})
	if err != nil {
		return err
	}
	if _, err := d.InsertSettingIfAbsent(SettingTargetExemptHosts, string(raw)); err != nil {
		return err
	}
	return d.SetSetting("target_gate_exempt_seed_v1", "done")
}
