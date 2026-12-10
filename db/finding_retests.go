package db

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

const (
	FindingRetestAgentKey  = "retester"
	retestNoteSummaryRunes = 200
)

func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

var ErrRetestNotRunning = errors.New("this retest has ended or has not started; please start a new retest from the finding details")

type FindingRetest struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Mode           string          `json:"mode"`
	OracleResult   json.RawMessage `json:"oracle_result,omitempty"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
}

type RetestFinishOutcome struct {
	FindingID          int64
	Mode               string
	FinalStatus        string
	Verdict            string
	PromotedToVerified bool
	NeedsConsensus     bool
	ConsensusReason    string
}

// RetestFinishOptions controls selective second-opinion consensus rules.
type RetestFinishOptions struct {
	// RequireCriticalReproducedConsensus enables a 2nd-round consensus run on
	// Round-1 "reproduced" for critical findings when oracle != proven,
	// !requireDiffCtrl, and >=2 distinct model families exist in the pool.
	RequireCriticalReproducedConsensus bool
}

func isRetestBlockedText(parts ...string) bool {
	for _, raw := range parts {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			continue
		}
		if strings.Contains(low, "target_gate") ||
			strings.Contains(low, "target approval") ||
			strings.Contains(low, "target_approval_pending") ||
			strings.Contains(low, "target_rule_blocked") ||
			strings.Contains(low, "target_gate_unavailable") ||
			strings.Contains(low, "out of scope") ||
			strings.Contains(low, "out_of_scope") ||
			strings.Contains(low, "blocked by scope") ||
			strings.Contains(low, "[artex platform control, not target defense]") {
			return true
		}
	}
	return false
}

const retestCols = `id, finding_id, conversation_id, status, verdict, COALESCE(mode,'manual'), COALESCE(oracle_result,'{}'::jsonb), notes, summary, evidence, error, created_at, started_at, finished_at`

type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	out, err := querySliceCtx(ctx, d, func(r rowScanner) (ActiveFindingRetest, error) {
		var item ActiveFindingRetest
		return item, r.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status)
	}, `SELECT id, finding_id, conversation_id, status FROM finding_retests WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	return nonNil(out), err
}

func scanRetest(row rowScanner) (*FindingRetest, error) {
	r := &FindingRetest{}
	var oracleRaw []byte
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Mode, &oracleRaw, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	r.OracleResult = json.RawMessage(oracleRaw)
	return r, err
}

const (
	retestAssetsSQL      = `COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE a.id IN (SELECT elem::bigint FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END) AS elem WHERE elem ~ '^[0-9]+$')), '[]'::jsonb)`
	retestConstraintsSQL = `COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb)`
)

func (d *DB) createFindingRetestRun(ctx context.Context, findingID int64, mode string, oracleJSON json.RawMessage, llmProfileID *int64, notes, titleFmt, actSummaryFmt, snapQuery string, snapArgs ...any) (*FindingRetest, *Conversation, bool, error) {
	var (
		retest  *FindingRetest
		conv    *Conversation
		created bool
	)
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		var title string
		var snapshot []byte
		if err := tx.QueryRowContext(ctx, snapQuery, snapArgs...).Scan(&title, &snapshot); err != nil {
			return err
		}
		existing, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
		if err != nil {
			return err
		}
		if existing != nil {
			retest = existing
			return nil
		}
		if runes := []rune(title); len(runes) > 100 {
			title = string(runes[:100])
		}
		c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,llm_profile_id,target_gate) VALUES ($1,$2,NULL,
			COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING `+convCols,
			FindingRetestAgentKey, fmt.Sprintf(titleFmt, findingID, title), findingID))
		if err != nil {
			return err
		}
		if err := lockLLMProfileForReference(tx, llmProfileID); err != nil {
			return err
		}
		if llmProfileID != nil {
			c, err = scanConv(tx.QueryRowContext(ctx, `UPDATE conversations SET llm_profile_id=$2 WHERE id=$1 RETURNING `+convCols, c.ID, *llmProfileID))
			if err != nil {
				return err
			}
		}
		if mode == "auto_verify" {
			retest, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,mode,oracle_result,notes,snapshot) VALUES ($1,$2,'auto_verify',$3::jsonb,$4,$5) RETURNING `+retestCols,
				findingID, c.ID, string(oracleJSON), strings.TrimSpace(notes), snapshot))
		} else {
			retest, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
				findingID, c.ID, strings.TrimSpace(notes), snapshot))
		}
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
			c.ID, FindingRetestAgentKey, fmt.Sprintf(actSummaryFmt, findingID), retest.InitialMessage()); err != nil {
			return err
		}
		conv, created = &c, true
		return nil
	})
	return retest, conv, created, err
}

// CreateFindingRetest atomically snapshots the finding, creates its conversation, and seeds the first message.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	q := `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
		jsonb_build_object('finding', to_jsonb(f), 'assets', ` + retestAssetsSQL + `, 'constraints', ` + retestConstraintsSQL + `)
		FROM findings f WHERE f.id=$1 FOR UPDATE OF f`
	return d.createFindingRetestRun(ctx, findingID, "manual", nil, nil, notes, "Retest #%d · %s", "Please retest vulnerability #%d", q, findingID)
}

func (r *FindingRetest) InitialMessage() string {
	if r.Mode == "auto_verify" {
		msg := fmt.Sprintf("Automated blind verification for candidate vulnerability #%d. Call get_finding_retest_context to inspect only the claim, reproducer/evidence, bound traffic, oracle result, and scope constraints. Independently test reproduction against the live target and call record_finding_retest_result with verdict reproduced, false_positive, duplicate, or needs_review.", r.FindingID)
		if r.Notes != "" {
			msg += "\n\nVerification context:\n" + r.Notes
		}
		return msg
	}
	msg := fmt.Sprintf("Please retest vulnerability #%d. First call get_finding_retest_context to read the original evidence and constraints associated with this conversation, then perform targeted verification, and finally call record_finding_retest_result to save the conclusion.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	return msg
}

// CreateAutoVerificationRun atomically opens an automated blind verification run without worker CoT.
func (d *DB) CreateAutoVerificationRun(ctx context.Context, findingID int64, oracleJSON json.RawMessage, notes string) (*FindingRetest, *Conversation, bool, error) {
	return d.CreateAutoVerificationRunWithProfile(ctx, findingID, oracleJSON, notes, nil)
}

// CreateAutoVerificationRunWithProfile atomically opens an automated blind verification run
// and optionally pins the conversation's llm_profile_id.
func (d *DB) CreateAutoVerificationRunWithProfile(ctx context.Context, findingID int64, oracleJSON json.RawMessage, notes string, llmProfileID *int64) (*FindingRetest, *Conversation, bool, error) {
	if len(oracleJSON) == 0 {
		oracleJSON = json.RawMessage(`{}`)
	}
	q := `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
		jsonb_build_object(
			'finding', jsonb_build_object('id', f.id, 'task_id', f.task_id, 'vulnclass', f.vulnclass, 'name', f.name, 'severity', f.severity, 'summary', f.summary, 'evidence', f.evidence, 'counterevidence', COALESCE(f.counterevidence, ''), 'confidence_rationale', COALESCE(f.confidence_rationale, ''), 'asset_ids', f.asset_ids),
			'oracle_result', $2::jsonb,
			'sibling_findings', COALESCE((SELECT jsonb_agg(jsonb_build_object('id', sf.id, 'vulnclass', sf.vulnclass, 'name', sf.name, 'severity', sf.severity, 'status', sf.status, 'verification_status', sf.verification_status) ORDER BY sf.id DESC) FROM (SELECT id, vulnclass, name, severity, status, verification_status FROM findings WHERE task_id = f.task_id AND id <> f.id AND f.task_id IS NOT NULL ORDER BY id DESC LIMIT 30) sf), '[]'::jsonb),
			'traffic_bindings', COALESCE((SELECT jsonb_agg(jsonb_build_object('role', b.role, 'note', b.note, 'snapshot_id', b.snapshot_id, 'method', s.method, 'url', s.url, 'status', s.status, 'content_type', s.content_type) ORDER BY b.position, b.id) FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=f.id), '[]'::jsonb),
			'assets', ` + retestAssetsSQL + `, 'constraints', ` + retestConstraintsSQL + `)
		FROM findings f WHERE f.id=$1 FOR UPDATE OF f`
	return d.createFindingRetestRun(ctx, findingID, "auto_verify", oracleJSON, llmProfileID, notes, "Verify #%d · %s", "Verify candidate vulnerability #%d", q, findingID, string(oracleJSON))
}

// SetConversationLLMProfile sets (when profileID > 0) or clears (when profileID <= 0)
// the pinned llm_profile_id on an existing conversation.
func (d *DB) SetConversationLLMProfile(ctx context.Context, convID, profileID int64) error {
	if convID <= 0 {
		return fmt.Errorf("conversation id is required")
	}
	var pid *int64
	if profileID > 0 {
		pid = &profileID
	}
	return withTxCtx(ctx, d, func(tx *sql.Tx) error {
		var lockedID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM conversations WHERE id=$1 FOR UPDATE`, convID).Scan(&lockedID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("conversation %d not found", convID)
			}
			return err
		}
		if err := lockLLMProfileForReference(tx, pid); err != nil {
			return err
		}
		return execIgnore(tx, `UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, convID, pid)
	})
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	out, err := querySlice(d, scanRetest, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	return nonNil(out), err
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	if err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot); err != nil {
		return r, err
	}
	r.Snapshot, err = openRetestSnapshotAuth(r.Snapshot)
	return r, err
}

func openRetestSnapshotAuth(raw json.RawMessage) (json.RawMessage, error) {
	if !bytes.Contains(raw, []byte(sealedJSONKey)) {
		return raw, nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return raw, nil
	}
	assetsRaw, ok := doc["assets"]
	if !ok || !bytes.Contains(assetsRaw, []byte(sealedJSONKey)) {
		return raw, nil
	}
	var assets []map[string]json.RawMessage
	if json.Unmarshal(assetsRaw, &assets) != nil {
		return raw, nil
	}
	changed := false
	for _, a := range assets {
		authRaw, ok := a["auth"]
		if !ok || !bytes.Contains(authRaw, []byte(sealedJSONKey)) {
			continue
		}
		opened, err := openAssetAuthJSON(authRaw)
		if err != nil {
			return nil, err
		}
		if a["auth"], err = json.Marshal(opened); err != nil {
			return nil, err
		}
		changed = true
	}
	if !changed {
		return raw, nil
	}
	var err error
	if doc["assets"], err = json.Marshal(assets); err != nil {
		return nil, err
	}
	return json.Marshal(doc)
}

func sealRetestSnapshotAuth(raw json.RawMessage, box *secretBox) (json.RawMessage, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw, false, nil
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return raw, false, nil
	}
	trimmedAssets := bytes.TrimSpace(doc["assets"])
	if len(trimmedAssets) == 0 || bytes.Equal(trimmedAssets, []byte("null")) {
		return raw, false, nil
	}
	var assets []map[string]json.RawMessage
	if json.Unmarshal(trimmedAssets, &assets) != nil || len(assets) == 0 {
		return raw, false, nil
	}
	b, changed := box, false
	for _, a := range assets {
		trimmedAuth := bytes.TrimSpace(a["auth"])
		if len(trimmedAuth) == 0 || bytes.Equal(trimmedAuth, []byte("null")) {
			continue
		}
		var elems []json.RawMessage
		if json.Unmarshal(trimmedAuth, &elems) != nil || len(elems) == 0 {
			continue
		}
		if b == nil {
			if b = activeSecretBox.Load(); b == nil {
				return nil, false, errNoSecretKey
			}
		}
		authChanged := false
		for i, elem := range elems {
			s := string(elem)
			if isSealed(colAssetAuth, s) {
				if _, err := b.open(colAssetAuth, s); err != nil {
					return nil, false, err
				}
				continue
			}
			sealed, err := b.seal(colAssetAuth, s)
			if err != nil {
				return nil, false, err
			}
			if sealed != s {
				elems[i], authChanged = json.RawMessage(sealed), true
			}
		}
		if authChanged {
			var err error
			if a["auth"], err = json.Marshal(elems); err != nil {
				return nil, false, err
			}
			changed = true
		}
	}
	if !changed {
		return raw, false, nil
	}
	var err error
	if doc["assets"], err = json.Marshal(assets); err != nil {
		return nil, false, err
	}
	out, err := json.Marshal(doc)
	return out, err == nil, err
}

func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	note := "automated verification failed to start; manual review required"
	if s := strings.TrimSpace(reason); s != "" {
		note = truncateRunes(s, retestNoteSummaryRunes)
	}
	return execIgnore(d, `WITH failed AS (
		UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running') RETURNING finding_id
	) UPDATE findings SET verification_status='needs_review', verification_note=$3
	WHERE id IN (SELECT finding_id FROM failed) AND verification_status='candidate'`, conversationID, reason, note)
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	switch verdict {
	case "reproduced", "fixed", "inconclusive", "false_positive", "duplicate", "needs_review":
	default:
		return errors.New("verdict must be reproduced / fixed / inconclusive / false_positive / duplicate / needs_review")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary and evidence must not be empty; when the result cannot be confirmed, describe the actual checks and the blocking reason")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("retest conclusion is too long (summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
		WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	_, err := d.FinishFindingRetestDetailed(id, status, reason)
	return err
}

// FinishFindingRetestDetailed seals the retest/verification run and applies finding transitions.
func (d *DB) FinishFindingRetestDetailed(id int64, status, reason string) (RetestFinishOutcome, error) {
	return d.FinishFindingRetestWithOptions(id, status, reason, RetestFinishOptions{})
}

// FinishFindingRetestWithOptions seals the retest/verification run and applies
// finding transitions using the generalized consensus counter.
func (d *DB) FinishFindingRetestWithOptions(id int64, status, reason string, opts RetestFinishOptions) (RetestFinishOutcome, error) {
	var out RetestFinishOutcome
	if status != "completed" && status != "failed" && status != "stopped" {
		return out, errors.New("invalid terminal retest status")
	}
	bumpGraph := false
	err := withTx(d, func(tx *sql.Tx) error {
		// Lock finding before retest (matches creation and cascading deletion).
		var (
			findingID                                        int64
			taskID                                           sql.NullInt64
			vulnclass, name, severity, summary, curSt, curVf string
			assetIDs                                         []byte
		)
		err := tx.QueryRow(`SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.summary, f.asset_ids, COALESCE(f.status,'pending'), COALESCE(f.verification_status,'unverified')
			FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).
			Scan(&findingID, &taskID, &vulnclass, &name, &severity, &summary, &assetIDs, &curSt, &curVf)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var finalStatus, verdict, rtSummary, mode string
		err = tx.QueryRow(`UPDATE finding_retests SET
			status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
			error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
			finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary,COALESCE(mode,'manual')`, id, status, reason).
			Scan(&finalStatus, &verdict, &rtSummary, &mode)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = RetestFinishOutcome{FindingID: findingID, Mode: mode, FinalStatus: finalStatus, Verdict: verdict}
		const nonTerminalWhere = ` AND verification_status IN ('candidate','unverified','not_assessed','blocked','needs_review')`
		sum := truncateRunes(rtSummary, retestNoteSummaryRunes)
		priorVerdicts := map[string]int{}
		if mode == "auto_verify" {
			if rows, qErr := tx.Query(`SELECT verdict, count(*) FROM finding_retests WHERE finding_id=$1 AND status='completed' AND mode='auto_verify' AND id<>$2 GROUP BY verdict`, findingID, id); qErr == nil {
				for rows.Next() {
					var v string
					var cnt int
					if rows.Scan(&v, &cnt) == nil && v != "" {
						priorVerdicts[v] = cnt
					}
				}
				_ = rows.Close()
			}
		}
		priorFPCount := priorVerdicts["false_positive"]
		priorReproCount := priorVerdicts["reproduced"]
		if finalStatus == "completed" {
			switch verdict {
			case "reproduced":
				if mode == "auto_verify" && priorFPCount >= 1 {
					noteText := fmt.Sprintf("verify consensus diverged (round 1 false_positive vs round 2 reproduced): %s", sum)
					if err := execIgnore(tx, `UPDATE findings SET verification_status='needs_review', verification_note=$2 WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed')`, findingID, noteText); err != nil {
						return err
					}
					return nil
				}
				isCrit := strings.EqualFold(severity, SeverityCritical)
				if mode == "auto_verify" && isCrit && curVf == VerificationCandidate && opts.RequireCriticalReproducedConsensus && priorReproCount == 0 && priorFPCount == 0 {
					out.NeedsConsensus = true
					out.ConsensusReason = "critical_reproduced"
					return nil
				}
				set := `verification_status='verified', verification_note=$2`
				if mode == "auto_verify" {
					set = `verification_status='verified', poe_level=GREATEST(poe_level, 3), verification_note=$2`
				}
				noteText := fmt.Sprintf("retest #%d: %s - %s", id, verdict, sum)
				if mode == "auto_verify" && priorReproCount >= 1 {
					noteText = fmt.Sprintf("verify consensus (2/2 reproduced): %s", sum)
				}
				n, err := execAffected(tx, `UPDATE findings SET `+set+` WHERE id=$1`+nonTerminalWhere, findingID, noteText)
				if err != nil {
					return err
				}
				if n > 0 {
					if curVf == VerificationCandidate {
						recordFindingCreatedNotificationTx(context.Background(), tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
					} else if curVf == VerificationNeedsReview {
						var exists bool
						if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM notification_events WHERE kind=$1 AND finding_id=$2)`, notify.EventFindingCreated, findingID).Scan(&exists); err == nil && !exists {
							recordFindingCreatedNotificationTx(context.Background(), tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
						}
					}
					if mode == "auto_verify" || curVf == VerificationCandidate {
						out.PromotedToVerified = true
					}
				}
			case "fixed":
				if err := execIgnore(tx, `UPDATE findings SET verification_status='verified', verification_note=$2 WHERE id=$1`+nonTerminalWhere, findingID, fmt.Sprintf("retest #%d: %s - %s", id, verdict, sum)); err != nil {
					return err
				}
				if _, _, changed, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
					return err
				} else if changed {
					bumpGraph = true
				}
			case "false_positive", "duplicate":
				if verdict == "false_positive" && mode == "auto_verify" && priorReproCount >= 1 {
					noteText := fmt.Sprintf("verify consensus diverged (round 1 reproduced vs round 2 false_positive): %s", sum)
					if err := execIgnore(tx, `UPDATE findings SET verification_status='needs_review', verification_note=$2 WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed')`, findingID, noteText); err != nil {
						return err
					}
					return nil
				}
				isHighCrit := strings.EqualFold(severity, SeverityHigh) || strings.EqualFold(severity, SeverityCritical)
				if verdict == "false_positive" && mode == "auto_verify" && isHighCrit && curVf == VerificationCandidate && priorFPCount == 0 {
					out.NeedsConsensus = true
					out.ConsensusReason = "high_crit_false_positive"
					return nil
				}
				extra, targetStatus := "", FindingFalsePositive
				if verdict == "duplicate" {
					extra, targetStatus = `, report_state=CASE WHEN report_state='none' THEN 'duplicate' ELSE report_state END`, FindingDuplicate
				}
				noteText := fmt.Sprintf("verify #%d: %s - %s", id, verdict, sum)
				if verdict == "false_positive" && mode == "auto_verify" && priorFPCount >= 1 {
					noteText = fmt.Sprintf("verify consensus (2/2 false_positive): %s", sum)
				}
				q := `UPDATE findings SET verification_status='false_positive', verification_note=$2` + extra + ` WHERE id=$1`
				if mode == "auto_verify" {
					q += nonTerminalWhere
				}
				n, err := execAffected(tx, q, findingID, noteText)
				if err != nil {
					return err
				}
				if n > 0 && (curSt == FindingPending || curSt == FindingInProgress) {
					if _, _, changed, _, err := SetFindingStatusTx(context.Background(), tx, findingID, targetStatus); err != nil {
						return err
					} else if changed {
						bumpGraph = true
					}
				}
			case "needs_review", "inconclusive":
				if verdict == "needs_review" || mode == "auto_verify" || curVf == VerificationCandidate {
					targetVerif := VerificationNeedsReview
					noteText := fmt.Sprintf("verify #%d: needs_review - %s", id, sum)
					if mode == "auto_verify" && isRetestBlockedText(rtSummary, reason) {
						targetVerif = VerificationBlocked
						noteText = fmt.Sprintf("verify #%d: blocked - %s", id, sum)
					} else if mode == "auto_verify" && priorFPCount >= 1 {
						noteText = fmt.Sprintf("verify consensus diverged (round 1 false_positive vs round 2 %s): %s", verdict, sum)
					} else if mode == "auto_verify" && priorReproCount >= 1 {
						noteText = fmt.Sprintf("verify consensus diverged (round 1 reproduced vs round 2 %s): %s", verdict, sum)
					}
					if err := execIgnore(tx, `UPDATE findings SET verification_status=$2, verification_note=$3 WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed')`, findingID, targetVerif, noteText); err != nil {
						return err
					}
				}
			}
		} else if mode == "auto_verify" || curVf == VerificationCandidate {
			targetVerif := VerificationNeedsReview
			note := "automated verification did not complete; manual review required"
			if reason != "" {
				note = truncateRunes(reason, retestNoteSummaryRunes)
			}
			if isRetestBlockedText(reason) {
				targetVerif = VerificationBlocked
			} else if priorFPCount >= 1 || priorReproCount >= 1 {
				note = "verify consensus round did not complete; manual review required"
			}
			_, _ = tx.Exec(`UPDATE findings SET verification_status=$2, verification_note=$3 WHERE id=$1 AND verification_status='candidate'`, findingID, targetVerif, note)
		}
		_, _ = tx.Exec(`UPDATE kb_outcomes ko SET verification_status = f.verification_status FROM findings f WHERE ko.finding_id = f.id AND f.id = $1`, findingID)
		return nil
	})
	if err != nil {
		return out, err
	}
	if bumpGraph {
		d.BumpGraphVersion()
	}
	return out, nil
}

func (d *DB) RecoverFindingRetests() error {
	if err := execIgnore(d, `WITH stopped AS (
		UPDATE finding_retests SET status='stopped', error='Server restarted; the retest was interrupted, please start it again', finished_at=now()
		WHERE status IN ('pending','running') RETURNING finding_id, COALESCE(mode,'manual') AS mode
	) UPDATE findings f SET verification_status='needs_review', verification_note='server restarted during automated verification; manual review required'
	FROM stopped s WHERE f.id=s.finding_id AND s.mode='auto_verify' AND f.verification_status='candidate'`); err != nil {
		return err
	}
	return execIgnore(d, `UPDATE findings f SET verification_status='needs_review',
		verification_note='server restarted before automated verification completed; re-run verification or review manually'
		WHERE f.verification_status='candidate'
		  AND NOT EXISTS (SELECT 1 FROM finding_retests r WHERE r.finding_id = f.id AND r.status IN ('pending','running'))`)
}
