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
)

const FindingRetestAgentKey = "retester"

// retestNoteSummaryRunes caps the retest summary copied into verification_note.
const retestNoteSummaryRunes = 200

// truncateRunes returns s trimmed to at most n runes, with an ellipsis when cut.
func truncateRunes(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

var ErrRetestNotRunning = errors.New("this retest has ended or has not started; please start a new retest from the finding details")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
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

// RetestFinishOutcome describes what FinishFindingRetestDetailed committed.
type RetestFinishOutcome struct {
	FindingID          int64
	Mode               string
	FinalStatus        string
	Verdict            string
	PromotedToVerified bool
}

const retestCols = `id, finding_id, conversation_id, status, verdict, COALESCE(mode,'manual'), COALESCE(oracle_result,'{}'::jsonb), notes, summary, evidence, error, created_at, started_at, finished_at`

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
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

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	var title string
	var snapshot []byte
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE a.id IN (
		SELECT elem::bigint
		FROM jsonb_array_elements_text(
			CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END
		) AS elem
		WHERE elem ~ '^[0-9]+$'
	 )), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	// The retest conversation takes the target-gate opt-in of the finding's task.
	// Pins are never copied: a pin belongs to the scope it was approved in.
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,
	COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Retest #%d · %s", findingID, title), findingID))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please retest vulnerability #%d", findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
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

// CreateAutoVerificationRun atomically opens an automated blind verification
// conversation (mode='auto_verify') for findingID without passing worker reasoning/CoT.
func (d *DB) CreateAutoVerificationRun(ctx context.Context, findingID int64, oracleJSON json.RawMessage, notes string) (*FindingRetest, *Conversation, bool, error) {
	if len(oracleJSON) == 0 {
		oracleJSON = json.RawMessage(`{}`)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()

	var title string
	var snapshot []byte
	// Blind snapshot intentionally includes only claim, summary, concrete evidence/PoC,
	// assets (sealed auth preserved), traffic bindings summary, oracle output, and task constraints.
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object(
	 'finding', jsonb_build_object(
	   'id', f.id,
	   'task_id', f.task_id,
	   'vulnclass', f.vulnclass,
	   'name', f.name,
	   'severity', f.severity,
	   'summary', f.summary,
	   'evidence', f.evidence,
	   'counterevidence', COALESCE(f.counterevidence, ''),
	   'confidence_rationale', COALESCE(f.confidence_rationale, ''),
	   'asset_ids', f.asset_ids
	 ),
	 'oracle_result', $2::jsonb,
	 'sibling_findings', COALESCE((SELECT jsonb_agg(jsonb_build_object(
	   'id', sf.id,
	   'vulnclass', sf.vulnclass,
	   'name', sf.name,
	   'severity', sf.severity,
	   'status', sf.status,
	   'verification_status', sf.verification_status
	 ) ORDER BY sf.id DESC) FROM (
	   SELECT id, vulnclass, name, severity, status, verification_status
	   FROM findings
	   WHERE task_id = f.task_id AND id <> f.id AND f.task_id IS NOT NULL
	   ORDER BY id DESC LIMIT 30
	 ) sf), '[]'::jsonb),
	 'traffic_bindings', COALESCE((SELECT jsonb_agg(jsonb_build_object(
	   'role', b.role,
	   'note', b.note,
	   'snapshot_id', b.snapshot_id,
	   'method', s.method,
	   'url', s.url,
	   'status', s.status,
	   'content_type', s.content_type
	 ) ORDER BY b.position, b.id) FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=f.id), '[]'::jsonb),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE a.id IN (
		SELECT elem::bigint
		FROM jsonb_array_elements_text(
			CASE WHEN jsonb_typeof(f.asset_ids)='array' THEN f.asset_ids ELSE '[]'::jsonb END
		) AS elem
		WHERE elem ~ '^[0-9]+$'
	 )), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID, string(oracleJSON)).Scan(&title, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,target_gate) VALUES ($1,$2,
	COALESCE((SELECT t.target_gate FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$3), false)) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("Verify #%d · %s", findingID, title), findingID))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,mode,oracle_result,notes,snapshot) VALUES ($1,$2,'auto_verify',$3::jsonb,$4,$5) RETURNING `+retestCols,
		findingID, c.ID, string(oracleJSON), strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	if _, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Verify candidate vulnerability #%d", findingID), msg); err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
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

// openRetestSnapshotAuth decrypts any sealed assets.auth elements inside a
// retest snapshot so the retester sees clear credentials while the stored
// snapshot stays sealed at rest.
func openRetestSnapshotAuth(raw json.RawMessage) (json.RawMessage, error) {
	if !bytes.Contains(raw, []byte(sealedJSONKey)) {
		return raw, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, nil
	}
	assetsRaw, ok := doc["assets"]
	if !ok || !bytes.Contains(assetsRaw, []byte(sealedJSONKey)) {
		return raw, nil
	}
	var assets []map[string]json.RawMessage
	if err := json.Unmarshal(assetsRaw, &assets); err != nil {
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
		encoded, err := json.Marshal(opened)
		if err != nil {
			return nil, err
		}
		a["auth"] = encoded
		changed = true
	}
	if !changed {
		return raw, nil
	}
	encodedAssets, err := json.Marshal(assets)
	if err != nil {
		return nil, err
	}
	doc["assets"] = encodedAssets
	return json.Marshal(doc)
}

// sealRetestSnapshotAuth seals any unsealed assets[].auth entries inside a
// finding_retests.snapshot under colAssetAuth and verifies already-sealed
// entries open under the key (never double-sealing). When box is nil, it uses
// the active secret box.
func sealRetestSnapshotAuth(raw json.RawMessage, box *secretBox) (json.RawMessage, bool, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return raw, false, nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, false, nil
	}
	assetsRaw, ok := doc["assets"]
	if !ok {
		return raw, false, nil
	}
	trimmedAssets := bytes.TrimSpace(assetsRaw)
	if len(trimmedAssets) == 0 || bytes.Equal(trimmedAssets, []byte("null")) {
		return raw, false, nil
	}
	var assets []map[string]json.RawMessage
	if err := json.Unmarshal(trimmedAssets, &assets); err != nil || len(assets) == 0 {
		return raw, false, nil
	}
	b := box
	changed := false
	for _, a := range assets {
		authRaw, ok := a["auth"]
		if !ok {
			continue
		}
		trimmedAuth := bytes.TrimSpace(authRaw)
		if len(trimmedAuth) == 0 || bytes.Equal(trimmedAuth, []byte("null")) {
			continue
		}
		var elems []json.RawMessage
		if err := json.Unmarshal(trimmedAuth, &elems); err != nil || len(elems) == 0 {
			continue
		}
		if b == nil {
			b = activeSecretBox.Load()
			if b == nil {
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
			if sealed == s {
				continue
			}
			elems[i] = json.RawMessage(sealed)
			authChanged = true
		}
		if authChanged {
			encodedAuth, err := json.Marshal(elems)
			if err != nil {
				return nil, false, err
			}
			a["auth"] = encodedAuth
			changed = true
		}
	}
	if !changed {
		return raw, false, nil
	}
	encodedAssets, err := json.Marshal(assets)
	if err != nil {
		return nil, false, err
	}
	doc["assets"] = encodedAssets
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing "retesting"
// and every later retest launch is deduped against a run that is not happening,
// with only a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	note := "automated verification failed to start; manual review required"
	if strings.TrimSpace(reason) != "" {
		note = truncateRunes(strings.TrimSpace(reason), retestNoteSummaryRunes)
	}
	_, err = tx.Exec(`
WITH failed AS (
	UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
	WHERE conversation_id=$1 AND status IN ('pending','running')
	RETURNING finding_id
)
UPDATE findings SET verification_status='needs_review', verification_note=$3
WHERE id IN (SELECT finding_id FROM failed) AND verification_status='candidate'`, conversationID, reason, note)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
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

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully fixed.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	_, err := d.FinishFindingRetestDetailed(id, status, reason)
	return err
}

// FinishFindingRetestDetailed seals the retest/verification run and returns the
// transition outcome so callers can trigger reporter and notifications cleanly.
func (d *DB) FinishFindingRetestDetailed(id int64, status, reason string) (RetestFinishOutcome, error) {
	var out RetestFinishOutcome
	if status != "completed" && status != "failed" && status != "stopped" {
		return out, errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var (
		findingID                          int64
		taskID                             sql.NullInt64
		vulnclass, name, severity, summary string
		assetIDs                           []byte
		curStatus, curVerifStatus          string
	)
	err = tx.QueryRow(`SELECT f.id, f.task_id, f.vulnclass, f.name, f.severity, f.summary, f.asset_ids, COALESCE(f.status,'pending'), COALESCE(f.verification_status,'unverified')
		FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(
		&findingID, &taskID, &vulnclass, &name, &severity, &summary, &assetIDs, &curStatus, &curVerifStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil // Finding/retest already deleted.
	}
	if err != nil {
		return out, err
	}
	out.FindingID = findingID
	var finalStatus, verdict, rtSummary, mode string
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save the retest conclusion; please review the conversation and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,summary,COALESCE(mode,'manual')`, id, status, reason).Scan(&finalStatus, &verdict, &rtSummary, &mode)
	if errors.Is(err, sql.ErrNoRows) {
		return RetestFinishOutcome{}, nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return out, err
	}
	out.Mode = mode
	out.FinalStatus = finalStatus
	out.Verdict = verdict
	bumpGraph := false

	if finalStatus == "completed" {
		switch verdict {
		case "reproduced":
			note := fmt.Sprintf("retest #%d: %s - %s", id, verdict, truncateRunes(rtSummary, retestNoteSummaryRunes))
			q := `UPDATE findings SET verification_status='verified', verification_note=$2
				WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed','blocked','needs_review')`
			if mode == "auto_verify" {
				q = `UPDATE findings SET verification_status='verified', poe_level=GREATEST(poe_level, 3), verification_note=$2
					WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed','blocked','needs_review')`
			}
			res, uErr := tx.Exec(q, findingID, note)
			if uErr != nil {
				return out, uErr
			}
			if n, _ := res.RowsAffected(); n > 0 {
				if curVerifStatus == VerificationCandidate {
					recordFindingCreatedNotificationTx(context.Background(), tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
				}
				if mode == "auto_verify" || curVerifStatus == VerificationCandidate {
					out.PromotedToVerified = true
				}
			}
		case "fixed":
			note := fmt.Sprintf("retest #%d: %s - %s", id, verdict, truncateRunes(rtSummary, retestNoteSummaryRunes))
			if _, err := tx.Exec(`UPDATE findings SET verification_status='verified', verification_note=$2
				WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed','blocked','needs_review')`, findingID, note); err != nil {
				return out, err
			}
			if _, _, changed, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
				return out, err
			} else if changed {
				bumpGraph = true
			}
		case "false_positive":
			note := fmt.Sprintf("verify #%d: false_positive - %s", id, truncateRunes(rtSummary, retestNoteSummaryRunes))
			q := `UPDATE findings SET verification_status='false_positive', verification_note=$2 WHERE id=$1`
			if mode == "auto_verify" {
				q += ` AND verification_status IN ('candidate','unverified','not_assessed','blocked','needs_review')`
			}
			res, uErr := tx.Exec(q, findingID, note)
			if uErr != nil {
				return out, uErr
			}
			if n, _ := res.RowsAffected(); n > 0 && (curStatus == FindingPending || curStatus == FindingInProgress) {
				if _, _, changed, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFalsePositive); err != nil {
					return out, err
				} else if changed {
					bumpGraph = true
				}
			}
		case "duplicate":
			note := fmt.Sprintf("verify #%d: duplicate - %s", id, truncateRunes(rtSummary, retestNoteSummaryRunes))
			q := `UPDATE findings SET verification_status='false_positive', verification_note=$2, report_state=CASE WHEN report_state='none' THEN 'duplicate' ELSE report_state END WHERE id=$1`
			if mode == "auto_verify" {
				q += ` AND verification_status IN ('candidate','unverified','not_assessed','blocked','needs_review')`
			}
			res, uErr := tx.Exec(q, findingID, note)
			if uErr != nil {
				return out, uErr
			}
			if n, _ := res.RowsAffected(); n > 0 && (curStatus == FindingPending || curStatus == FindingInProgress) {
				if _, _, changed, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingDuplicate); err != nil {
					return out, err
				} else if changed {
					bumpGraph = true
				}
			}
		case "needs_review":
			note := fmt.Sprintf("verify #%d: needs_review - %s", id, truncateRunes(rtSummary, retestNoteSummaryRunes))
			if _, err := tx.Exec(`UPDATE findings SET verification_status='needs_review', verification_note=$2
				WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed')`, findingID, note); err != nil {
				return out, err
			}
		case "inconclusive":
			if mode == "auto_verify" || curVerifStatus == VerificationCandidate {
				note := fmt.Sprintf("verify #%d: needs_review - %s", id, truncateRunes(rtSummary, retestNoteSummaryRunes))
				if _, err := tx.Exec(`UPDATE findings SET verification_status='needs_review', verification_note=$2
					WHERE id=$1 AND verification_status IN ('candidate','unverified','not_assessed')`, findingID, note); err != nil {
					return out, err
				}
			}
		}
	} else if mode == "auto_verify" || curVerifStatus == VerificationCandidate {
		// Interrupted or failed verification must not leave a finding stuck in candidate.
		note := "automated verification did not complete; manual review required"
		if reason != "" {
			note = truncateRunes(reason, retestNoteSummaryRunes)
		}
		_, _ = tx.Exec(`UPDATE findings SET verification_status='needs_review', verification_note=$2
			WHERE id=$1 AND verification_status='candidate'`, findingID, note)
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	if bumpGraph {
		d.BumpGraphVersion()
	}
	return out, nil
}

func (d *DB) RecoverFindingRetests() error {
	if _, err := d.Exec(`
WITH stopped AS (
	UPDATE finding_retests
	   SET status='stopped',
	       error='Server restarted; the retest was interrupted, please start it again',
	       finished_at=now()
	 WHERE status IN ('pending','running')
	RETURNING finding_id, COALESCE(mode,'manual') AS mode
)
UPDATE findings f
   SET verification_status='needs_review',
       verification_note='server restarted during automated verification; manual review required'
  FROM stopped s
 WHERE f.id=s.finding_id AND s.mode='auto_verify' AND f.verification_status='candidate'`); err != nil {
		return err
	}
	// Release any orphaned candidate findings whose in-memory oracle goroutine was
	// interrupted by a server restart before creating a finding_retests row.
	_, err := d.Exec(`
UPDATE findings f
   SET verification_status='needs_review',
       verification_note='server restarted before automated verification completed; re-run verification or review manually'
 WHERE f.verification_status='candidate'
   AND f.created_at < now() - interval '60 seconds'
   AND NOT EXISTS (
       SELECT 1 FROM finding_retests r
        WHERE r.finding_id = f.id AND r.status IN ('pending','running')
   )`)
	return err
}
