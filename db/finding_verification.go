package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Autumn-27/artex/notify"
)

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationCandidate     = "candidate"
	VerificationNeedsReview   = "needs_review"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationCandidate, VerificationNeedsReview,
		VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

func recordFindingCreatedNotificationTx(ctx context.Context, tx *sql.Tx, findingID int64, taskID sql.NullInt64, vulnclass, name, severity, summary string, assetIDs []byte) {
	var assets []int64
	_ = json.Unmarshal(assetIDs, &assets)
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, findingID, notify.Snapshot{
		Kind:      notify.EventFindingCreated,
		FindingID: findingID,
		TaskID:    taskID.Int64,
		VulnClass: vulnclass,
		Name:      name,
		Severity:  severity,
		Summary:   summary,
		AssetIDs:  assets,
	})
}

// ApplyFindingVerificationDecision atomically updates verification_status, poe_level,
// verification_note, and oracle_result under FOR UPDATE. When transitioning out of
// candidate into verified, it emits EventFindingCreated in the same transaction.
func (d *DB) ApplyFindingVerificationDecision(ctx context.Context, findingID int64, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string) (promotedToVerified bool, err error) {
	return d.applyFindingVerificationDecision(ctx, findingID, verifStatus, poe, note, oracleJSON, findingStatusOverride, true)
}

// ApplyFindingVerificationDecisionForce applies an explicit operator-initiated
// oracle re-run or manual verification override regardless of current
// verification_status, preserving existing oracle_result when oracleJSON is empty.
func (d *DB) ApplyFindingVerificationDecisionForce(ctx context.Context, findingID int64, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string) (promotedToVerified bool, err error) {
	return d.applyFindingVerificationDecision(ctx, findingID, verifStatus, poe, note, oracleJSON, findingStatusOverride, false)
}

func (d *DB) applyFindingVerificationDecision(ctx context.Context, findingID int64, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string, requireCandidate bool) (promotedToVerified bool, err error) {
	if !ValidVerificationStatus(verifStatus) {
		return false, fmt.Errorf("invalid verification status %q", verifStatus)
	}
	if poe < 0 || poe > 4 {
		return false, fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var (
		taskID, nodeID                     sql.NullInt64
		vulnclass, name, severity, summary string
		assetIDs                           []byte
		curStatus, curVerifStatus          string
		curPoE                             int
	)
	err = tx.QueryRowContext(ctx, `
SELECT task_id, node_id, vulnclass, name, severity, summary, asset_ids, COALESCE(status,'pending'), COALESCE(verification_status,'unverified'), COALESCE(poe_level,0)
  FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(
		&taskID, &nodeID, &vulnclass, &name, &severity, &summary, &assetIDs, &curStatus, &curVerifStatus, &curPoE)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrFindingNotFound
	}
	if err != nil {
		return false, err
	}
	// Automated verification decisions only transition findings still in candidate
	// quarantine; never overwrite an operator's manual verification or triage.
	if requireCandidate && curVerifStatus != VerificationCandidate {
		return false, nil
	}

	nextPoE := poe
	if requireCandidate && verifStatus == VerificationVerified && curPoE > nextPoE {
		nextPoE = curPoE
	}
	if len(oracleJSON) > 0 {
		if _, err := tx.ExecContext(ctx, `
UPDATE findings
   SET verification_status = $2,
       poe_level = $3,
       verification_note = $4,
       oracle_result = $5::jsonb
 WHERE id = $1`, findingID, verifStatus, nextPoE, note, string(oracleJSON)); err != nil {
			return false, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `
UPDATE findings
   SET verification_status = $2,
       poe_level = $3,
       verification_note = $4
 WHERE id = $1`, findingID, verifStatus, nextPoE, note); err != nil {
			return false, err
		}
	}

	statusChanged := false
	if findingStatusOverride != "" && (curStatus == FindingPending || curStatus == FindingInProgress || !requireCandidate) {
		if ValidFindingStatus(findingStatusOverride) {
			if _, _, changed, _, err := SetFindingStatusTx(ctx, tx, findingID, findingStatusOverride); err != nil {
				return false, err
			} else if changed {
				statusChanged = true
			}
			if findingStatusOverride == FindingDuplicate {
				if _, err := tx.ExecContext(ctx, `UPDATE findings SET report_state=$2 WHERE id=$1 AND report_state=$3`, findingID, FindingReportDuplicate, FindingReportNone); err != nil {
					return false, err
				}
			}
		}
	}

	if verifStatus == VerificationVerified && curVerifStatus != VerificationVerified {
		if curVerifStatus == VerificationCandidate {
			recordFindingCreatedNotificationTx(ctx, tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
		}
		promotedToVerified = true
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if statusChanged {
		d.BumpGraphVersion()
	}
	return promotedToVerified, nil
}
