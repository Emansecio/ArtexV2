package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/notify"
)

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
		VerificationUnverified, VerificationBlocked, VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// SetFindingVerification records verification state, POE level, and note on a finding.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	n, err := execAffected(d, `UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1 AND COALESCE(verification_status,'unverified') <> 'false_positive'`,
		findingID, status, poe, note)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// RecordReportVerification transitions a finding's verification state during
// report updates under FOR UPDATE without requiring an open triage status:
//   - false_positive is terminal (no-op)
//   - verified stays verified with poe = max(cur, poe) and preserves non-empty notes
//   - candidate cannot be downgraded to non-verified states
//   - promotion from candidate/needs_review to verified emits EventFindingCreated once
func (d *DB) RecordReportVerification(ctx context.Context, findingID int64, status string, poe int, note string) (effectiveStatus string, err error) {
	if !ValidVerificationStatus(status) {
		return "", fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return "", fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	promoted := false
	err = withTxCtx(ctx, d, func(tx *sql.Tx) error {
		var taskID sql.NullInt64
		var vulnclass, name, severity, summary, curVerif, curNote string
		var assetIDs []byte
		var curPoE int
		scanErr := tx.QueryRowContext(ctx, `
SELECT task_id, vulnclass, name, severity, summary, asset_ids,
       COALESCE(verification_status,'unverified'), COALESCE(poe_level,0), COALESCE(verification_note,'')
  FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(
			&taskID, &vulnclass, &name, &severity, &summary, &assetIDs, &curVerif, &curPoE, &curNote)
		if errors.Is(scanErr, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		if scanErr != nil {
			return scanErr
		}
		switch curVerif {
		case VerificationFalsePositive:
			effectiveStatus = VerificationFalsePositive
			return nil
		case VerificationVerified:
			effectiveStatus = VerificationVerified
			nextPoE := max(curPoE, poe)
			nextNote := note
			if strings.TrimSpace(curNote) != "" {
				nextNote = curNote
			}
			_, err := tx.ExecContext(ctx, `UPDATE findings SET poe_level=$2, verification_note=$3 WHERE id=$1`, findingID, nextPoE, nextNote)
			return err
		case VerificationCandidate:
			if status != VerificationVerified {
				effectiveStatus = VerificationCandidate
				return nil
			}
		}
		nextPoE := poe
		if status == VerificationVerified && curPoE > nextPoE {
			nextPoE = curPoE
		}
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
			findingID, status, nextPoE, note); err != nil {
			return err
		}
		effectiveStatus = status
		if status == VerificationVerified && curVerif != VerificationVerified {
			if curVerif == VerificationCandidate {
				recordFindingCreatedNotificationTx(ctx, tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
			} else if curVerif == VerificationNeedsReview {
				var exists bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_events WHERE kind=$1 AND finding_id=$2)`, notify.EventFindingCreated, findingID).Scan(&exists); err == nil && !exists {
					recordFindingCreatedNotificationTx(ctx, tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
				}
			}
			promoted = true
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if promoted {
		d.BumpGraphVersion()
	}
	return effectiveStatus, nil
}

func recordFindingCreatedNotificationTx(ctx context.Context, tx *sql.Tx, findingID int64, taskID sql.NullInt64, vulnclass, name, severity, summary string, assetIDs []byte) {
	var assets []int64
	_ = json.Unmarshal(assetIDs, &assets)
	RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, findingID, notify.Snapshot{
		Kind: notify.EventFindingCreated, FindingID: findingID, TaskID: taskID.Int64,
		VulnClass: vulnclass, Name: name, Severity: severity, Summary: summary, AssetIDs: assets,
	})
}

// ApplyFindingVerificationDecision transitions a candidate finding under FOR UPDATE.
func (d *DB) ApplyFindingVerificationDecision(ctx context.Context, findingID int64, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string) (bool, error) {
	return d.applyFindingVerificationDecision(ctx, findingID, []string{VerificationCandidate}, verifStatus, poe, note, oracleJSON, findingStatusOverride)
}

// ApplyFindingVerificationDecisionFrom transitions a finding under FOR UPDATE
// only when its current verification_status is in allowedFrom and its triage status is open.
func (d *DB) ApplyFindingVerificationDecisionFrom(ctx context.Context, findingID int64, allowedFrom []string, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string) (bool, error) {
	return d.applyFindingVerificationDecision(ctx, findingID, allowedFrom, verifStatus, poe, note, oracleJSON, findingStatusOverride)
}

// ApplyFindingVerificationDecisionForce applies a verification decision regardless of current status.
func (d *DB) ApplyFindingVerificationDecisionForce(ctx context.Context, findingID int64, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string) (bool, error) {
	return d.applyFindingVerificationDecision(ctx, findingID, nil, verifStatus, poe, note, oracleJSON, findingStatusOverride)
}

// SetFindingOracleResultFrom persists oracle_result when the finding's verification_status
// is in allowedFrom and its triage status is open, without overwriting verification_note.
func (d *DB) SetFindingOracleResultFrom(ctx context.Context, findingID int64, allowedFrom []string, oracleJSON json.RawMessage) error {
	if len(oracleJSON) == 0 {
		return nil
	}
	return withTxCtx(ctx, d, func(tx *sql.Tx) error {
		var curStatus, curVerifStatus string
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(status,'pending'), COALESCE(verification_status,'unverified') FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&curStatus, &curVerifStatus)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		if err != nil {
			return err
		}
		if len(allowedFrom) > 0 && (!slices.Contains(allowedFrom, curVerifStatus) || (curStatus != FindingPending && curStatus != FindingInProgress)) {
			return nil
		}
		_, err = tx.ExecContext(ctx, `UPDATE findings SET oracle_result=$2::jsonb WHERE id=$1`, findingID, string(oracleJSON))
		return err
	})
}

func (d *DB) applyFindingVerificationDecision(ctx context.Context, findingID int64, allowedFrom []string, verifStatus string, poe int, note string, oracleJSON json.RawMessage, findingStatusOverride string) (bool, error) {
	if !ValidVerificationStatus(verifStatus) {
		return false, fmt.Errorf("invalid verification status %q", verifStatus)
	}
	if poe < 0 || poe > 4 {
		return false, fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	guarded := len(allowedFrom) > 0
	promotedToVerified, statusChanged := false, false
	err := withTxCtx(ctx, d, func(tx *sql.Tx) error {
		var taskID, nodeID sql.NullInt64
		var vulnclass, name, severity, summary, curStatus, curVerifStatus string
		var assetIDs []byte
		var curPoE int
		err := tx.QueryRowContext(ctx, `
SELECT task_id, node_id, vulnclass, name, severity, summary, asset_ids, COALESCE(status,'pending'), COALESCE(verification_status,'unverified'), COALESCE(poe_level,0)
  FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(
			&taskID, &nodeID, &vulnclass, &name, &severity, &summary, &assetIDs, &curStatus, &curVerifStatus, &curPoE)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		if err != nil {
			return err
		}
		if guarded && (!slices.Contains(allowedFrom, curVerifStatus) || (curStatus != FindingPending && curStatus != FindingInProgress)) {
			return nil
		}
		nextPoE := poe
		if guarded && verifStatus == VerificationVerified && curPoE > nextPoE {
			nextPoE = curPoE
		}
		if _, err := tx.ExecContext(ctx, `
UPDATE findings
   SET verification_status = $2, poe_level = $3, verification_note = $4,
       oracle_result = CASE WHEN $5 <> '' THEN $5::jsonb ELSE oracle_result END
 WHERE id = $1`, findingID, verifStatus, nextPoE, note, string(oracleJSON)); err != nil {
			return err
		}
		if findingStatusOverride != "" && (curStatus == FindingPending || curStatus == FindingInProgress || !guarded) && ValidFindingStatus(findingStatusOverride) {
			if _, _, changed, _, err := SetFindingStatusTx(ctx, tx, findingID, findingStatusOverride); err != nil {
				return err
			} else if changed {
				statusChanged = true
			}
			if findingStatusOverride == FindingDuplicate {
				if _, err := tx.ExecContext(ctx, `UPDATE findings SET report_state=$2 WHERE id=$1 AND report_state=$3`, findingID, FindingReportDuplicate, FindingReportNone); err != nil {
					return err
				}
			}
		}
		if verifStatus == VerificationVerified && curVerifStatus != VerificationVerified {
			if curVerifStatus == VerificationCandidate {
				recordFindingCreatedNotificationTx(ctx, tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
			} else if curVerifStatus == VerificationNeedsReview {
				var exists bool
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM notification_events WHERE kind=$1 AND finding_id=$2)`, notify.EventFindingCreated, findingID).Scan(&exists); err == nil && !exists {
					recordFindingCreatedNotificationTx(ctx, tx, findingID, taskID, vulnclass, name, severity, summary, assetIDs)
				}
			}
			promotedToVerified = true
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if statusChanged {
		d.BumpGraphVersion()
	}
	return promotedToVerified, nil
}
