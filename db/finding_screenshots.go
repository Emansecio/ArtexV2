package db

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrScreenshotNotFound = errors.New("finding screenshot binding does not exist")

// FindingScreenshotBinding links a content-addressed visual screenshot blob to a finding.
// Screenshots are strictly untrusted complementary visual evidence and never replace S1 proof.
type FindingScreenshotBinding struct {
	ID         int64           `json:"id,string"`
	FindingID  int64           `json:"finding_id,string"`
	BlobSHA256 string          `json:"blob_sha256"`
	ByteSize   int64           `json:"byte_size"`
	MimeType   string          `json:"mime_type"`
	Caption    string          `json:"caption"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
	Position   int             `json:"position"`
	CreatedAt  time.Time       `json:"created_at"`
}

// ScreenshotBindingInput describes one screenshot blob to bind to a finding.
type ScreenshotBindingInput struct {
	BlobSHA256 string
	ByteSize   int64
	MimeType   string
	Caption    string
	Metadata   map[string]any
}

// ValidScreenshotSHA256 checks that hash is a 64-character lowercase hex SHA-256 digest.
func ValidScreenshotSHA256(hash string) bool {
	if len(hash) != 64 || strings.ToLower(hash) != hash {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

// NormalizeScreenshotMimeType validates and canonicalizes supported image MIME types.
func NormalizeScreenshotMimeType(mimeType string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mimeType))
	if idx := strings.Index(m, ";"); idx >= 0 {
		m = strings.TrimSpace(m[:idx])
	}
	if m == "" {
		return "image/png", nil
	}
	switch m {
	case "image/png", "image/jpeg", "image/webp":
		return m, nil
	case "image/jpg":
		return "image/jpeg", nil
	default:
		return "", fmt.Errorf("unsupported screenshot mime_type %q", mimeType)
	}
}

func scanFindingScreenshot(r rowScanner) (FindingScreenshotBinding, error) {
	var b FindingScreenshotBinding
	var rawMeta []byte
	if err := r.Scan(&b.ID, &b.FindingID, &b.BlobSHA256, &b.ByteSize, &b.MimeType, &b.Caption, &rawMeta, &b.Position, &b.CreatedAt); err != nil {
		return b, err
	}
	if len(rawMeta) > 0 {
		b.Metadata = json.RawMessage(rawMeta)
	} else {
		b.Metadata = json.RawMessage(`{}`)
	}
	return b, nil
}

// AddFindingScreenshotTx binds a content-addressed screenshot blob to findingID
// inside an existing evidence transaction. Re-binding the same SHA-256 on the
// same finding is idempotent and updates non-empty caption/metadata.
func AddFindingScreenshotTx(tx *sql.Tx, findingID int64, in ScreenshotBindingInput) (*FindingScreenshotBinding, error) {
	if findingID <= 0 {
		return nil, ErrFindingNotFound
	}
	if !ValidScreenshotSHA256(in.BlobSHA256) {
		return nil, errors.New("invalid screenshot blob_sha256")
	}
	if in.ByteSize <= 0 {
		return nil, errors.New("screenshot byte_size must be positive")
	}
	mimeType, err := NormalizeScreenshotMimeType(in.MimeType)
	if err != nil {
		return nil, err
	}
	var exists int64
	if err := tx.QueryRow(`SELECT id FROM findings WHERE id=$1`, findingID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	metaBytes := []byte("{}")
	if len(in.Metadata) > 0 {
		b, err := json.Marshal(in.Metadata)
		if err != nil {
			return nil, fmt.Errorf("marshal screenshot metadata: %w", err)
		}
		metaBytes = jsonbClean(b)
	}
	var nextPos int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position), 0) + 1 FROM finding_screenshot_bindings WHERE finding_id=$1`, findingID).Scan(&nextPos); err != nil {
		return nil, err
	}
	caption := utf8Clean(strings.TrimSpace(in.Caption))
	row := tx.QueryRow(`INSERT INTO finding_screenshot_bindings(finding_id, blob_sha256, byte_size, mime_type, caption, metadata, position)
VALUES($1, $2, $3, $4, $5, $6::jsonb, $7)
ON CONFLICT (finding_id, blob_sha256) DO UPDATE SET
	caption  = CASE WHEN EXCLUDED.caption <> '' THEN EXCLUDED.caption ELSE finding_screenshot_bindings.caption END,
	metadata = CASE WHEN EXCLUDED.metadata <> '{}'::jsonb THEN EXCLUDED.metadata ELSE finding_screenshot_bindings.metadata END
RETURNING id, finding_id, blob_sha256, byte_size, mime_type, caption, metadata, position, created_at`,
		findingID, in.BlobSHA256, in.ByteSize, mimeType, caption, string(metaBytes), nextPos)
	out, err := scanFindingScreenshot(row)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// FindingScreenshotsTx returns all screenshot bindings for findingID ordered by position.
func FindingScreenshotsTx(tx *sql.Tx, findingID int64) ([]FindingScreenshotBinding, error) {
	rows, err := tx.Query(`SELECT id, finding_id, blob_sha256, byte_size, mime_type, caption, metadata, position, created_at
FROM finding_screenshot_bindings WHERE finding_id=$1 ORDER BY position ASC, id ASC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingScreenshotBinding
	for rows.Next() {
		b, err := scanFindingScreenshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// FindingScreenshots lists screenshot bindings for one finding under a shared evidence read lock.
func (d *DB) FindingScreenshots(ctx context.Context, findingID int64) ([]FindingScreenshotBinding, error) {
	var out []FindingScreenshotBinding
	err := d.WithEvidenceReadTx(ctx, func(tx *sql.Tx) error {
		var qerr error
		out, qerr = FindingScreenshotsTx(tx, findingID)
		return qerr
	})
	return out, err
}

// FindingScreenshotsByFindingIDsTx loads screenshot bindings for multiple findings in one query.
func FindingScreenshotsByFindingIDsTx(tx *sql.Tx, findingIDs []int64) (map[int64][]FindingScreenshotBinding, error) {
	out := make(map[int64][]FindingScreenshotBinding, len(findingIDs))
	if len(findingIDs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(`SELECT id, finding_id, blob_sha256, byte_size, mime_type, caption, metadata, position, created_at
FROM finding_screenshot_bindings
WHERE finding_id = ANY($1)
ORDER BY finding_id ASC, position ASC, id ASC`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		b, err := scanFindingScreenshot(rows)
		if err != nil {
			return nil, err
		}
		out[b.FindingID] = append(out[b.FindingID], b)
	}
	return out, rows.Err()
}

// FindingScreenshotsByFindingIDs loads screenshot bindings for multiple findings under a shared read lock.
func (d *DB) FindingScreenshotsByFindingIDs(ctx context.Context, findingIDs []int64) (map[int64][]FindingScreenshotBinding, error) {
	var out map[int64][]FindingScreenshotBinding
	err := d.WithEvidenceReadTx(ctx, func(tx *sql.Tx) error {
		var qerr error
		out, qerr = FindingScreenshotsByFindingIDsTx(tx, findingIDs)
		return qerr
	})
	return out, err
}

// DeleteFindingScreenshot removes a single screenshot binding from findingID.
func (d *DB) DeleteFindingScreenshot(ctx context.Context, findingID, bindingID int64) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM finding_screenshot_bindings WHERE id=$1 AND finding_id=$2`, bindingID, findingID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrScreenshotNotFound
		}
		return nil
	})
}

// ReferencedScreenshotHashesTx returns the set of all blob_sha256 keys still
// referenced by any finding_screenshot_bindings row.
func ReferencedScreenshotHashesTx(tx *sql.Tx) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT DISTINCT blob_sha256 FROM finding_screenshot_bindings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		refs[h] = true
	}
	return refs, rows.Err()
}
