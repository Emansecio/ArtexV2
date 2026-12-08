package traffic

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errTrafficStoreUnavailable = errors.New("traffic store unavailable")

type rowScanner interface{ Scan(dest ...any) error }

type RawTCPStream struct {
	ID         string `json:"id"`
	Protocol   string `json:"protocol"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	StartedAt  int64  `json:"started_at"`
	EndedAt    int64  `json:"ended_at"`
	DurationMs int64  `json:"duration_ms"`
	C2SBytes   int64  `json:"c2s_bytes"`
	S2CBytes   int64  `json:"s2c_bytes"`
	Truncated  bool   `json:"truncated"`
	C2SPreview []byte `json:"c2s_preview,omitempty"`
	C2SBlob    string `json:"c2s_blob,omitempty"`
	S2CPreview []byte `json:"s2c_preview,omitempty"`
	S2CBlob    string `json:"s2c_blob,omitempty"`
}

type RawTCPFilter struct {
	Host          string
	Port          int
	Limit, Offset int
}

func (t *Traffic) newRawID(prefix string, ts time.Time) string {
	return fmt.Sprintf("%s-%d-%04d", prefix, ts.UnixMilli(), t.seq.Add(1)%10000)
}

func clampLimitOffset(limit, offset, def, maxLim int) (int, int) {
	if limit <= 0 {
		limit = def
	}
	return min(limit, maxLim), max(offset, 0)
}

func scanRows[T any](rows *sql.Rows, err error, scan func(rowScanner) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func scanNonNil[T any](rows *sql.Rows, err error, scan func(rowScanner) (T, error)) ([]T, error) {
	out, err := scanRows(rows, err, scan)
	if err == nil && out == nil {
		out = []T{}
	}
	return out, err
}

func getRawOne[T any](t *Traffic, q, id string, scan func(rowScanner) (T, error)) (*T, error) {
	if t == nil || t.db == nil {
		return nil, errTrafficStoreUnavailable
	}
	v, err := scan(t.db.QueryRow(q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

func nullIfZero[T comparable](v T) any {
	var zero T
	if v == zero {
		return nil
	}
	return v
}

func whereClause(conds []string) string {
	if len(conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(conds, " AND ")
}

func (t *Traffic) writeContentBlob(data []byte) (string, error) {
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2])
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		return "", err
	}
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		if err := writeBlobAtomic(blobDir, blobPath, h, data); err != nil {
			return "", err
		}
	}
	return h, nil
}

// spillRawDir keeps up to previewCap inline; longer payloads spill to _blobs/sha256.
func (t *Traffic) spillRawDir(data []byte, previewCap int) (preview []byte, blobHash string) {
	if len(data) == 0 {
		return nil, ""
	}
	previewCap = defaultOr(previewCap, DefaultSOCKS5PreviewBytes)
	if len(data) <= previewCap {
		return append([]byte(nil), data...), ""
	}
	h, err := t.writeContentBlob(data)
	if err != nil {
		log.Printf("[traffic/socks5] failed to write raw blob: %v", err)
		return append([]byte(nil), data[:previewCap]...), ""
	}
	return append([]byte(nil), data[:previewCap]...), h
}

// writeBlobAtomic writes data to a temp file in blobDir and renames into place
// so a crash mid-write cannot leave a partial file under a content-addressed hash.
func writeBlobAtomic(blobDir, blobPath, hash string, data []byte) error {
	tmp, err := os.CreateTemp(blobDir, hash+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath, cleanup := tmp.Name(), true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, blobPath); err != nil {
		if _, statErr := os.Stat(blobPath); statErr == nil {
			return nil
		}
		return err
	}
	cleanup = false
	return nil
}

func insertBlobRefs(tx *sql.Tx, exchangeID string, hashes ...string) error {
	for _, h := range hashes {
		if h == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash, exchange_id) VALUES(?, ?)`, h, exchangeID); err != nil {
			return err
		}
	}
	return nil
}

func (t *Traffic) RecordRawTCPStream(rec RawTCPCapture, previewBytes int) (string, error) {
	if t == nil || t.db == nil {
		return "", errTrafficStoreUnavailable
	}
	started := rec.StartedAt.UTC()
	if started.IsZero() {
		started = time.Now().UTC()
	}
	ended := rec.EndedAt.UTC()
	if ended.IsZero() || ended.Before(started) {
		ended = started
	}
	durMs := max(ended.Sub(started).Milliseconds(), 0)

	t.wmu.Lock()
	defer t.wmu.Unlock()
	c2sPrev, c2sBlob := t.spillRawDir(rec.C2SData, previewBytes)
	s2cPrev, s2cBlob := t.spillRawDir(rec.S2CData, previewBytes)
	id := t.newRawID("tcp", started)

	tx, err := t.db.Begin()
	if err != nil {
		return "", fmt.Errorf("begin raw tcp tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`INSERT INTO raw_tcp_streams(id, protocol, host, port, started_at, ended_at, duration_ms, c2s_bytes, s2c_bytes, truncated, c2s_preview, c2s_blob, s2c_preview, s2c_blob)
VALUES(?, 'tcp', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, strings.ToLower(strings.TrimSpace(rec.Host)), rec.Port,
		started.UnixMilli(), ended.UnixMilli(), durMs,
		rec.C2SBytes, rec.S2CBytes, boolInt(rec.Truncated),
		c2sPrev, nullIfZero(c2sBlob), s2cPrev, nullIfZero(s2cBlob),
	); err != nil {
		return "", fmt.Errorf("insert raw_tcp_streams: %w", err)
	}
	if err := insertBlobRefs(tx, id, c2sBlob, s2cBlob); err != nil {
		return "", fmt.Errorf("register raw tcp blob ref: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit raw tcp tx: %w", err)
	}
	return id, nil
}

const rawTCPCols = `id, protocol, host, port, started_at, ended_at, duration_ms, c2s_bytes, s2c_bytes, truncated, c2s_preview, c2s_blob, s2c_preview, s2c_blob`

func scanRawTCPStream(sc rowScanner) (RawTCPStream, error) {
	var s RawTCPStream
	var trunc int
	var c2sBlob, s2cBlob sql.NullString
	err := sc.Scan(&s.ID, &s.Protocol, &s.Host, &s.Port, &s.StartedAt, &s.EndedAt, &s.DurationMs,
		&s.C2SBytes, &s.S2CBytes, &trunc, &s.C2SPreview, &c2sBlob, &s.S2CPreview, &s2cBlob)
	s.Truncated, s.C2SBlob, s.S2CBlob = trunc != 0, c2sBlob.String, s2cBlob.String
	return s, err
}

func (t *Traffic) GetRawTCPStream(id string) (*RawTCPStream, error) {
	return getRawOne(t, `SELECT `+rawTCPCols+` FROM raw_tcp_streams WHERE id = ?`, id, scanRawTCPStream)
}

func (t *Traffic) ListRawTCPStreams(f RawTCPFilter) ([]RawTCPStream, int, error) {
	if t == nil || t.db == nil {
		return nil, 0, errTrafficStoreUnavailable
	}
	var conds []string
	var args []any
	if h := strings.ToLower(strings.TrimSpace(f.Host)); h != "" {
		conds, args = append(conds, "host = ?"), append(args, h)
	}
	if f.Port > 0 {
		conds, args = append(conds, "port = ?"), append(args, f.Port)
	}
	where := whereClause(conds)
	var total int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM raw_tcp_streams`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := clampLimitOffset(f.Limit, f.Offset, 50, 500)
	rows, err := t.db.Query(`SELECT `+rawTCPCols+` FROM raw_tcp_streams`+where+` ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`, append(append([]any{}, args...), limit, offset)...)
	out, err := scanNonNil(rows, err, scanRawTCPStream)
	return out, total, err
}

func (t *Traffic) CountRawTCPStreams(host string) (int, error) {
	if t == nil || t.db == nil {
		return 0, errTrafficStoreUnavailable
	}
	var n int
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		return n, t.db.QueryRow(`SELECT COUNT(*) FROM raw_tcp_streams WHERE host = ?`, h).Scan(&n)
	}
	return n, t.db.QueryRow(`SELECT COUNT(*) FROM raw_tcp_streams`).Scan(&n)
}
