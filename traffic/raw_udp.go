package traffic

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type RawUDPDatagram struct {
	ID            string `json:"id"`
	AssociationID string `json:"association_id"`
	Protocol      string `json:"protocol"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Direction     string `json:"direction"` // "c2s" | "s2c"
	Timestamp     int64  `json:"ts"`        // unix milliseconds
	Size          int64  `json:"size"`
	Preview       []byte `json:"preview,omitempty"`
	Blob          string `json:"blob,omitempty"`
}

type RawUDPFilter struct {
	AssociationID string
	Host          string
	Port          int
	Direction     string
	Limit, Offset int
}

const rawUDPCols = `id, association_id, protocol, host, port, direction, ts, size, preview, blob`

func scanRawUDPDatagram(sc rowScanner) (RawUDPDatagram, error) {
	var d RawUDPDatagram
	var blob sql.NullString
	err := sc.Scan(&d.ID, &d.AssociationID, &d.Protocol, &d.Host, &d.Port, &d.Direction, &d.Timestamp, &d.Size, &d.Preview, &blob)
	d.Blob = blob.String
	return d, err
}

func (t *Traffic) RecordRawUDPDatagram(rec RawUDPCapture, previewBytes int) (string, error) {
	if t == nil || t.db == nil {
		return "", errTrafficStoreUnavailable
	}
	dir := strings.ToLower(strings.TrimSpace(rec.Direction))
	if dir != "c2s" && dir != "s2c" {
		return "", fmt.Errorf("invalid raw udp direction %q", rec.Direction)
	}
	ts := rec.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	t.wmu.Lock()
	defer t.wmu.Unlock()
	preview, blobHash := t.spillRawDir(rec.Payload, previewBytes)
	id := t.newRawID("udp", ts)

	tx, err := t.db.Begin()
	if err != nil {
		return "", fmt.Errorf("begin raw udp tx: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`INSERT INTO raw_udp_datagrams(`+rawUDPCols+`) VALUES(?, ?, 'udp', ?, ?, ?, ?, ?, ?, ?)`,
		id, strings.TrimSpace(rec.AssociationID), strings.ToLower(strings.TrimSpace(rec.Host)), rec.Port,
		dir, ts.UnixMilli(), int64(len(rec.Payload)), preview, nullIfZero(blobHash),
	); err != nil {
		return "", fmt.Errorf("insert raw_udp_datagrams: %w", err)
	}
	if err := insertBlobRefs(tx, id, blobHash); err != nil {
		return "", fmt.Errorf("register raw udp blob ref: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit raw udp tx: %w", err)
	}
	return id, nil
}

func (t *Traffic) GetRawUDPDatagram(id string) (*RawUDPDatagram, error) {
	return getRawOne(t, `SELECT `+rawUDPCols+` FROM raw_udp_datagrams WHERE id = ?`, id, scanRawUDPDatagram)
}

func (t *Traffic) ListRawUDPDatagrams(f RawUDPFilter) ([]RawUDPDatagram, int, error) {
	if t == nil || t.db == nil {
		return nil, 0, errTrafficStoreUnavailable
	}
	var conds []string
	var args []any
	if a := strings.TrimSpace(f.AssociationID); a != "" {
		conds, args = append(conds, "association_id = ?"), append(args, a)
	}
	if h := strings.ToLower(strings.TrimSpace(f.Host)); h != "" {
		conds, args = append(conds, "host = ?"), append(args, h)
	}
	if f.Port > 0 {
		conds, args = append(conds, "port = ?"), append(args, f.Port)
	}
	if dir := strings.ToLower(strings.TrimSpace(f.Direction)); dir != "" {
		conds, args = append(conds, "direction = ?"), append(args, dir)
	}
	where := whereClause(conds)
	var total int
	if err := t.db.QueryRow(`SELECT COUNT(*) FROM raw_udp_datagrams`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := clampLimitOffset(f.Limit, f.Offset, 50, 500)
	rows, err := t.db.Query(`SELECT `+rawUDPCols+` FROM raw_udp_datagrams`+where+` ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?`, append(append([]any{}, args...), limit, offset)...)
	out, err := scanNonNil(rows, err, scanRawUDPDatagram)
	return out, total, err
}

func (t *Traffic) CountRawUDPDatagrams(assocID, host string) (int, error) {
	if t == nil || t.db == nil {
		return 0, errTrafficStoreUnavailable
	}
	var conds []string
	var args []any
	if a := strings.TrimSpace(assocID); a != "" {
		conds, args = append(conds, "association_id = ?"), append(args, a)
	}
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		conds, args = append(conds, "host = ?"), append(args, h)
	}
	var n int
	return n, t.db.QueryRow(`SELECT COUNT(*) FROM raw_udp_datagrams`+whereClause(conds), args...).Scan(&n)
}
