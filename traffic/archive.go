package traffic

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	archiveVersionV1 = 1
	archiveVersionV2 = 2
)

// ArchiveSnapshot is the portable traffic subset embedded in one task archive.
// Large content-addressed bodies are copied alongside this manifest rather than
// base64-encoded, preserving deduplication and allowing the tar writer to stream.
type ArchiveSnapshot struct {
	Version   int               `json:"version"`
	Exchanges []ArchiveExchange `json:"exchanges"`
	Blobs     []string          `json:"blobs"`
}

type ArchiveExchange struct {
	ID             string  `json:"id"`
	TS             int64   `json:"ts"`
	Host           string  `json:"host"`
	Method         string  `json:"method"`
	URLTemplate    string  `json:"url_template"`
	URL            string  `json:"url"`
	Status         int     `json:"status"`
	ContentType    string  `json:"content_type"`
	ReqLen         int     `json:"req_len"`
	RespLen        int     `json:"resp_len"`
	ReqHead        string  `json:"req_head"`
	ReqBody        []byte  `json:"req_body,omitempty"`
	ReqBlob        string  `json:"req_blob,omitempty"`
	RespHead       string  `json:"resp_head"`
	RespBody       []byte  `json:"resp_body,omitempty"`
	RespBlob       string  `json:"resp_blob,omitempty"`
	Rewritten      bool    `json:"rewritten,omitempty"`
	RewriteRuleIDs []int64 `json:"rewrite_rule_ids,omitempty"`
}

// ExportHosts writes an exact-host snapshot to dir. It holds the traffic writer
// lock while reading SQLite and blobs, so each body and its index row come from
// one consistent point in time.
func (t *Traffic) ExportHosts(hosts []string, dir string) (int64, error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return 0, err
	}
	t.flushPending()
	t.wmu.Lock()
	defer t.wmu.Unlock()
	unique := uniqueArchiveHosts(hosts)
	placeholders := make([]string, len(unique))
	args := make([]any, len(unique))
	for i, host := range unique {
		placeholders[i] = "?"
		args[i] = host
	}
	rows, err := t.db.Query(`SELECT e.id,e.ts,e.host,e.method,e.url_template,e.url,e.status,e.content_type,e.req_len,e.resp_len,e.path,
       b.id,b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE e.host IN (`+strings.Join(placeholders, ",")+`)
ORDER BY e.ts,e.id`, args...)
	if err != nil {
		return 0, err
	}
	snapshot := ArchiveSnapshot{Version: archiveVersionV2}
	blobs := map[string]struct{}{}
	type legacyEntry struct {
		index int
		path  string
	}
	var legacy []legacyEntry
	for rows.Next() {
		var item ArchiveExchange
		var legacyPath string
		var bodyID, reqHead, reqBlob, respHead, respBlob sql.NullString
		if err := rows.Scan(&item.ID, &item.TS, &item.Host, &item.Method, &item.URLTemplate,
			&item.URL, &item.Status, &item.ContentType, &item.ReqLen, &item.RespLen, &legacyPath,
			&bodyID, &reqHead, &item.ReqBody, &reqBlob, &respHead, &item.RespBody, &respBlob); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if !bodyID.Valid {
			if strings.TrimSpace(legacyPath) == "" {
				_ = rows.Close()
				return 0, sql.ErrNoRows
			}
			legacy = append(legacy, legacyEntry{index: len(snapshot.Exchanges), path: legacyPath})
		} else {
			item.ReqHead = reqHead.String
			item.RespHead = respHead.String
			item.ReqBlob = reqBlob.String
			item.RespBlob = respBlob.String
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				blobs[hash] = struct{}{}
			}
		}
		snapshot.Exchanges = append(snapshot.Exchanges, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, err
	}
	_ = rows.Close()

	for _, le := range legacy {
		req, readErr := os.ReadFile(filepath.Join(t.dir, le.path, "request.http"))
		if readErr != nil && !os.IsNotExist(readErr) {
			return 0, readErr
		}
		resp, readErr := os.ReadFile(filepath.Join(t.dir, le.path, "response.http"))
		if readErr != nil && !os.IsNotExist(readErr) {
			return 0, readErr
		}
		snapshot.Exchanges[le.index].ReqHead = string(req)
		snapshot.Exchanges[le.index].RespHead = string(resp)
	}

	if len(snapshot.Exchanges) > 0 {
		rwRows, err := t.db.Query(`SELECT DISTINCT r.exchange_id, r.rule_id
FROM exchange_rewrites r
JOIN exchanges e ON e.id = r.exchange_id
WHERE e.host IN (`+strings.Join(placeholders, ",")+`) AND r.outcome='applied'
ORDER BY r.exchange_id, r.rule_id`, args...)
		if err != nil {
			return 0, err
		}
		rewrittenMap := make(map[string]bool)
		ruleIDsMap := make(map[string][]int64)
		for rwRows.Next() {
			var exID string
			var rid sql.NullInt64
			if err := rwRows.Scan(&exID, &rid); err != nil {
				_ = rwRows.Close()
				return 0, err
			}
			rewrittenMap[exID] = true
			if rid.Valid {
				ruleIDsMap[exID] = append(ruleIDsMap[exID], rid.Int64)
			}
		}
		if err := rwRows.Err(); err != nil {
			_ = rwRows.Close()
			return 0, err
		}
		_ = rwRows.Close()
		for i := range snapshot.Exchanges {
			id := snapshot.Exchanges[i].ID
			if rewrittenMap[id] {
				snapshot.Exchanges[i].Rewritten = true
				snapshot.Exchanges[i].RewriteRuleIDs = ruleIDsMap[id]
			}
		}
	}
	if len(blobs) > 0 {
		snapshot.Blobs = make([]string, 0, len(blobs))
		for hash := range blobs {
			snapshot.Blobs = append(snapshot.Blobs, hash)
		}
		sort.Strings(snapshot.Blobs)
		for _, hash := range snapshot.Blobs {
			source, err := t.blobPath(hash)
			if err != nil {
				return 0, err
			}
			data, err := os.ReadFile(source)
			if err != nil {
				return 0, err
			}
			if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), data, 0o600); err != nil {
				return 0, err
			}
		}
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		return 0, err
	}
	return int64(len(snapshot.Exchanges)), nil
}

// ImportArchive imports only missing exchange IDs. Current hot rows always win,
// and repeated restore attempts are safe after a partial external failure.
// Version 1 archives carry no rewrite provenance (imported as unrewritten).
// Version 2 archives carry per-exchange rewritten + rewrite_rule_ids and
// reconstruct minimal applied rows in exchange_rewrites (phase='archived',
// outcome='applied', rule_snapshot=NULL) so RewriteInfo and the rewritten list
// filter return the same provenance without inventing a rule snapshot.
func (t *Traffic) ImportArchive(dir string) (int64, error) {
	if t == nil {
		return 0, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, "traffic.json"))
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return 0, err
	}
	if snapshot.Version != archiveVersionV1 && snapshot.Version != archiveVersionV2 {
		return 0, fmt.Errorf("unsupported traffic archive version %d", snapshot.Version)
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	for _, hash := range snapshot.Blobs {
		if !blobHashRe.MatchString(hash) {
			return 0, fmt.Errorf("invalid archived traffic blob %q", hash)
		}
		data, err := os.ReadFile(filepath.Join(dir, "blobs", hash+".bin"))
		if err != nil {
			return 0, err
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != hash {
			return 0, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		blobDir := filepath.Join(t.dir, "_blobs", "sha256", hash[:2])
		destination := filepath.Join(blobDir, hash+".bin")
		if _, err := os.Stat(destination); os.IsNotExist(err) {
			if err := os.MkdirAll(blobDir, 0o755); err != nil {
				return 0, err
			}
			if err := writeBlobAtomic(blobDir, destination, hash, data); err != nil {
				return 0, err
			}
		}
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	var imported int64
	for _, item := range snapshot.Exchanges {
		res, err := tx.Exec(`INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate,
			item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen)
		if err != nil {
			return imported, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?,?)`, item.ID, item.ReqHead, item.ReqBody, nullIfEmpty(item.ReqBlob),
			item.RespHead, item.RespBody, nullIfEmpty(item.RespBlob)); err != nil {
			return imported, err
		}
		for _, hash := range []string{item.ReqBlob, item.RespBlob} {
			if hash != "" {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, item.ID); err != nil {
					return imported, err
				}
			}
		}
		if snapshot.Version >= archiveVersionV2 && item.Rewritten {
			if err := insertArchivedRewriteProvenance(tx, item.ID, item.RewriteRuleIDs); err != nil {
				return imported, err
			}
		}
		if t.fts {
			var rowID int64
			if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
				return imported, err
			}
			reqCT := headerValueFromHead(item.ReqHead, "Content-Type")
			respCT := item.ContentType
			if respCT == "" {
				respCT = headerValueFromHead(item.RespHead, "Content-Type")
			}
			reqIdx := t.indexBodyForImport(item.ReqBody, item.ReqBlob, reqCT)
			respIdx := t.indexBodyForImport(item.RespBody, item.RespBlob, respCT)
			content := strings.Join([]string{item.URL, item.ReqHead, reqIdx, item.RespHead, respIdx}, "\n")
			if _, err := tx.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, rowID, content); err != nil {
				return imported, err
			}
		}
		imported++
	}
	if err := tx.Commit(); err != nil {
		return imported, err
	}
	if imported > 0 {
		t.exchangeCount.Add(imported)
	}
	return imported, nil
}

func (t *Traffic) indexBodyForImport(inline []byte, blobHash, contentType string) string {
	if isBinaryBody(contentType, nil) {
		return ""
	}
	body := inline
	if blobHash != "" {
		if data, _, err := t.BlobRange(blobHash, 0, maxIndexBody); err == nil {
			body = data
		}
	}
	if len(body) == 0 || isBinaryBody(contentType, body) {
		return ""
	}
	return collapseIndexRuns(clipBytes(body, maxIndexBody))
}

func headerValueFromHead(head, name string) string {
	_, rest, ok := strings.Cut(head, "\n")
	if !ok {
		return ""
	}
	for _, line := range strings.Split(rest, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// insertArchivedRewriteProvenance writes minimal applied rows so RewriteInfo
// and the traffic list's rewritten flag/filter return the exact archived
// provenance without fabricating a rule snapshot or request/response phase.
func insertArchivedRewriteProvenance(tx *sql.Tx, exchangeID string, ruleIDs []int64) error {
	ids := normalizeArchiveRuleIDs(ruleIDs)
	if len(ids) == 0 {
		_, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,0,'archived',NULL,'applied','archived')`, exchangeID)
		return err
	}
	for seq, rid := range ids {
		if _, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason)
VALUES(?,?,'archived',?,'applied','archived')`, exchangeID, seq, rid); err != nil {
			return err
		}
	}
	return nil
}

func normalizeArchiveRuleIDs(ids []int64) []int64 {
	if len(ids) == 0 {
		return nil
	}
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func uniqueArchiveHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if _, exists := seen[host]; exists {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}
