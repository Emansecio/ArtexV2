package traffic

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	archiveVersionV1 = 1
	archiveVersionV2 = 2
)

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
	placeholders, args := make([]string, len(unique)), make([]any, len(unique))
	for i, host := range unique {
		placeholders[i], args[i] = "?", host
	}
	inClause := strings.Join(placeholders, ",")
	rows, err := t.db.Query(`SELECT e.id,e.ts,e.host,e.method,e.url_template,e.url,e.status,e.content_type,e.req_len,e.resp_len,e.path,
       b.id,b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id = e.id WHERE e.host IN (`+inClause+`) ORDER BY e.ts,e.id`, args...)
	if err != nil {
		return 0, err
	}
	snapshot, blobs := ArchiveSnapshot{Version: archiveVersionV2}, map[string]struct{}{}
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
			legacy = append(legacy, legacyEntry{len(snapshot.Exchanges), legacyPath})
		} else {
			item.ReqHead, item.RespHead, item.ReqBlob, item.RespBlob = reqHead.String, respHead.String, reqBlob.String, respBlob.String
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
		req, err := os.ReadFile(filepath.Join(t.dir, le.path, "request.http"))
		if err != nil && !os.IsNotExist(err) {
			return 0, err
		}
		resp, err := os.ReadFile(filepath.Join(t.dir, le.path, "response.http"))
		if err != nil && !os.IsNotExist(err) {
			return 0, err
		}
		snapshot.Exchanges[le.index].ReqHead, snapshot.Exchanges[le.index].RespHead = string(req), string(resp)
	}

	if len(snapshot.Exchanges) > 0 {
		rwRows, err := t.db.Query(`SELECT DISTINCT r.exchange_id, r.rule_id FROM exchange_rewrites r JOIN exchanges e ON e.id = r.exchange_id WHERE e.host IN (`+inClause+`) AND r.outcome='applied' ORDER BY r.exchange_id, r.rule_id`, args...)
		if err != nil {
			return 0, err
		}
		rewrittenMap, ruleIDsMap := make(map[string]bool), make(map[string][]int64)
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
			if id := snapshot.Exchanges[i].ID; rewrittenMap[id] {
				snapshot.Exchanges[i].Rewritten, snapshot.Exchanges[i].RewriteRuleIDs = true, ruleIDsMap[id]
			}
		}
	}
	if len(blobs) > 0 {
		snapshot.Blobs = slices.Sorted(maps.Keys(blobs))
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
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != hash {
			return 0, fmt.Errorf("traffic blob checksum mismatch: %s", hash)
		}
		if _, err := t.writeContentBlob(data); err != nil {
			return 0, err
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
VALUES(?,?,?,?,?,?,?,?,?,?,'')`, item.ID, item.TS, item.Host, item.Method, item.URLTemplate, item.URL, item.Status, item.ContentType, item.ReqLen, item.RespLen)
		if err != nil {
			return imported, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob) VALUES(?,?,?,?,?,?,?)`,
			item.ID, item.ReqHead, item.ReqBody, nullIfZero(item.ReqBlob), item.RespHead, item.RespBody, nullIfZero(item.RespBlob)); err != nil {
			return imported, err
		}
		if err := insertBlobRefs(tx, item.ID, item.ReqBlob, item.RespBlob); err != nil {
			return imported, err
		}
		if snapshot.Version >= archiveVersionV2 && item.Rewritten {
			if err := insertArchivedRewriteProvenance(tx, item.ID, item.RewriteRuleIDs); err != nil {
				return imported, err
			}
			t.hasAppliedRewrites.Store(true)
		}
		if t.fts {
			var rowID int64
			if err := tx.QueryRow(`SELECT rowid FROM exchanges WHERE id=?`, item.ID).Scan(&rowID); err != nil {
				return imported, err
			}
			reqCT, respCT := headerValueFromHead(item.ReqHead, "Content-Type"), item.ContentType
			if respCT == "" {
				respCT = headerValueFromHead(item.RespHead, "Content-Type")
			}
			content := strings.Join([]string{item.URL, item.ReqHead, t.indexBodyForImport(item.ReqBody, item.ReqBlob, reqCT), item.RespHead, t.indexBodyForImport(item.RespBody, item.RespBlob, respCT)}, "\n")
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
		t.indexGen.Add(1)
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
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func insertArchivedRewriteProvenance(tx *sql.Tx, exchangeID string, ruleIDs []int64) error {
	ids := normalizeArchiveRuleIDs(ruleIDs)
	if len(ids) == 0 {
		_, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason) VALUES(?,0,'archived',NULL,'applied','archived')`, exchangeID)
		return err
	}
	for seq, rid := range ids {
		if _, err := tx.Exec(`INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,outcome,reason) VALUES(?,?,'archived',?,'applied','archived')`, exchangeID, seq, rid); err != nil {
			return err
		}
	}
	return nil
}

func normalizeArchiveRuleIDs(ids []int64) []int64 {
	var out []int64
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func uniqueArchiveHosts(hosts []string) []string {
	seen, out := make(map[string]struct{}, len(hosts)), make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSpace(host))
		if _, exists := seen[host]; host != "" && !exists {
			seen[host] = struct{}{}
			out = append(out, host)
		}
	}
	slices.Sort(out)
	return out
}
