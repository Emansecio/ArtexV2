package db

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// Secrets at rest: AES-256-GCM, a random nonce per value, AAD "<table>.<column>"
// ("settings.<key>" for the secret settings).
// TEXT stores "enc:v1:<base64(nonce||ciphertext)>"; JSONB stores
// {"__artex_enc":"enc:v1:..."} over the canonical JSON. Empty values stay empty.
// A value that fails to decrypt is an error, never returned as-is.

const (
	secretPrefix  = "enc:v1:"
	sealedJSONKey = "__artex_enc"
	secretKeyEnv  = "ARTEX_SECRET_KEY"
	secretKeyFile = "secret.key"
)

type secretColumn struct {
	table, col string
	json       bool
	jsonArray  bool   // JSONB[] column: each element is a sealed JSONB object
	setting    string // a settings row: its key; "" for a table column
}

func (c secretColumn) aad() string {
	if c.setting != "" {
		return "settings." + c.setting
	}
	return c.table + "." + c.col
}

// rowFilter limits a settings entry to its own row; the key is a code-owned
// constant from secretSettingKeys, never input. tools.exec covers the
// user-created tools only: the seeds rewrite the built-in rows in clear.
func (c secretColumn) rowFilter() string {
	if c.setting != "" {
		return ` AND key='` + c.setting + `'`
	}
	if c == colToolExec {
		return ` AND system=false`
	}
	return ""
}

// idCol names the row key: settings and tools rows are keyed by name, oauth_credentials by provider, the rest by id.
func (c secretColumn) idCol() string {
	if c.setting != "" || c == colToolExec {
		return "key"
	}
	if c.table == "oauth_credentials" {
		return "provider"
	}
	return "id"
}

// valueExpr is the SQL text that holds the ciphertext, if any.
func (c secretColumn) valueExpr() string {
	if c.json {
		return c.col + "->>'" + sealedJSONKey + "'"
	}
	return c.col
}

func (c secretColumn) sampleCiphertextQuery() string {
	if c.jsonArray {
		return `SELECT elem->>'` + sealedJSONKey + `' FROM ` + c.table + `, unnest(` + c.col + `) AS elem WHERE elem->>'` + sealedJSONKey + `' LIKE 'enc:v1:%'` + c.rowFilter() + ` LIMIT 1`
	}
	return `SELECT ` + c.valueExpr() + ` FROM ` + c.table + ` WHERE ` + c.valueExpr() + ` LIKE 'enc:v1:%'` + c.rowFilter() + ` LIMIT 1`
}

func (c secretColumn) countEncryptedExpr() string {
	if c.jsonArray {
		return `(SELECT count(*) FROM ` + c.table + `, unnest(` + c.col + `) AS elem WHERE elem->>'` + sealedJSONKey + `' LIKE 'enc:v1:%'` + c.rowFilter() + `)`
	}
	return `(SELECT count(*) FROM ` + c.table + ` WHERE ` + c.valueExpr() + ` LIKE 'enc:v1:%'` + c.rowFilter() + `)`
}

var (
	colLLMKey      = secretColumn{table: "llm_profiles", col: "api_key"}
	colLLMProxy    = secretColumn{table: "llm_profiles", col: "proxy"} // may carry user:pass
	colMCPEnv      = secretColumn{table: "mcp_servers", col: "env", json: true}
	colCredPass    = secretColumn{table: "task_credentials", col: "password"}
	colNotifConfig = secretColumn{table: "notification_channels", col: "config", json: true}
	colToolExec    = secretColumn{table: "tools", col: "exec", json: true} // system=false rows: headers, proxy, body, code, command
	// Discovered target credentials on service assets (JSONB[] of auth objects).
	colAssetAuth = secretColumn{table: "assets", col: "auth", json: true, jsonArray: true}
	// Evidence head blocks carry the captured Cookie and Authorization headers.
	colEvReqHead  = secretColumn{table: "traffic_evidence_snapshots", col: "req_head"}
	colEvRespHead = secretColumn{table: "traffic_evidence_snapshots", col: "resp_head"}

	// Capture-proxy rewrite rules: an action may carry a token, a matcher a header value.
	colRewriteMatchers = secretColumn{table: "traffic_rewrite_rules", col: "matchers", json: true}
	colRewriteActions  = secretColumn{table: "traffic_rewrite_rules", col: "actions", json: true}
	// Capture-proxy tampering hooks and their version history: source may carry hardcoded secrets.
	colHookMatchers    = secretColumn{table: "traffic_tamper_hooks", col: "matchers", json: true}
	colHookSource      = secretColumn{table: "traffic_tamper_hooks", col: "source"}
	colHookVerMatchers = secretColumn{table: "traffic_tamper_hook_versions", col: "matchers", json: true}
	colHookVerSource   = secretColumn{table: "traffic_tamper_hook_versions", col: "source"}
	// Task auth session profiles and OOB callbacks: cookies, headers, refresh recipes, and raw OOB requests.
	colAuthCookies       = secretColumn{table: "task_auth_profiles", col: "cookies_enc"}
	colAuthHeaders       = secretColumn{table: "task_auth_profiles", col: "headers_enc"}
	colAuthRefreshRecipe = secretColumn{table: "task_auth_profiles", col: "refresh_recipe_enc"}
	colOOBRawRequest     = secretColumn{table: "oob_interactions", col: "raw_request_enc"}
	secretColumns        = append([]secretColumn{colLLMKey, colLLMProxy, colMCPEnv, colCredPass, colNotifConfig, colToolExec, colAssetAuth, colEvReqHead, colEvRespHead, colRewriteMatchers, colRewriteActions, colHookMatchers, colHookSource, colHookVerMatchers, colHookVerSource, colOAuthAccess, colOAuthRefresh, colOAuthIDToken, colAuthCookies, colAuthHeaders, colAuthRefreshRecipe, colOOBRawRequest}, secretSettingColumns()...)
)

// secretSettingKeys are the settings stored encrypted, AAD "settings.<key>".
// Every other setting stays in clear.
var secretSettingKeys = []string{"brave_search_api_key", "tavily_search_api_key", "keenable_search_api_key", "web_search_proxy", "global_proxy"}

func secretSettingColumns() []secretColumn {
	out := make([]secretColumn, 0, len(secretSettingKeys))
	for _, k := range secretSettingKeys {
		out = append(out, secretColumn{table: "settings", col: "value", setting: k})
	}
	return out
}

// secretSetting returns the secret column of a settings key, ok=false when the
// key is stored in clear.
func secretSetting(key string) (secretColumn, bool) {
	for _, c := range secretColumns {
		if c.setting != "" && c.setting == key {
			return c, true
		}
	}
	return secretColumn{}, false
}

type secretBox struct{ aead cipher.AEAD }

var activeSecretBox atomic.Pointer[secretBox]

// trafficTraceDomain separates the rewrite-trace fingerprint key from the
// secret key it is derived from.
const trafficTraceDomain = "artex-traffic-trace"

var trafficTraceKey atomic.Pointer[[]byte]

// TrafficTraceKey returns the instance sub-key that fingerprints the sensitive
// values of the capture proxy's rewrite trace: HMAC-SHA256 of the domain under
// the secret key. Nil until InitSecrets ran. It lives in memory only: it is
// never written to the database, the trace or an archive.
func TrafficTraceKey() []byte {
	if k := trafficTraceKey.Load(); k != nil {
		return *k
	}
	return nil
}

func deriveSubKey(key []byte, domain string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(domain))
	return m.Sum(nil)
}

func newSecretBox(key []byte) (*secretBox, error) { // key: 32 bytes, see parseSecretKey
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	return &secretBox{aead}, err
}

func isEncrypted(v string) bool { return strings.HasPrefix(v, secretPrefix) }

func (b *secretBox) encrypt(aad, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return secretPrefix + base64.StdEncoding.EncodeToString(b.aead.Seal(nonce, nonce, []byte(plain), []byte(aad))), nil
}

func (b *secretBox) decrypt(aad, v string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(v, secretPrefix))
	n := b.aead.NonceSize()
	if err != nil || len(raw) < n {
		return "", fmt.Errorf("decrypt %s: malformed ciphertext", aad)
	}
	plain, err := b.aead.Open(nil, raw[:n], raw[n:], []byte(aad))
	if err != nil {
		return "", fmt.Errorf("decrypt %s: authentication failed (wrong key or altered value)", aad)
	}
	return string(plain), nil
}

// sealedJSON returns the ciphertext of a {"__artex_enc":"enc:v1:..."} envelope.
func sealedJSON(raw string) (string, bool) {
	if !strings.Contains(raw, `"`+sealedJSONKey+`"`) {
		return "", false
	}
	var m map[string]json.RawMessage
	var s string
	if json.Unmarshal([]byte(raw), &m) != nil || len(m) != 1 || json.Unmarshal(m[sealedJSONKey], &s) != nil || !isEncrypted(s) {
		return "", false
	}
	return s, true
}

func isSealed(c secretColumn, v string) bool {
	if c.json {
		_, ok := sealedJSON(v)
		return ok
	}
	return isEncrypted(v)
}

// seal encrypts one column value. JSON is canonicalized first; an empty object
// or null stays as is, and a top-level key named like the envelope is refused.
func (b *secretBox) seal(c secretColumn, v string) (string, error) {
	if !c.json {
		return b.encrypt(c.aad(), v)
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(v)))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return "", fmt.Errorf("%s: invalid JSON", c.aad())
	}
	m, isObject := parsed.(map[string]any)
	if _, reserved := m[sealedJSONKey]; reserved {
		return "", fmt.Errorf("%s: key %q is reserved", c.aad(), sealedJSONKey)
	}
	if parsed == nil || (isObject && len(m) == 0) {
		return v, nil // {} or null: nothing to hide
	}
	canon, err := json.Marshal(parsed)
	if err != nil {
		return "", err
	}
	enc, err := b.encrypt(c.aad(), string(canon))
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(map[string]string{sealedJSONKey: enc})
	return string(out), err
}

func (b *secretBox) open(c secretColumn, v string) (string, error) {
	if c.json {
		v, _ = sealedJSON(v)
	}
	return b.decrypt(c.aad(), v)
}

var errNoSecretKey = errors.New("secrets at rest: key not initialized")

// sealSecret encrypts a value before it is written to column c.
func sealSecret(c secretColumn, v string) (string, error) {
	if b := activeSecretBox.Load(); b != nil {
		return b.seal(c, v)
	}
	return "", errNoSecretKey
}

// openSecret decrypts a value read from column c. A value that is not sealed is
// a legacy plaintext row (the startup backfill encrypts those) and passes through.
func openSecret(c secretColumn, v string) (string, error) {
	if !isSealed(c, v) {
		return v, nil
	}
	if b := activeSecretBox.Load(); b != nil {
		return b.open(c, v)
	}
	return "", errNoSecretKey
}

// parseSecretKey accepts 32 bytes encoded as base64 or hex.
func parseSecretKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if k, err := base64.StdEncoding.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	if k, err := hex.DecodeString(s); err == nil && len(k) == 32 {
		return k, nil
	}
	return nil, errors.New("must be 32 bytes, base64 or hex encoded")
}

// InitSecrets loads the key (ARTEX_SECRET_KEY, else keyDir/secret.key, else a new
// one, refused when encrypted data exists) and encrypts legacy plaintext, under
// the schema advisory lock so concurrent instances backfill once.
func (d *DB) InitSecrets(keyDir string) error {
	ctx := context.Background()
	return withSchemaMigrationLock(ctx, d.DB, func(conn *sql.Conn) error {
		key, err := loadSecretKey(ctx, conn, keyDir)
		if err != nil {
			return err
		}
		box, err := newSecretBox(key)
		if err != nil {
			return err
		}
		// A key other than the one that sealed the data fails here, at startup.
		for _, c := range secretColumns {
			var v string
			err := conn.QueryRowContext(ctx, c.sampleCiphertextQuery()).Scan(&v)
			if err == nil {
				_, err = box.decrypt(c.aad(), v)
			}
			if err != nil && err != sql.ErrNoRows {
				return fmt.Errorf("secret key check: %w", err)
			}
		}
		var snapV string
		err = conn.QueryRowContext(ctx, `SELECT elem->>'`+sealedJSONKey+`' FROM finding_retests,
			jsonb_array_elements(CASE WHEN jsonb_typeof(snapshot->'assets')='array' THEN snapshot->'assets' ELSE '[]'::jsonb END) AS a,
			jsonb_array_elements(CASE WHEN jsonb_typeof(a)='object' AND jsonb_typeof(a->'auth')='array' THEN a->'auth' ELSE '[]'::jsonb END) AS elem
			WHERE jsonb_typeof(elem)='object' AND elem->>'`+sealedJSONKey+`' LIKE 'enc:v1:%' LIMIT 1`).Scan(&snapV)
		if err == nil {
			_, err = box.decrypt(colAssetAuth.aad(), snapV)
		}
		if err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("secret key check: %w", err)
		}
		n, err := backfillSecrets(ctx, conn, box)
		if err != nil {
			return err
		}
		log.Printf("[secrets] at-rest encryption ready; backfill encrypted %d plaintext value(s)", n)
		activeSecretBox.Store(box)
		sub := deriveSubKey(key, trafficTraceDomain)
		trafficTraceKey.Store(&sub)
		return nil
	})
}

func loadSecretKey(ctx context.Context, conn *sql.Conn, keyDir string) ([]byte, error) {
	if v := strings.TrimSpace(os.Getenv(secretKeyEnv)); v != "" {
		k, err := parseSecretKey(v)
		if err != nil {
			return nil, fmt.Errorf("%s %w", secretKeyEnv, err)
		}
		return k, nil
	}
	path := filepath.Join(keyDir, secretKeyFile)
	if data, err := os.ReadFile(path); err == nil {
		k, err := parseSecretKey(string(data))
		if err != nil {
			return nil, fmt.Errorf("secret key %s %w", path, err)
		}
		return k, nil
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret key: %w", err)
	}
	var parts []string
	for _, c := range secretColumns {
		parts = append(parts, c.countEncryptedExpr())
	}
	parts = append(parts, `(SELECT count(*) FROM finding_retests,
		jsonb_array_elements(CASE WHEN jsonb_typeof(snapshot->'assets')='array' THEN snapshot->'assets' ELSE '[]'::jsonb END) AS a,
		jsonb_array_elements(CASE WHEN jsonb_typeof(a)='object' AND jsonb_typeof(a->'auth')='array' THEN a->'auth' ELSE '[]'::jsonb END) AS elem
		WHERE jsonb_typeof(elem)='object' AND elem->>'`+sealedJSONKey+`' LIKE 'enc:v1:%')`)
	var n int64
	if err := conn.QueryRowContext(ctx, `SELECT `+strings.Join(parts, "+")).Scan(&n); err != nil {
		return nil, err
	}
	if n > 0 {
		return nil, fmt.Errorf("the database holds %d encrypted secret(s) but no key is available: set %s or restore %s (refusing to generate a new key over encrypted data)", n, secretKeyEnv, path)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret key dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never overwrite a key
	if err != nil {
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	if _, err = f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err == nil {
		err = f.Close()
	}
	if err != nil {
		f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	log.Printf("[secrets] new secret key written to %s", path)
	return key, nil
}

// backfillSecrets encrypts every plaintext value once; sealed values are
// skipped, so it is idempotent. Each UPDATE matches the value it read, so a
// concurrent write is never overwritten.
func backfillSecrets(ctx context.Context, conn *sql.Conn, box *secretBox) (int, error) {
	total := 0
	for _, c := range secretColumns {
		if c.jsonArray {
			n, err := backfillJSONArraySecrets(ctx, conn, box, c)
			total += n
			if err != nil {
				return total, err
			}
			continue
		}
		var ids []any // int64 ids, or the settings key
		var olds, news []string
		rows, err := conn.QueryContext(ctx, `SELECT `+c.idCol()+`, `+c.col+`::text FROM `+c.table+` WHERE `+c.col+` IS NOT NULL`+c.rowFilter())
		if err != nil {
			return total, err
		}
		for rows.Next() {
			var id any
			var old string
			if err = rows.Scan(&id, &old); err != nil {
				break
			}
			if isSealed(c, old) {
				continue
			}
			nv, serr := box.seal(c, old)
			if serr != nil {
				err = fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, serr)
				break
			}
			if isSealed(c, nv) { // empty values stay as they are
				ids, olds, news = append(ids, id), append(olds, old), append(news, nv)
			}
		}
		rows.Close()
		if err == nil {
			err = rows.Err()
		}
		if err != nil {
			return total, err
		}
		cast := ""
		if c.json {
			cast = "::jsonb"
		}
		for i, id := range ids {
			res, err := conn.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.col+`=$1`+cast+` WHERE `+c.idCol()+`=$2 AND `+c.col+`::text=$3`, news[i], id, olds[i])
			if err != nil {
				return total, fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				total++
			}
		}
	}
	n, err := backfillRetestSnapshotSecrets(ctx, conn, box)
	total += n
	if err != nil {
		return total, err
	}
	return total, nil
}

func backfillRetestSnapshotSecrets(ctx context.Context, conn *sql.Conn, box *secretBox) (int, error) {
	type rowItem struct {
		id      int64
		oldText string
		newJSON string
	}
	var updates []rowItem
	rows, err := conn.QueryContext(ctx, `SELECT id, snapshot::text FROM finding_retests WHERE snapshot IS NOT NULL AND snapshot ? 'assets'`)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id int64
		var oldText string
		if err = rows.Scan(&id, &oldText); err != nil {
			break
		}
		sealed, changed, serr := sealRetestSnapshotAuth(json.RawMessage(oldText), box)
		if serr != nil {
			err = fmt.Errorf("backfill finding_retests.snapshot id=%d: %w", id, serr)
			break
		}
		if changed {
			updates = append(updates, rowItem{
				id:      id,
				oldText: oldText,
				newJSON: string(sealed),
			})
		}
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		return 0, err
	}
	total := 0
	for _, u := range updates {
		res, err := conn.ExecContext(ctx, `UPDATE finding_retests SET snapshot=$1::jsonb WHERE id=$2 AND snapshot::text=$3`, u.newJSON, u.id, u.oldText)
		if err != nil {
			return total, fmt.Errorf("backfill finding_retests.snapshot id=%d: %w", u.id, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			total++
		}
	}
	return total, nil
}

func backfillJSONArraySecrets(ctx context.Context, conn *sql.Conn, box *secretBox, c secretColumn) (int, error) {
	type rowItem struct {
		id      any
		oldText string
		newLit  string
	}
	var updates []rowItem
	rows, err := conn.QueryContext(ctx, `SELECT `+c.idCol()+`, array_to_json(`+c.col+`)::text, `+c.col+`::text FROM `+c.table+` WHERE `+c.col+` IS NOT NULL AND cardinality(`+c.col+`) > 0`+c.rowFilter())
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var id any
		var arrJSON, rawText string
		if err = rows.Scan(&id, &arrJSON, &rawText); err != nil {
			break
		}
		var elems []json.RawMessage
		if err = json.Unmarshal([]byte(arrJSON), &elems); err != nil {
			err = fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, err)
			break
		}
		sealedElems := make([]string, len(elems))
		changed := false
		for i, raw := range elems {
			s := string(raw)
			if isSealed(c, s) {
				sealedElems[i] = s
				continue
			}
			nv, serr := box.seal(c, s)
			if serr != nil {
				err = fmt.Errorf("backfill %s id=%v: %w", c.aad(), id, serr)
				break
			}
			sealedElems[i] = nv
			if isSealed(c, nv) {
				changed = true
			}
		}
		if err != nil {
			break
		}
		if changed {
			updates = append(updates, rowItem{
				id:      id,
				oldText: rawText,
				newLit:  formatJSONBArrayRaw(sealedElems),
			})
		}
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		return 0, err
	}
	total := 0
	for _, u := range updates {
		res, err := conn.ExecContext(ctx, `UPDATE `+c.table+` SET `+c.col+`=$1::jsonb[] WHERE `+c.idCol()+`=$2 AND `+c.col+`::text=$3`, u.newLit, u.id, u.oldText)
		if err != nil {
			return total, fmt.Errorf("backfill %s id=%v: %w", c.aad(), u.id, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			total++
		}
	}
	return total, nil
}
