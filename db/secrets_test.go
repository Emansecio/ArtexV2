package db

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/oauth"
)

var testSecretKey = []byte("0123456789abcdef0123456789abcdef")

func TestSecretBoxCrypto(t *testing.T) {
	b, _ := newSecretBox(testSecretKey)
	c1, err := b.encrypt("t.c", "hunter2")
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := b.encrypt("t.c", "hunter2")
	if !isEncrypted(c1) || isEncrypted("hunter2") || c1 == c2 || strings.Contains(c1, "hunter2") {
		t.Fatalf("want distinct enc:v1: ciphertexts, got %q %q", c1, c2)
	}
	if p, err := b.decrypt("t.c", c1); err != nil || p != "hunter2" {
		t.Fatalf("round trip: %q %v", p, err)
	}
	if _, err := b.decrypt("t.other", c1); err == nil {
		t.Fatal("wrong AAD must fail")
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(c1, secretPrefix))
	raw[len(raw)-1] ^= 1
	if _, err := b.decrypt("t.c", secretPrefix+base64.StdEncoding.EncodeToString(raw)); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	if v, _ := b.encrypt("t.c", ""); v != "" {
		t.Fatal("empty must stay empty")
	}
	sealed, err := b.seal(colMCPEnv, `{"b":1, "a":"tok"}`)
	if err != nil || !isSealed(colMCPEnv, sealed) || strings.Contains(sealed, "tok") {
		t.Fatalf("not sealed: %s %v", sealed, err)
	}
	if p, err := b.open(colMCPEnv, sealed); err != nil || p != `{"a":"tok","b":1}` {
		t.Fatalf("canonical JSON round trip: %q %v", p, err)
	}
	if _, err := b.seal(colMCPEnv, `{"__artex_enc":"x"}`); err == nil {
		t.Fatal("reserved key must be refused")
	}
	if out, _ := b.seal(colMCPEnv, `{}`); out != `{}` {
		t.Fatalf("empty object must stay empty, got %s", out)
	}
}

type secretRows struct{ llm, mcp, cred, ch, task int64 }

var plainSecrets = []string{"sk-plain-llm", "mcp-plain-tok", "plain-pass", "hook-plain-secret", "llmproxy-plain-pass",
	"brave-plain", "tavily-plain", "keenable-plain", "wsproxy-plain-pass", "gproxy-plain-pass"}

// secretSettingValues are the five secret settings written by the fixture.
var secretSettingValues = map[string]string{
	"brave_search_api_key":    "brave-plain",
	"tavily_search_api_key":   "tavily-plain",
	"keenable_search_api_key": "keenable-plain",
	"web_search_proxy":        "socks5://u:wsproxy-plain-pass@ws.example:1080",
	"global_proxy":            "http://u:gproxy-plain-pass@gp.example:3128",
}

const llmProxyPlain = "http://u:llmproxy-plain-pass@llm-proxy.example:3128"

const deleteSecretSettings = `DELETE FROM settings WHERE key IN ('brave_search_api_key','tavily_search_api_key','keenable_search_api_key','web_search_proxy','global_proxy')`

// secretFixture writes one secret to each location, through the db API or, for
// a legacy database, as raw plaintext SQL.
func secretFixture(t *testing.T, d *DB, legacy bool) (r secretRows) {
	t.Helper()
	task, err := d.CreateTask("secrets at rest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	r.task = task.ID
	t.Cleanup(func() {
		_ = d.DeleteTask(r.task)
		d.Exec(`DELETE FROM llm_profiles WHERE id=$1`, r.llm)
		d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, r.mcp)
		d.Exec(`DELETE FROM notification_channels WHERE id=$1`, r.ch)
		d.Exec(deleteSecretSettings)
	})
	env, cfg := `{"Authorization":"mcp-plain-tok"}`, `{"url":"https://h.example","headers":{"X":"hook-plain-secret"}}`
	if legacy {
		ins := func(id *int64, q string, args ...any) {
			if err := d.QueryRow(q, args...).Scan(id); err != nil {
				t.Fatal(err)
			}
		}
		ins(&r.llm, `INSERT INTO llm_profiles(name,format,model,api_key,proxy) VALUES ('t-sec','openai','m','sk-plain-llm',$1) RETURNING id`, llmProxyPlain)
		for k, v := range secretSettingValues {
			if _, err := d.Exec(`INSERT INTO settings(key,value) VALUES ($1,$2)`, k, v); err != nil {
				t.Fatal(err)
			}
		}
		ins(&r.mcp, `INSERT INTO mcp_servers(name,transport,env) VALUES ('t-sec','http',$1) RETURNING id`, env)
		ins(&r.cred, `INSERT INTO task_credentials(task_id,domain,username,password) VALUES ($1,'x.example','u','plain-pass') RETURNING id`, r.task)
		ins(&r.ch, `INSERT INTO notification_channels(name,kind,config) VALUES ('t-sec','webhook',$1) RETURNING id`, cfg)
		return r
	}
	r.llm, err = d.SaveProfile(&LLMProfile{Name: "t-sec", Format: "openai", Model: "m", APIKey: "sk-plain-llm", Proxy: llmProxyPlain})
	for k, v := range secretSettingValues {
		if err == nil {
			err = d.SetSetting(k, v)
		}
	}
	if err == nil {
		r.mcp, err = d.SaveMCP(&MCPServer{Name: "t-sec", Transport: "http", Env: json.RawMessage(env)})
	}
	if err == nil {
		var c TaskCredential
		c, err = d.UpsertTaskCredential(r.task, TaskCredentialInput{Domain: "x.example", Username: "u", Password: "plain-pass"})
		r.cred = c.ID
	}
	if err == nil {
		r.ch, err = d.SaveNotificationChannel(context.Background(), &NotificationChannel{Name: "t-sec", Kind: "webhook", Config: json.RawMessage(cfg)})
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// rawSecrets reads the secret columns and settings as stored in PostgreSQL.
func rawSecrets(t *testing.T, d *DB, r secretRows) string {
	t.Helper()
	var a, b, c, e, px string
	if err := d.QueryRow(`SELECT (SELECT api_key FROM llm_profiles WHERE id=$1), (SELECT env::text FROM mcp_servers WHERE id=$2),
(SELECT password FROM task_credentials WHERE id=$3), (SELECT config::text FROM notification_channels WHERE id=$4),
(SELECT proxy FROM llm_profiles WHERE id=$1)`,
		r.llm, r.mcp, r.cred, r.ch).Scan(&a, &b, &c, &e, &px); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(a) || !isSealed(colMCPEnv, b) || !isEncrypted(c) || !isSealed(colNotifConfig, e) || !isEncrypted(px) {
		t.Fatal("a stored secret is not encrypted")
	}
	vals := []string{a, b, c, e, px}
	for _, k := range secretSettingKeys {
		var v string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, k).Scan(&v); err != nil || !isEncrypted(v) {
			t.Fatalf("setting %s not encrypted at rest (%v)", k, err)
		}
		vals = append(vals, v)
	}
	all := strings.Join(vals, "|")
	for _, p := range plainSecrets {
		if strings.Contains(all, p) {
			t.Fatalf("plaintext %q found at rest", p)
		}
	}
	return all
}

// assertPlainReads checks that every db read path returns the decrypted secret.
func assertPlainReads(t *testing.T, d *DB, r secretRows) {
	t.Helper()
	got := ""
	if p, err := d.ProfileByID(r.llm); err == nil && p != nil {
		got += p.APIKey + p.Proxy
	}
	if ps, err := d.ListProfiles(); err == nil {
		for _, p := range ps {
			if p.ID == r.llm && p.Proxy != llmProxyPlain {
				t.Fatalf("ListProfiles proxy %q not decrypted", p.Proxy)
			}
		}
	}
	for k, want := range secretSettingValues {
		if v, ok, err := d.GetSetting(k); err != nil || !ok || v != want {
			t.Fatalf("GetSetting(%s) = %q %v %v", k, v, ok, err)
		}
		got += want
	}
	ms, _ := d.ListMCP()
	for _, m := range ms {
		if m.ID == r.mcp {
			got += string(m.Env)
		}
	}
	if creds, err := d.TaskCredentials(r.task); err == nil && len(creds) == 1 {
		got += creds[0].Password
	}
	if ch, err := d.NotificationChannelByID(context.Background(), r.ch); err == nil {
		got += string(ch.Config)
	}
	for _, p := range plainSecrets {
		if !strings.Contains(got, p) {
			t.Fatalf("%q not read back in clear", p)
		}
	}
}

func TestSecretsAtRestWriteRead(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() }) // after the fixture cleanup
	r := secretFixture(t, d, false)
	rawSecrets(t, d, r)
	assertPlainReads(t, d, r)
	if _, err := d.SaveMCP(&MCPServer{Name: "t-sec-reserved", Transport: "http", Env: json.RawMessage(`{"__artex_enc":"x"}`)}); err == nil {
		t.Fatal("reserved key must be refused on write")
	}
}

func TestSecretsBackfillLegacyAndKeyChecks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() }) // after the fixture cleanup
	r := secretFixture(t, d, true)
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	first := rawSecrets(t, d, r)
	assertPlainReads(t, d, r)
	if err := d.InitSecrets(t.TempDir()); err != nil || rawSecrets(t, d, r) != first {
		t.Fatalf("second backfill must leave ciphertexts untouched (%v)", err)
	}

	// Encrypted data, no env key, no key file: refuse, and write no new key.
	t.Setenv(secretKeyEnv, "")
	dir := t.TempDir()
	if err := d.InitSecrets(dir); err == nil || !strings.Contains(err.Error(), "no key is available") {
		t.Fatalf("want refusal without a key, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, secretKeyFile)); !os.IsNotExist(err) {
		t.Fatal("a new key was generated over encrypted data")
	}
	t.Setenv(secretKeyEnv, hex.EncodeToString([]byte("ffffffffffffffffffffffffffffffff")))
	if err := d.InitSecrets(dir); err == nil || !strings.Contains(err.Error(), "secret key check") {
		t.Fatalf("want wrong-key refusal, got %v", err)
	}
	assertPlainReads(t, d, r) // the active key is unchanged

	// The no-key refusal counts the four encrypted settings.
	t.Setenv(secretKeyEnv, "")
	withSettings := encryptedCount(t, d, dir)
	if _, err := d.Exec(deleteSecretSettings); err != nil {
		t.Fatal(err)
	}
	if n := encryptedCount(t, d, dir); withSettings-n != len(secretSettingKeys) {
		t.Fatalf("no-key refusal counted %d then %d encrypted values; the settings must count", withSettings, n)
	}

	// A setting sealed under another key fails the startup key check.
	other, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	v, _ := other.encrypt("settings.global_proxy", "http://other.example:3128")
	if _, err := d.Exec(`INSERT INTO settings(key,value) VALUES ('global_proxy',$1)`, v); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err == nil || !strings.Contains(err.Error(), "settings.global_proxy") {
		t.Fatalf("want a key-check failure on settings.global_proxy, got %v", err)
	}
	if _, err := d.Exec(deleteSecretSettings); err != nil {
		t.Fatal(err)
	}
}

// encryptedCount reads the encrypted-value count from the no-key refusal.
func encryptedCount(t *testing.T, d *DB, dir string) int {
	t.Helper()
	err := d.InitSecrets(dir)
	var n int
	if err == nil {
		t.Fatal("want a no-key refusal")
	}
	if _, serr := fmt.Sscanf(err.Error(), "the database holds %d encrypted", &n); serr != nil {
		t.Fatalf("refusal %q: %v", err, serr)
	}
	return n
}

// Secret settings: empty stays empty, InsertSettingIfAbsent encrypts, other
// settings stay in clear; an empty LLM proxy stays empty.
func TestSecretSettingsEmptyAndClear(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() {
		d.Exec(deleteSecretSettings)
		d.Exec(`DELETE FROM settings WHERE key='t_sec_clear'`)
		d.Exec(`DELETE FROM llm_profiles WHERE name='t-sec-noproxy'`)
		d.Close()
	})
	raw := func(k string) string {
		var v string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, k).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := d.SetSetting("global_proxy", ""); err != nil || raw("global_proxy") != "" {
		t.Fatalf("empty secret setting must stay empty (%v)", err)
	}
	if ok, err := d.InsertSettingIfAbsent("tavily_search_api_key", "tavily-insert"); err != nil || !ok || !isEncrypted(raw("tavily_search_api_key")) {
		t.Fatalf("InsertSettingIfAbsent must encrypt a secret setting (%v %v)", ok, err)
	}
	if v, _, err := d.GetSetting("tavily_search_api_key"); err != nil || v != "tavily-insert" {
		t.Fatalf("read back %q %v", v, err)
	}
	if err := d.SetSetting("t_sec_clear", "visible"); err != nil || raw("t_sec_clear") != "visible" {
		t.Fatalf("a non-secret setting must stay in clear (%v)", err)
	}
	id, err := d.SaveProfile(&LLMProfile{Name: "t-sec-noproxy", Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	var px *string
	if err := d.QueryRow(`SELECT proxy FROM llm_profiles WHERE id=$1`, id).Scan(&px); err != nil || px != nil {
		t.Fatalf("empty proxy stored as %v (%v), want NULL", px, err)
	}
	if p, err := d.ProfileByID(id); err != nil || p.Proxy != "" {
		t.Fatalf("empty proxy read back as %q (%v)", p.Proxy, err)
	}
}

// TestOAuthIDTokenEncryptedAtRestAndBackfill verifies DB-004:
// oauth_credentials.id_token is encrypted at rest with colOAuthIDToken AAD on
// write, decrypted on read, backfilled from legacy plaintext in InitSecrets,
// counted by no-key refusal, and validated during startup key checks.
func TestOAuthIDTokenEncryptedAtRestAndBackfill(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	const provider = "t-sec-oauth-idtoken"
	const plainAccess = "oauth-access-secret"
	const plainRefresh = "oauth-refresh-secret"
	const plainID = "eyJhbGciOiJSUzI1NiJ9.oauth-idtoken-secret.sig"
	t.Cleanup(func() { _ = d.DeleteOAuthCredential(provider) })

	if err := d.UpsertOAuthCredential(&oauth.Credential{
		Provider:     provider,
		ClientID:     "cid",
		AccessToken:  plainAccess,
		RefreshToken: plainRefresh,
		IDToken:      plainID,
	}); err != nil {
		t.Fatal(err)
	}

	var rawAccess, rawRefresh, rawID string
	if err := d.QueryRow(`SELECT access_token, refresh_token, id_token FROM oauth_credentials WHERE provider=$1`, provider).
		Scan(&rawAccess, &rawRefresh, &rawID); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawAccess) || !isEncrypted(rawRefresh) || !isEncrypted(rawID) {
		t.Fatalf("oauth tokens not encrypted at rest: access=%q refresh=%q id=%q", rawAccess, rawRefresh, rawID)
	}
	if strings.Contains(rawID, plainID) {
		t.Fatalf("plaintext id_token stored at rest: %q", rawID)
	}

	got, err := d.GetOAuthCredential(provider)
	if err != nil || got == nil {
		t.Fatalf("GetOAuthCredential: %+v err=%v", got, err)
	}
	if got.AccessToken != plainAccess || got.RefreshToken != plainRefresh || got.IDToken != plainID {
		t.Fatalf("GetOAuthCredential mismatch: got=%+v", got)
	}

	// Empty id_token stays empty.
	if err := d.UpsertOAuthCredential(&oauth.Credential{Provider: provider, AccessToken: plainAccess, IDToken: ""}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT id_token FROM oauth_credentials WHERE provider=$1`, provider).Scan(&rawID); err != nil || rawID != "" {
		t.Fatalf("empty id_token stored as %q (%v), want empty", rawID, err)
	}

	// Legacy plaintext id_token is sealed by InitSecrets backfill idempotently.
	if _, err := d.Exec(`UPDATE oauth_credentials SET id_token=$1 WHERE provider=$2`, plainID, provider); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT id_token FROM oauth_credentials WHERE provider=$1`, provider).Scan(&rawID); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawID) || strings.Contains(rawID, plainID) {
		t.Fatalf("backfill did not seal legacy id_token: %q", rawID)
	}
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var rawID2 string
	if err := d.QueryRow(`SELECT id_token FROM oauth_credentials WHERE provider=$1`, provider).Scan(&rawID2); err != nil || rawID2 != rawID {
		t.Fatalf("second backfill rewrote id_token ciphertext: %q -> %q (%v)", rawID, rawID2, err)
	}

	// Wrong-key ciphertext fails GetOAuthCredential and InitSecrets naming oauth_credentials.id_token.
	other, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	badID, _ := other.encrypt(colOAuthIDToken.aad(), plainID)
	if _, err := d.Exec(`UPDATE oauth_credentials SET id_token=$1 WHERE provider=$2`, badID, provider); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetOAuthCredential(provider); err == nil || !strings.Contains(err.Error(), colOAuthIDToken.aad()) {
		t.Fatalf("expected decrypt error naming %s, got %v", colOAuthIDToken.aad(), err)
	}
	if err := d.InitSecrets(t.TempDir()); err == nil || !strings.Contains(err.Error(), colOAuthIDToken.aad()) {
		t.Fatalf("expected startup key-check error naming %s, got %v", colOAuthIDToken.aad(), err)
	}
}

// TestAssetAuthEncryptedAtRestDedupBackfillAndArchive verifies DB-005:
// assets.auth (JSONB[]) is encrypted at rest on UpsertHTTPService and
// UpsertOtherService, deduplicates identical auth entries across upserts
// despite random AES-GCM nonces, decrypts in scanAssets, backfills legacy
// plaintext rows in InitSecrets, and seals legacy archives on restore.
func TestAssetAuthEncryptedAtRestDedupBackfillAndArchive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	as := d.Assets()
	const host = "auth-secrets-db005.example"
	const httpURL = "https://" + host + "/panel"
	const secretPass = "asset-auth-super-secret"
	const secretToken = "asset-auth-bearer-token"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1 OR url=$2`, host, httpURL)
	})

	auth1 := map[string]any{"type": "basic", "username": "admin", "password": secretPass}
	auth2 := map[string]any{"type": "bearer", "token": secretToken}

	// UpsertHTTPService seals auth at rest and deduplicates repeated upserts.
	httpID, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: httpURL, Auth: []map[string]any{auth1, auth1}})
	if err != nil {
		t.Fatal(err)
	}
	httpID2, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: httpURL, Auth: []map[string]any{auth1}})
	if err != nil || httpID2 != httpID {
		t.Fatalf("second HTTP upsert: id=%d want %d err=%v", httpID2, httpID, err)
	}
	if _, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: httpURL, Auth: []map[string]any{auth2}}); err != nil {
		t.Fatal(err)
	}

	var rawAuth string
	if err := d.QueryRow(`SELECT array_to_json(auth)::text FROM assets WHERE id=$1`, httpID).Scan(&rawAuth); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawAuth, secretPrefix) || strings.Contains(rawAuth, secretPass) || strings.Contains(rawAuth, secretToken) {
		t.Fatalf("assets.auth not encrypted at rest: %s", rawAuth)
	}
	var rawElems []json.RawMessage
	if err := json.Unmarshal([]byte(rawAuth), &rawElems); err != nil || len(rawElems) != 2 {
		t.Fatalf("expected 2 deduplicated sealed auth elements, got %d: %s", len(rawElems), rawAuth)
	}

	gotAssets, err := as.GetByIDs([]int64{httpID})
	if err != nil || len(gotAssets) != 1 || len(gotAssets[0].Auth) != 2 {
		t.Fatalf("GetByIDs decrypted auth: %+v err=%v", gotAssets, err)
	}
	if gotAssets[0].Auth[0]["password"] != secretPass || gotAssets[0].Auth[1]["token"] != secretToken {
		t.Fatalf("unexpected decrypted HTTP auth: %+v", gotAssets[0].Auth)
	}

	// Reserved key is refused on write.
	if _, err := as.UpsertHTTPService(UpsertHTTPServiceReq{URL: httpURL, Auth: []map[string]any{{sealedJSONKey: "x"}}}); err == nil {
		t.Fatal("reserved key must be refused in assets.auth")
	}

	// UpsertOtherService also seals and deduplicates.
	otherID, err := as.UpsertOtherService(UpsertOtherServiceReq{Domain: host, Port: 2222, ServiceName: "ssh", Auth: []map[string]any{auth1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertOtherService(UpsertOtherServiceReq{Domain: host, Port: 2222, ServiceName: "ssh", Auth: []map[string]any{auth1}}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT array_to_json(auth)::text FROM assets WHERE id=$1`, otherID).Scan(&rawAuth); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawAuth, secretPrefix) || strings.Contains(rawAuth, secretPass) {
		t.Fatalf("other service assets.auth not encrypted at rest: %s", rawAuth)
	}
	otherAssets, err := as.GetByIDs([]int64{otherID})
	if err != nil || len(otherAssets) != 1 || len(otherAssets[0].Auth) != 1 || otherAssets[0].Auth[0]["password"] != secretPass {
		t.Fatalf("other service auth read back: %+v err=%v", otherAssets, err)
	}

	// Legacy plaintext assets.auth row is sealed by InitSecrets backfill idempotently.
	plainArr, _ := marshalJSONBArray([]map[string]any{auth1})
	if _, err := d.Exec(`UPDATE assets SET auth=$1::jsonb[] WHERE id=$2`, plainArr, otherID); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT array_to_json(auth)::text FROM assets WHERE id=$1`, otherID).Scan(&rawAuth); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawAuth, secretPrefix) || strings.Contains(rawAuth, secretPass) {
		t.Fatalf("backfill did not seal legacy assets.auth: %s", rawAuth)
	}
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	var rawAuth2 string
	if err := d.QueryRow(`SELECT array_to_json(auth)::text FROM assets WHERE id=$1`, otherID).Scan(&rawAuth2); err != nil || rawAuth2 != rawAuth {
		t.Fatalf("second backfill rewrote assets.auth ciphertext: %s -> %s (%v)", rawAuth, rawAuth2, err)
	}

	// Wrong-key sealed element fails read and InitSecrets startup check naming assets.auth.
	// Save and temporarily clear httpID's auth so otherID is the sole sealed row sampled by LIMIT 1.
	var savedHTTPAuth string
	if err := d.QueryRow(`SELECT auth::text FROM assets WHERE id=$1`, httpID).Scan(&savedHTTPAuth); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET auth='{}'::jsonb[] WHERE id=$1`, httpID); err != nil {
		t.Fatal(err)
	}
	otherBox, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	badElem, err := otherBox.seal(colAssetAuth, `{"type":"basic","password":"other"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET auth=$1::jsonb[] WHERE id=$2`, formatJSONBArrayRaw([]string{badElem}), otherID); err != nil {
		t.Fatal(err)
	}
	if _, err := as.GetByIDs([]int64{otherID}); err == nil || !strings.Contains(err.Error(), colAssetAuth.aad()) {
		t.Fatalf("expected decrypt failure naming %s, got %v", colAssetAuth.aad(), err)
	}
	if err := d.InitSecrets(t.TempDir()); err == nil || !strings.Contains(err.Error(), colAssetAuth.aad()) {
		t.Fatalf("expected startup key-check failure naming %s, got %v", colAssetAuth.aad(), err)
	}
	// Restore valid ciphertext on httpID and clear otherID before testing archive round-trip.
	if _, err := d.Exec(`UPDATE assets SET auth=$1::jsonb[] WHERE id=$2`, savedHTTPAuth, httpID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET auth='{}'::jsonb[] WHERE id=$1`, otherID); err != nil {
		t.Fatal(err)
	}

	// Archive restore seals legacy plaintext assets.auth and keeps sealed auth sealed once.
	rows := archivedAssetRows(t, d, httpID)
	if !strings.Contains(fmt.Sprint(rows[0]["auth"]), secretPrefix) || strings.Contains(fmt.Sprint(rows[0]["auth"]), secretPass) {
		t.Fatalf("exported archive leaked plaintext assets.auth: %v", rows[0]["auth"])
	}
	if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, httpID); err != nil {
		t.Fatal(err)
	}
	// Legacy plaintext archive entry should be sealed on restore.
	rows[0]["auth"] = []any{auth1}
	mapping := restoreArchivedAssets(t, d, 880000099, rows)
	restoredID := mapping[httpID]
	if err := d.QueryRow(`SELECT array_to_json(auth)::text FROM assets WHERE id=$1`, restoredID).Scan(&rawAuth); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawAuth, secretPrefix) || strings.Contains(rawAuth, secretPass) {
		t.Fatalf("restored legacy archive left assets.auth in clear: %s", rawAuth)
	}
	restoredAssets, err := as.GetByIDs([]int64{restoredID})
	if err != nil || len(restoredAssets) != 1 || len(restoredAssets[0].Auth) != 1 || restoredAssets[0].Auth[0]["password"] != secretPass {
		t.Fatalf("restored archive auth read back: %+v err=%v", restoredAssets, err)
	}
}

// TestFindingRetestSnapshotAuthBackfillAndArchiveRestore verifies DB2-04:
// legacy plaintext assets[].auth embedded in finding_retests.snapshot is sealed
// under colAssetAuth during InitSecrets backfill (idempotently and validating
// already-sealed entries) and during restoreFindingRetests on archive restore.
func TestFindingRetestSnapshotAuthBackfillAndArchiveRestore(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	const host = "retest-snap-db204.example"
	const httpURL = "https://" + host + "/admin"
	const secretPass = "retest-snap-super-secret"
	authPlain := map[string]any{"type": "basic", "username": "admin", "password": secretPass}

	task, err := d.CreateTask("retest snapshot secrets", "verify DB2-04", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assetID, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL:    httpURL,
		TaskID: task.ID,
		Auth:   []map[string]any{authPlain},
	})
	if err != nil {
		_ = d.DeleteTask(task.ID)
		t.Fatal(err)
	}
	findingID, err := d.AddFinding(task.ID, 0, "sqli", "retest auth finding", SeverityHigh, "summary", "poc", "worker", []int64{assetID})
	if err != nil {
		_ = d.DeleteTask(task.ID)
		t.Fatal(err)
	}
	retest, conv, created, err := d.CreateFindingRetest(t.Context(), findingID, "verify auth sealing")
	if err != nil || !created || retest == nil || conv == nil {
		_ = d.DeleteTask(task.ID)
		t.Fatalf("CreateFindingRetest: retest=%+v conv=%+v created=%v err=%v", retest, conv, created, err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID)
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1 OR url=$2`, host, httpURL)
	})

	// 1. Overwrite snapshot with legacy plaintext assets[].auth and verify InitSecrets backfills it.
	legacySnap, err := json.Marshal(map[string]any{
		"finding": map[string]any{"id": findingID},
		"assets": []map[string]any{
			{"id": assetID, "url": httpURL, "auth": []any{authPlain}},
		},
		"constraints": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE finding_retests SET snapshot=$1::jsonb WHERE id=$2`, string(legacySnap), retest.ID); err != nil {
		t.Fatal(err)
	}

	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets backfill: %v", err)
	}
	var rawSnap1 string
	if err := d.QueryRow(`SELECT snapshot::text FROM finding_retests WHERE id=$1`, retest.ID).Scan(&rawSnap1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rawSnap1, secretPrefix) || strings.Contains(rawSnap1, secretPass) {
		t.Fatalf("backfill left finding_retests.snapshot auth in clear: %s", rawSnap1)
	}
	loaded, err := d.FindingRetestForConversation(t.Context(), conv.ID)
	if err != nil || loaded == nil || !strings.Contains(string(loaded.Snapshot), secretPass) {
		t.Fatalf("FindingRetestForConversation did not decrypt auth: snap=%s err=%v", loaded.Snapshot, err)
	}

	// Second backfill must be idempotent and leave ciphertext untouched.
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("second InitSecrets: %v", err)
	}
	var rawSnap2 string
	if err := d.QueryRow(`SELECT snapshot::text FROM finding_retests WHERE id=$1`, retest.ID).Scan(&rawSnap2); err != nil {
		t.Fatal(err)
	}
	if rawSnap2 != rawSnap1 {
		t.Fatalf("second backfill rewrote finding_retests.snapshot ciphertext:\nbefore=%s\nafter=%s", rawSnap1, rawSnap2)
	}

	// Wrong-key sealed element in finding_retests.snapshot must fail InitSecrets.
	otherBox, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	badAuth, err := otherBox.seal(colAssetAuth, `{"type":"basic","password":"other"}`)
	if err != nil {
		t.Fatal(err)
	}
	badSnap := fmt.Sprintf(`{"finding":{"id":%d},"assets":[{"id":%d,"auth":[%s]}],"constraints":[]}`, findingID, assetID, badAuth)
	if _, err := d.Exec(`UPDATE finding_retests SET snapshot=$1::jsonb WHERE id=$2`, badSnap, retest.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.InitSecrets(t.TempDir()); err == nil || !strings.Contains(err.Error(), colAssetAuth.aad()) {
		t.Fatalf("expected wrong-key failure on finding_retests.snapshot naming %s, got %v", colAssetAuth.aad(), err)
	}
	// Restore valid sealed snapshot before archive round-trip test.
	if _, err := d.Exec(`UPDATE finding_retests SET snapshot=$1::jsonb WHERE id=$2`, rawSnap1, retest.ID); err != nil {
		t.Fatal(err)
	}

	// 2. Archive restore seals legacy plaintext assets[].auth in finding_retests.snapshot.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/db2-04.tar.zst", "sha", 1, 1); err != nil {
		t.Fatal(err)
	}

	// Replace archived finding_retests snapshot with legacy plaintext assets[].auth.
	retestRows, err := decodeArchiveRows(snapshot.Tables["finding_retests"])
	if err != nil || len(retestRows) != 1 {
		t.Fatalf("expected 1 archived finding_retests row, got %d err=%v", len(retestRows), err)
	}
	var legacyObj map[string]any
	if err := json.Unmarshal(legacySnap, &legacyObj); err != nil {
		t.Fatal(err)
	}
	retestRows[0]["snapshot"] = legacyObj
	snapshot.Tables["finding_retests"], err = json.Marshal(retestRows)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("RestoreTaskArchive with legacy retest snapshot: %v", err)
	}

	var restoredRawSnap string
	if err := d.QueryRow(`SELECT snapshot::text FROM finding_retests WHERE id=$1`, retest.ID).Scan(&restoredRawSnap); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(restoredRawSnap, secretPrefix) || strings.Contains(restoredRawSnap, secretPass) {
		t.Fatalf("restored legacy archive left finding_retests.snapshot auth in clear: %s", restoredRawSnap)
	}
	restoredRetest, err := d.FindingRetestForConversation(t.Context(), conv.ID)
	if err != nil || restoredRetest == nil || !strings.Contains(string(restoredRetest.Snapshot), secretPass) {
		t.Fatalf("restored finding retest did not decrypt auth: snap=%s err=%v", restoredRetest.Snapshot, err)
	}
}
