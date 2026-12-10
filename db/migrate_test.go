package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io/fs"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestLoadMigrationsValidation(t *testing.T) {
	ms, err := loadMigrations(fstest.MapFS{
		"0010_b.sql": {Data: []byte("SELECT 10;")},
		"0002_a.sql": {Data: []byte("SELECT 2;")},
		"README.md":  {Data: []byte("not a migration")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 || ms[0].version != 2 || ms[1].version != 10 {
		t.Fatalf("want versions [2 10], got %+v", ms)
	}
	sum := sha256.Sum256([]byte("SELECT 2;"))
	if ms[0].checksum != hex.EncodeToString(sum[:]) || ms[0].name != "0002_a.sql" {
		t.Fatalf("migration 0002 = %+v", ms[0])
	}

	for name, fsys := range map[string]fstest.MapFS{
		"bad name":          {"2_a.sql": {Data: []byte("SELECT 1;")}},
		"duplicate version": {"0001_a.sql": {Data: []byte("SELECT 1;")}, "0001_b.sql": {Data: []byte("SELECT 1;")}},
	} {
		if _, err := loadMigrations(fsys); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

// scratchDSN returns the DSN of a new, empty database named after the test
// database plus suffix, dropped again when the test ends.
func scratchDSN(t *testing.T, suffix string) string {
	t.Helper()
	u, err := url.Parse(testDSN(t))
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Skipf("DSN has no database name — skipping")
	}
	name := strings.TrimPrefix(u.Path, "/") + "_mig_" + suffix
	admin := *u
	admin.Path = "/postgres"
	conn, err := sql.Open("pgx", admin.String())
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	if err := conn.Ping(); err != nil {
		conn.Close()
		SkipPGUnavailable(t, err)
	}
	drop := func() error {
		_, err := conn.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`)
		return err
	}
	if err := drop(); err != nil {
		t.Fatalf("drop leftover %s: %v", name, err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("drop %s: %v", name, err)
		}
		conn.Close()
	})
	u.Path = "/" + name
	return u.String()
}

// withEmbedded returns the embedded migrations plus extra files.
func withEmbedded(t *testing.T, extra fstest.MapFS) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	for _, name := range []string{llmRecordsMigration, llmUsageMigration} {
		content, err := fs.ReadFile(migrationsFS(), name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: content}
	}
	for name, f := range extra {
		out[name] = f
	}
	return out
}

type appliedMigration struct {
	version        int
	name, checksum string
	appliedAt      time.Time
}

func readApplied(t *testing.T, d *DB) []appliedMigration {
	t.Helper()
	rows, err := d.Query(`SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []appliedMigration
	for rows.Next() {
		var m appliedMigration
		if err := rows.Scan(&m.version, &m.name, &m.checksum, &m.appliedAt); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// assertEmbeddedApplied checks that both LLM tables exist and that every
// embedded migration is recorded with the SHA-256 of its file.
func assertEmbeddedApplied(t *testing.T, d *DB) []appliedMigration {
	t.Helper()
	for _, table := range []string{"llm_records", "llm_usage", "llm_context", "traffic_tamper_hooks", "traffic_tamper_hook_versions", "passive_signals", "task_auth_profiles", "oob_correlations", "oob_interactions", "verification_pipeline_events", "finding_screenshot_bindings", "company_surface_memory", "kb_outcomes"} {
		var exists bool
		if err := d.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
			t.Fatal(err)
		}
		if !exists {
			t.Errorf("table %s missing after Open", table)
		}
	}
	applied := readApplied(t, d)
	want := []struct {
		version int
		name    string
	}{{1, llmRecordsMigration}, {2, llmUsageMigration}, {3, "0003_task_scope_icp_index.sql"}, {4, "0004_llm_usage_ts_index.sql"},
		{5, "0005_traffic_rewrite_rules.sql"}, {6, "0006_activity_outbox.sql"}, {7, "0007_finding_report_state.sql"},
		{8, "0008_traffic_evidence_rewrite_flag.sql"}, {9, "0009_llm_context.sql"}, {10, "0010_dashboard_usage_indexes.sql"},
		{11, "0011_traffic_tamper_hooks.sql"}, {12, "0012_perf_indexes.sql"}, {13, "0013_expnodes_updated_at_trigger.sql"},
		{14, "0014_oauth_credentials.sql"}, {15, "0015_audit_perf_indexes.sql"}, {16, "0016_devin_antigravity.sql"},
		{17, "0017_llm_thinking_and_ttft.sql"}, {18, "0018_task_role_llm_and_workers.sql"}, {19, "0019_claude_cli.sql"},
		{20, "0020_consolidate_claude_cli.sql"}, {21, "0021_scope_mainagent_secrag.sql"}, {22, "0022_task_engagement_charter.sql"},
		{23, "0023_finding_playbook_state.sql"}, {24, "0024_task_stop_loss.sql"}, {25, "0025_finding_verification_pipeline.sql"},
		{26, "0026_passive_signals.sql"}, {27, "0027_mcp_tool_metadata.sql"}, {28, "0028_task_reference_dirs.sql"},
		{29, "0029_traffic_sessions.sql"}, {30, "0030_oob_correlations.sql"}, {31, "0031_task_scoped_rewrites.sql"},
		{32, "0032_oob_interactions_task_idx.sql"}, {33, "0033_harden_rm_intercept_rule.sql"},
		{34, "0034_opendesign_qoder_cli.sql"},
		{35, "0035_verification_pipeline_metrics.sql"},
		{36, "0036_finding_screenshots.sql"}, {37, "0037_surface_memory_and_kb_outcomes.sql"},
		{38, "0038_finding_dedup_key.sql"}}
	if len(applied) != len(want) {
		t.Fatalf("schema_migrations = %+v, want %d migrations", applied, len(want))
	}
	var hasOOBIdx, hasDedupIdx bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE tablename='oob_interactions' AND indexname='idx_oob_interactions_task_received')`).Scan(&hasOOBIdx); err != nil {
		t.Fatal(err)
	}
	if !hasOOBIdx {
		t.Errorf("missing idx_oob_interactions_task_received index after Open")
	}
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE tablename='findings' AND indexname='idx_findings_task_dedup_key')`).Scan(&hasDedupIdx); err != nil {
		t.Fatal(err)
	}
	if !hasDedupIdx {
		t.Errorf("missing idx_findings_task_dedup_key index after Open")
	}
	for i, w := range want {
		content, err := fs.ReadFile(migrationsFS(), w.name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		got := applied[i]
		if got.version != w.version || got.name != w.name || got.checksum != hex.EncodeToString(sum[:]) {
			t.Errorf("schema_migrations row %d = %+v, want version %d name %s checksum %x", i, got, w.version, w.name, sum)
		}
	}
	return applied
}

// assertReopenIsNoop opens dsn again and checks that no migration row was added
// or re-applied, then that both Ensure functions stay idempotent.
func assertReopenIsNoop(t *testing.T, dsn string, before []appliedMigration) {
	t.Helper()
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	defer d.Close()
	after := assertEmbeddedApplied(t, d)
	for i := range before {
		if !after[i].appliedAt.Equal(before[i].appliedAt) {
			t.Errorf("migration %04d applied_at changed: %v -> %v", before[i].version, before[i].appliedAt, after[i].appliedAt)
		}
	}
	for range 2 {
		if err := d.EnsureLLMRecordsTable(); err != nil {
			t.Fatalf("EnsureLLMRecordsTable after Open: %v", err)
		}
		if err := d.EnsureLLMUsageTable(); err != nil {
			t.Fatalf("EnsureLLMUsageTable after Open: %v", err)
		}
	}
	if got := readApplied(t, d); len(got) != len(before) {
		t.Errorf("Ensure functions changed schema_migrations: %+v", got)
	}
}

// TestOpenRecordsEmbeddedMigrations runs against the package test database:
// fresh on a first run, already migrated on a second run.
func TestOpenRecordsEmbeddedMigrations(t *testing.T) {
	dsn := testDSN(t)
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	applied := assertEmbeddedApplied(t, d)
	d.Close()
	assertReopenIsNoop(t, dsn, applied)
}

func TestOpenMigratesFreshDatabase(t *testing.T) {
	dsn := scratchDSN(t, "fresh")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	applied := assertEmbeddedApplied(t, d)
	d.Close()
	assertReopenIsNoop(t, dsn, applied)
}

// An install that predates schema_migrations already has both tables (created
// by the Ensure functions, possibly without the later llm_records columns).
// Open must adopt them: run 0001/0002 over them and record both.
func TestOpenAdoptsExistingTablesWithoutSchemaMigrations(t *testing.T) {
	dsn := scratchDSN(t, "legacy")
	d, err := openWithMigrations(dsn, fstest.MapFS{})
	if err != nil {
		t.Fatalf("Open without migrations: %v", err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`ALTER TABLE llm_records DROP COLUMN raw_request, DROP COLUMN raw_response`,
		`INSERT INTO llm_records(model) VALUES ('legacy')`,
		`INSERT INTO llm_usage(model, status) VALUES ('legacy', 'ok')`,
		`DROP TABLE schema_migrations`,
	} {
		if _, err := d.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	d.Close()

	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("Open on existing tables: %v", err)
	}
	applied := assertEmbeddedApplied(t, d)
	var records, usage, rawCols int
	if err := d.QueryRow(`SELECT count(*) FROM llm_records WHERE model='legacy'`).Scan(&records); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM llm_usage WHERE model='legacy'`).Scan(&usage); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_name='llm_records' AND column_name IN ('raw_request','raw_response')`).Scan(&rawCols); err != nil {
		t.Fatal(err)
	}
	if records != 1 || usage != 1 || rawCols != 2 {
		t.Errorf("after adopt: llm_records legacy rows=%d llm_usage legacy rows=%d raw columns=%d, want 1 1 2", records, usage, rawCols)
	}
	d.Close()
	assertReopenIsNoop(t, dsn, applied)
}

// probeMigration records how many migrations were already applied when it
// ran, and fails if it ever runs twice (CREATE TABLE without IF NOT EXISTS).
var probeMigration = &fstest.MapFile{Data: []byte(`
CREATE TABLE migration_probe (applied_before INTEGER);
INSERT INTO migration_probe SELECT count(*) FROM schema_migrations;
`)}

func TestMigrationsApplyNewVersionOnceInOrder(t *testing.T) {
	dsn := scratchDSN(t, "order")
	fsys := withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration})
	for pass := 1; pass <= 2; pass++ {
		d, err := openWithMigrations(dsn, fsys)
		if err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		applied := readApplied(t, d)
		if len(applied) != 3 || applied[2].version != 3 || applied[2].name != "0003_probe.sql" {
			t.Fatalf("pass %d: schema_migrations = %+v", pass, applied)
		}
		var runs, before int
		if err := d.QueryRow(`SELECT count(*), max(applied_before) FROM migration_probe`).Scan(&runs, &before); err != nil {
			t.Fatal(err)
		}
		if runs != 1 || before != 2 {
			t.Fatalf("pass %d: probe ran %d times with %d migrations before it, want 1 and 2", pass, runs, before)
		}
		d.Close()
	}
}

func TestMigrationsFailClosed(t *testing.T) {
	dsn := scratchDSN(t, "closed")
	d, err := openWithMigrations(dsn, withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration}))
	if err != nil {
		t.Fatal(err)
	}
	d.Close()

	cases := []struct {
		name string
		fsys fs.FS
		want []string
	}{
		{"checksum changed", withEmbedded(t, fstest.MapFS{"0003_probe.sql": {Data: append([]byte("-- edited\n"), probeMigration.Data...)}}),
			[]string{"0003", "0003_probe.sql", "checksum"}},
		{"version missing from binary", withEmbedded(t, fstest.MapFS{}),
			[]string{"0003", "0003_probe.sql", "missing from this binary"}},
		{"name changed", withEmbedded(t, fstest.MapFS{"0003_renamed.sql": probeMigration}),
			[]string{"0003", "0003_probe.sql", "0003_renamed.sql"}},
	}
	for _, c := range cases {
		d, err := openWithMigrations(dsn, c.fsys)
		if err == nil {
			d.Close()
			t.Errorf("%s: Open succeeded, want error", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q does not mention %q", c.name, err, w)
			}
		}
	}
}

func TestFailingMigrationRollsBackAndBlocksOpen(t *testing.T) {
	dsn := scratchDSN(t, "fail")
	fsys := withEmbedded(t, fstest.MapFS{
		"0003_probe.sql": probeMigration,
		"0004_broken.sql": {Data: []byte(`
CREATE TABLE migration_broken (x INTEGER);
SELECT 1/0;
`)},
	})
	d, err := openWithMigrations(dsn, fsys)
	if err == nil {
		d.Close()
		t.Fatal("Open succeeded with a failing migration")
	}
	if !strings.Contains(err.Error(), "0004") || !strings.Contains(err.Error(), "0004_broken.sql") {
		t.Errorf("error %q does not name the failing migration", err)
	}

	// Inspect with the migrations that succeeded: earlier ones stay applied,
	// the failing one left nothing behind.
	d, err = openWithMigrations(dsn, withEmbedded(t, fstest.MapFS{"0003_probe.sql": probeMigration}))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	applied := readApplied(t, d)
	if len(applied) != 3 || applied[2].version != 3 {
		t.Fatalf("schema_migrations = %+v, want versions 1..3", applied)
	}
	var broken bool
	if err := d.QueryRow(`SELECT to_regclass('migration_broken') IS NOT NULL`).Scan(&broken); err != nil {
		t.Fatal(err)
	}
	if broken {
		t.Error("migration_broken exists: the failed migration was not rolled back")
	}
}

// A database already at 0003 must refuse a binary that adds 0002 below it,
// before writing anything.
func TestMigrationsRefuseOutOfOrderVersion(t *testing.T) {
	dsn := scratchDSN(t, "outoforder")
	records, err := fs.ReadFile(migrationsFS(), llmRecordsMigration)
	if err != nil {
		t.Fatal(err)
	}
	d, err := openWithMigrations(dsn, fstest.MapFS{
		llmRecordsMigration: {Data: records},
		"0003_probe.sql":    probeMigration,
	})
	if err != nil {
		t.Fatal(err)
	}
	before := readApplied(t, d)
	d.Close()
	if len(before) != 2 || before[0].version != 1 || before[1].version != 3 {
		t.Fatalf("setup schema_migrations = %+v, want versions 1 and 3", before)
	}

	const outOfOrderName = "0002_outoforder_probe.sql"
	d, err = openWithMigrations(dsn, fstest.MapFS{
		llmRecordsMigration: {Data: records},
		outOfOrderName:      {Data: []byte(`CREATE TABLE migration_outoforder_probe (x INTEGER);`)},
		"0003_probe.sql":    probeMigration,
	})
	if err == nil {
		d.Close()
		t.Fatal("Open succeeded with 0002 pending below applied 0003")
	}
	for _, w := range []string{outOfOrderName, "(0002)", "0003_probe.sql", "(0003)", "never inserted"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q does not mention %q", err, w)
		}
	}

	raw, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	after := readApplied(t, &DB{DB: raw})
	if len(after) != len(before) {
		t.Fatalf("schema_migrations changed: before %+v, after %+v", before, after)
	}
	for i := range before {
		if after[i].version != before[i].version || after[i].checksum != before[i].checksum || !after[i].appliedAt.Equal(before[i].appliedAt) {
			t.Errorf("schema_migrations row %d changed: before %+v, after %+v", i, before[i], after[i])
		}
	}
	var probeExists bool
	if err := raw.QueryRow(`SELECT to_regclass('migration_outoforder_probe') IS NOT NULL`).Scan(&probeExists); err != nil {
		t.Fatal(err)
	}
	if probeExists {
		t.Error("migration_outoforder_probe exists: the refused 0002 migration ran")
	}
}

func TestMigration0020ConsolidatesAnthropicOAuthToClaudeCLI(t *testing.T) {
	dsn := scratchDSN(t, "mig0020")
	// Build a migration FS containing 0001..0019 (everything before 0020).
	pre := fstest.MapFS{}
	entries, err := fs.ReadDir(migrationsFS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() >= "0020_" {
			continue
		}
		data, rerr := fs.ReadFile(migrationsFS(), e.Name())
		if rerr != nil {
			t.Fatal(rerr)
		}
		pre[e.Name()] = &fstest.MapFile{Data: data}
	}
	d, err := openWithMigrations(dsn, pre)
	if err != nil {
		t.Fatalf("open pre-0020: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO llm_profiles (name, format, model, base_url) VALUES
		('legacy-claude', 'anthropic-oauth', 'claude-opus-4-6', 'https://api.anthropic.com'),
		('api-claude', 'anthropic', 'claude-opus-4-8', 'https://api.anthropic.com')`); err != nil {
		t.Fatalf("seed profiles: %v", err)
	}
	if _, err := d.Exec(`INSERT INTO oauth_credentials (provider, access_token) VALUES
		('anthropic', 'stale-tok'),
		('devin', 'keep-tok')`); err != nil {
		t.Fatalf("seed oauth_credentials: %v", err)
	}
	d.Close()

	// Reopen with all embedded migrations (applying 0020).
	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("Open with 0020: %v", err)
	}
	defer d.Close()

	var legacyFmt, legacyBase, apiFmt, apiBase string
	if err := d.QueryRow(`SELECT format, base_url FROM llm_profiles WHERE name='legacy-claude'`).Scan(&legacyFmt, &legacyBase); err != nil {
		t.Fatal(err)
	}
	if legacyFmt != "claude-cli" || legacyBase != "" {
		t.Fatalf("legacy-claude after 0020: format=%q base_url=%q, want claude-cli / empty", legacyFmt, legacyBase)
	}
	if err := d.QueryRow(`SELECT format, base_url FROM llm_profiles WHERE name='api-claude'`).Scan(&apiFmt, &apiBase); err != nil {
		t.Fatal(err)
	}
	if apiFmt != "anthropic" || apiBase != "https://api.anthropic.com" {
		t.Fatalf("api-claude must stay untouched: format=%q base_url=%q", apiFmt, apiBase)
	}
	var anthCount, devinCount int
	if err := d.QueryRow(`SELECT count(*) FROM oauth_credentials WHERE provider='anthropic'`).Scan(&anthCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM oauth_credentials WHERE provider='devin'`).Scan(&devinCount); err != nil {
		t.Fatal(err)
	}
	if anthCount != 0 || devinCount != 1 {
		t.Fatalf("oauth_credentials counts after 0020: anthropic=%d devin=%d, want 0 and 1", anthCount, devinCount)
	}
}

func TestMigration0021RemovesMainAgentSecragVisibility(t *testing.T) {
	dsn := scratchDSN(t, "mig0021")
	pre := fstest.MapFS{}
	entries, err := fs.ReadDir(migrationsFS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() >= "0021_" {
			continue
		}
		data, rerr := fs.ReadFile(migrationsFS(), e.Name())
		if rerr != nil {
			t.Fatal(rerr)
		}
		pre[e.Name()] = &fstest.MapFile{Data: data}
	}
	d, err := openWithMigrations(dsn, pre)
	if err != nil {
		t.Fatalf("open pre-0021: %v", err)
	}
	// Simulate an existing DB where mainagent still had secrag + cybersec-kb enabled.
	if _, err := d.Exec(`
INSERT INTO agent_visibility(agent_id, resource_kind, resource_id, mcp_tool_name, enabled)
SELECT a.id, 'mcp', m.id, '', true FROM agents a, mcp_servers m
WHERE a.key='mainagent' AND m.name='secrag'
ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed mainagent secrag: %v", err)
	}
	if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, 'cybersec-kb', true FROM agents WHERE key='mainagent'
ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed mainagent cybersec-kb: %v", err)
	}
	d.Close()

	// Reopen with all embedded migrations (applying 0021).
	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("Open with 0021: %v", err)
	}
	defer d.Close()

	var mainMCP, mainSkill, workerMCP, workerSkill int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_visibility av
JOIN agents a ON a.id=av.agent_id
JOIN mcp_servers m ON m.id=av.resource_id
WHERE av.resource_kind='mcp' AND a.key='mainagent' AND m.name='secrag'`).Scan(&mainMCP); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
SELECT count(*) FROM agent_skill_visibility sv
JOIN agents a ON a.id=sv.agent_id
WHERE a.key='mainagent' AND sv.skill_name='cybersec-kb'`).Scan(&mainSkill); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
SELECT count(*) FROM agent_visibility av
JOIN agents a ON a.id=av.agent_id
JOIN mcp_servers m ON m.id=av.resource_id
WHERE av.resource_kind='mcp' AND a.key='worker' AND m.name='secrag' AND av.enabled`).Scan(&workerMCP); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`
SELECT count(*) FROM agent_skill_visibility sv
JOIN agents a ON a.id=sv.agent_id
WHERE a.key='worker' AND sv.skill_name='cybersec-kb' AND sv.enabled`).Scan(&workerSkill); err != nil {
		t.Fatal(err)
	}
	if mainMCP != 0 || mainSkill != 0 {
		t.Fatalf("mainagent should have no secrag/cybersec-kb after 0021: mcp=%d skill=%d", mainMCP, mainSkill)
	}
	if workerMCP != 1 || workerSkill != 1 {
		t.Fatalf("worker must retain secrag/cybersec-kb after 0021: mcp=%d skill=%d", workerMCP, workerSkill)
	}
}

func TestMigration0033HardensRmInterceptRule(t *testing.T) {
	dsn := scratchDSN(t, "mig0033")
	pre := fstest.MapFS{}
	entries, err := fs.ReadDir(migrationsFS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() || e.Name() >= "0033_" {
			continue
		}
		data, rerr := fs.ReadFile(migrationsFS(), e.Name())
		if rerr != nil {
			t.Fatal(rerr)
		}
		pre[e.Name()] = &fstest.MapFile{Data: data}
	}
	d, err := openWithMigrations(dsn, pre)
	if err != nil {
		t.Fatalf("open pre-0033: %v", err)
	}
	const legacyRmPattern = `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern = $1 WHERE name = '[built-in] Recursive force delete rm -rf'`, legacyRmPattern); err != nil {
		t.Fatalf("reset legacy rm pattern: %v", err)
	}
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name IN ('[built-in] Recursive delete via find -delete', '[built-in] Recursive delete via Python/Perl rmtree')`); err != nil {
		t.Fatalf("delete new rules: %v", err)
	}
	d.Close()

	d, err = Open(dsn)
	if err != nil {
		t.Fatalf("Open with 0033: %v", err)
	}
	defer d.Close()

	var rmPattern string
	if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name = '[built-in] Recursive force delete rm -rf'`).Scan(&rmPattern); err != nil {
		t.Fatal(err)
	}
	if rmPattern == legacyRmPattern {
		t.Fatal("0033 did not upgrade legacy rm -rf pattern")
	}
	var newCount int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name IN ('[built-in] Recursive delete via find -delete', '[built-in] Recursive delete via Python/Perl rmtree') AND enabled = true AND action = 'deny'`).Scan(&newCount); err != nil {
		t.Fatal(err)
	}
	if newCount != 2 {
		t.Fatalf("expected 2 new built-in deny rules after 0033, got %d", newCount)
	}
}
