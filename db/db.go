// Package db is the PostgreSQL data source for ARTEX (schema, migrations, and builtin seeds).
package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed schema.sql
var schemaSQL string

const (
	schemaMigrationLockKey int64 = 7337741001
	maxOpenConns                 = 32
	localMaxOpenConns            = 16
	localMaxIdleConns            = 4
	remoteMaxIdleConns           = 8
)

func isLoopbackPGHost(dsn string) bool {
	u, err := url.Parse(dsn)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func envPositiveInt(key string, fallback int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(key))); err == nil && n > 0 {
		return n
	}
	return fallback
}

func poolLimits(dsn string) (maxOpen, maxIdle int, idleTime time.Duration) {
	if isLoopbackPGHost(dsn) {
		maxOpen, maxIdle, idleTime = localMaxOpenConns, localMaxIdleConns, 90*time.Second
	} else {
		maxOpen, maxIdle, idleTime = maxOpenConns, remoteMaxIdleConns, 3*time.Minute
	}
	maxOpen = max(2, envPositiveInt("ARTEX_PG_MAX_OPEN_CONNS", maxOpen))
	maxIdle = min(maxOpen, envPositiveInt("ARTEX_PG_MAX_IDLE_CONNS", maxIdle))
	return
}

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session advisory lock to one checked-out connection.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration serializes multi-table archive transactions with startup DDL.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if err := execIgnore(tx, `SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string (env ARTEX_PG_DSN > config.json).
func DSN() (dsn, source string, err error) { return config.PostgresDSN() }

// SuffixTestDatabase appends _<suffix> to ARTEX_PG_DSN's database name for isolated package tests.
func SuffixTestDatabase(suffix string) {
	v := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if v == "" {
		return
	}
	u, err := url.Parse(v)
	if err != nil || u.Path == "" || u.Path == "/" {
		return
	}
	u.Path = "/" + strings.TrimPrefix(u.Path, "/") + "_" + suffix
	_ = os.Setenv("ARTEX_PG_DSN", u.String())
}

// DB wraps the shared *sql.DB pool, config cache, and in-process graph version counter.
type DB struct {
	*sql.DB
	cfgOnce  sync.Once
	cfg      *configCache
	graphVer atomic.Uint64
}

func (d *DB) BumpGraphVersion() {
	if d != nil {
		d.graphVer.Add(1)
	}
}

func (d *DB) GraphVersion() uint64 {
	if d == nil {
		return 0
	}
	return d.graphVer.Load() + 1
}

func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil
	}
	defer admin.Close()
	if admin.Ping() != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(createDatabaseSQL(dbName)); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

func createDatabaseSQL(name string) string {
	return "CREATE DATABASE " + pgx.Identifier{name}.Sanitize()
}

// Open connects, applies schema.sql and versioned migrations, and seeds builtin rows.
func Open(dsn string) (*DB, error) { return openWithMigrations(dsn, migrationsFS()) }

func openWithMigrations(dsn string, migrations fs.FS) (*DB, error) {
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	openCap, idleCap, idleTime := poolLimits(dsn)
	sqlDB.SetMaxOpenConns(openCap)
	sqlDB.SetMaxIdleConns(idleCap)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(idleTime)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{DB: sqlDB}
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		ctx := context.Background()
		wantSchema := schemaDigest()
		var curSchema string
		if err := conn.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = '__schema_sha256'`).Scan(&curSchema); err != nil || curSchema != wantSchema {
			if err := applySchemaWithRetry(ctx, conn, time.Sleep); err != nil {
				return fmt.Errorf("apply schema: %w", err)
			}
			_, _ = conn.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ('__schema_sha256', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, wantSchema)
		}
		if err := applyMigrations(ctx, conn, migrations); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		wantBuiltins := builtinsDigest()
		var curBuiltins string
		if err := conn.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = '__builtins_sha256'`).Scan(&curBuiltins); err != nil || curBuiltins != wantBuiltins {
			if err := d.seedBuiltins(); err != nil {
				return fmt.Errorf("seed builtins: %w", err)
			}
			_, _ = conn.ExecContext(ctx, `INSERT INTO settings(key, value) VALUES ('__builtins_sha256', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, wantBuiltins)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	return d, nil
}

type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool
	runSeconds            *int
}

type promptVar struct{ name, desc, example, source string }

func intp(v int) *int { return &v }

func schemaDigest() string {
	sum := sha256.Sum256([]byte(schemaSQL))
	return hex.EncodeToString(sum[:])
}

func builtinsDigest() string {
	h := sha256.New()
	h.Write([]byte("builtins-v2\ninteractive_shell_default:v2\npilar3_columns:v1\n"))
	fmt.Fprintf(h, "browser:%s|%s\nsecrag:%s|%s|%s|%s\nintercept:%s|%s\npersistence:v3\n",
		browserMCPCommand, browserMCPSeedArgs, secragMCPName, secragMCPCommand, secragMCPSeedSetting, secragMCPAutoVisSeedV2,
		deleteEndpointPathPattern, sqlTruncatePattern)
	for _, a := range builtinAgents {
		fmt.Fprintf(h, "%s|%s|%s|%s|%v|%v\n", a.key, a.name, a.role, a.desc, a.interactiveShell, a.runSeconds != nil)
		if a.runSeconds != nil {
			fmt.Fprintf(h, "rs=%d\n", *a.runSeconds)
		}
		for _, v := range a.vars {
			fmt.Fprintf(h, "v:%s|%s|%s|%s\n", v.name, v.desc, v.example, v.source)
		}
	}
	skillNames := make([]string, 0, len(builtinSkillVisibility))
	for skillName := range builtinSkillVisibility {
		skillNames = append(skillNames, skillName)
	}
	slices.Sort(skillNames)
	for _, skillName := range skillNames {
		fmt.Fprintf(h, "skill:%s=%s\n", skillName, strings.Join(builtinSkillVisibility[skillName], ","))
	}
	return hex.EncodeToString(h.Sum(nil))
}

var builtinAgents = []builtinAgent{
	{"goals", "Goal Decomposer", "goals", "Breaks a penetration testing task's goal into several independent, verifiable sub-goals.", []promptVar{
		{"EngagementDescription", "Task description (test target/background)", "Test the example.com site", "exploration"},
	}, false, nil},
	{"planner", "Planner", "planner", "Reads the posture, judges goals, and only adds exploration intents when there is a genuinely uncovered new direction (one planning loop per task).", []promptVar{
		{"Goal", "Overall task goal", "Gain admin access to example.com", "exploration"},
		{"AssetSummary", "Asset count/type distribution summary (optional)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "Main", "main", "Human-machine interface: observes progress and turns human intent into hints or high-priority intents.", []promptVar{
		{"Goal", "Current task goal", "Gain admin access to example.com", "exploration"},
		{"AssetSummary", "Initial posture summary (optional)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "Confirmed vulnerability summary (optional)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "Worker", "worker", "Picks up one intent and executes it, writes discovered facts/vulnerabilities back to the knowledge graph, then stops.", []promptVar{
		{"ProxyAddr", "Recorded proxy address (drives the if/else dual wording)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "Worker self-identifier (optional)", "worker-1", "runtime"},
	}, false, nil},
	{"auto", "Auto", "assistant", "Platform operations assistant: manages tasks (create/view/pause/hint) and assets with tools, and can create/modify skills, custom tools, and MCP.", nil, false, nil},
	{"pentest", "Penetration Testing", "assistant", "Solo pentest agent: single-handedly walks the full chain from recon → attack surface → deep exploitation → verification → wrap-up, with its own planning, execution, and adversarial verification.", nil, true, intp(0)},
}

func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		agentID, err := queryScalar[int64](d, `INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
			VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
			ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description RETURNING id`,
			a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if err := execIgnore(d, `INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source) VALUES ($1, $2, $3, $4, $5)
				ON CONFLICT (agent_id, var_name) DO UPDATE SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	if err := execIgnore(d, `DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if err := execIgnore(d, `UPDATE agents SET interactive_shell=true WHERE key = 'worker'`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
		_ = d.SetSetting("interactive_shell_default_v2", "true")
	}
	if v, _, _ := d.GetSetting("interactive_shell_default_v2"); v != "true" {
		if err := execIgnore(d, `UPDATE agents SET interactive_shell=false WHERE key IN ('planner','mainagent','auto')`); err != nil {
			return fmt.Errorf("migrate interactive_shell least-privilege defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v2", "true")
	}
	if err := execIgnore(d, `INSERT INTO mcp_servers(name, transport, command, args, env, enabled) VALUES ('browser', 'stdio', $1, $2, '{}', false) ON CONFLICT (name) DO NOTHING`, browserMCPCommand, browserMCPSeedArgs); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	for _, step := range []struct {
		name string
		fn   func() error
	}{
		{"migrate browser mcp", d.migrateStockBrowserMCP},
		{"migrate browser mcp caps", d.migrateBrowserMCPCapsAndVisibility},
		{"ensure pilar3 columns", d.ensurePilar3Columns},
		{"seed secrag mcp", d.seedSecragMCP},
		{"seed skill visibility", d.seedBuiltinSkillVisibility},
		{"seed intercept rules", d.seedDefaultInterceptRules},
		{"seed persistence approval rules", d.seedPersistenceApprovalRules},
		{"seed intercept rules v2", d.seedDefaultInterceptRulesV2},
		{"seed intercept rules v3", d.seedDefaultInterceptRulesV3},
		{"seed intercept rules v4", d.seedDefaultInterceptRulesV4},
		{"seed asset intercept rules", d.seedDefaultAssetInterceptRules},
		{"seed target-gate exemptions", d.seedTargetGateExemptions},
	} {
		if err := step.fn(); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	return nil
}

func (d *DB) ensurePilar3Columns() error {
	for _, stmt := range []string{
		`ALTER TABLE skill_usage ADD COLUMN IF NOT EXISTS miss_reason TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS tech_tags TEXT[] NOT NULL DEFAULT '{}'`,
		`ALTER TABLE rsi_lessons ADD COLUMN IF NOT EXISTS vuln_class TEXT NOT NULL DEFAULT ''`,
	} {
		if err := execIgnore(d, stmt); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	for _, r := range []struct{ kind, pattern, note string }{
		{"fuzzy_domain", ".gov", "[built-in] Government websites (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[built-in] Government websites (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[built-in] Education websites (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[built-in] Education websites (.edu.cn)"},
	} {
		if err := execIgnore(d, `INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
			SELECT true, $1, $2, $3, true
			WHERE NOT EXISTS (SELECT 1 FROM asset_intercept_rules WHERE kind = $1 AND pattern = $2)`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

var builtinSkillVisibility = map[string][]string{
	"api-recon":                 {"auto", "pentest", "worker"},
	"cybersec-kb":               {"planner", "worker", "auto", "pentest", "retester"},
	"api-security":              {"worker", "pentest", "retester", "auto"},
	"bbot-recon":                {"worker", "pentest", "auto"},
	"scopesentry":               {"worker", "pentest", "auto"},
	"codeaudit":                 {"worker", "pentest", "retester", "auto"},
	"patch-diff":                {"worker", "pentest", "retester", "auto"},
	"php2shell":                 {"worker", "pentest", "retester"},
	"playwright-cli":            {"worker", "pentest", "retester", "auto"},
	"rea":                       {"worker", "pentest", "auto"},
	"edr-bypass-re":             {"worker", "pentest"},
	"ad-adcs-pentest":           {"worker", "pentest", "retester"},
	"cloud-iam-azure-aws":       {"worker", "pentest", "retester"},
	"k8s-cluster-audit":         {"worker", "pentest", "retester"},
	"internal-network-pivoting": {"worker", "pentest"},
}

func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if err := execIgnore(d, `INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled) SELECT id, $2, true FROM agents WHERE key=$1 ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		name, target, typ, pattern, action, message string
		priority                                    int
	}{
		{"[built-in] Recursive force delete rm -rf", "tool_input", "regex", `(?i)\brm\b[^|\n&;]{0,200}(?:[\s"']-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*\b|[\s"']--(?:recursive|no-preserve-root)\b|[\s"']-[a-z]*r[a-z]*\b[^|\n&;]{0,200}(?:[\s"']-[a-z]*f[a-z]*\b|[\s"']--force\b)|(?:[\s"']-[a-z]*f[a-z]*\b|[\s"']--force\b)[^|\n&;]{0,200}[\s"']-[a-z]*r[a-z]*\b)`, "deny", "Recursive force delete is forbidden (rm -rf / rm --recursive); it can permanently damage the system or the target machine environment", 100},
		{"[built-in] Recursive delete via find -delete", "tool_input", "regex", `(?i)\bfind\b[^|\n&;]{0,300}[\s"']-delete\b`, "deny", "Recursive delete via find -delete is forbidden; it can permanently destroy files or system directories", 100},
		{"[built-in] Recursive delete via Python/Perl rmtree", "tool_input", "regex", `(?i)(?:\bshutil\s*\.\s*rmtree\b|\bfrom\s+shutil\s+import\b[^|\n&;]{0,120}\brmtree\b|\bperl\b[^|\n&;]{0,240}\b(?:rmtree|remove_tree)\b)`, "deny", "Recursive delete via Python shutil.rmtree or Perl rmtree is forbidden", 100},
		{"[built-in] Delete critical system directories", "tool_input", "regex", `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`, "deny", "Deleting critical system paths is forbidden", 100},
		{"[built-in] Disk formatting mkfs", "tool_input", "regex", `\bmkfs\b`, "deny", "Formatting disks is forbidden (mkfs)", 100},
		{"[built-in] Overwrite disk device dd", "tool_input", "regex", `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`, "deny", "Using dd to overwrite disk devices is forbidden", 100},
		{"[built-in] Fork bomb", "tool_input", "regex", `:\(\)\s*\{[^}]*:\|:`, "deny", "Executing a fork bomb is forbidden", 100},
		{"[built-in] Shutdown / reboot", "tool_input", "regex", `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`, "deny", "Executing shutdown or reboot commands is forbidden", 100},
		{"[built-in] Kill all processes", "tool_input", "regex", `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`, "deny", "kill -9 -1 or killall -9 is forbidden (kills all processes)", 100},
		{"[built-in] Disk wipe shred / wipe", "tool_input", "regex", `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`, "deny", "Running shred/wipe erasure against disk devices is forbidden", 100},
		{"[built-in] Flush firewall rules", "tool_input", "regex", `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`, "deny", "Flushing firewall rules is forbidden (iptables -F / nft flush)", 100},
		{"[built-in] SQL DROP DATABASE / TABLE / SCHEMA", "tool_input", "regex", `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`, "deny", "DROP operations are forbidden; they can irreversibly destroy database objects", 90},
		{"[built-in] SQL TRUNCATE", "tool_input", "regex", sqlTruncatePattern, "deny", "TRUNCATE is forbidden; it can wipe all data in a table", 90},
		{"[built-in] MongoDB drop / dropDatabase", "tool_input", "regex", `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`, "deny", "MongoDB drop operations are forbidden", 90},
		{"[built-in] Redis FLUSHALL / FLUSHDB", "tool_input", "regex", `(?i)\b(?:FLUSHALL|FLUSHDB)\b`, "deny", "Redis FLUSHALL / FLUSHDB is forbidden; it can wipe all cached data", 90},
		{"[built-in] curl / wget sending DELETE requests", "tool_input", "regex", `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`, "deny", "Sending HTTP DELETE requests via curl/wget is forbidden; it may delete data on the target system", 80},
		{"[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)", "tool_input", "regex", `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`, "deny", "Sending DELETE requests with Python HTTP clients is forbidden", 80},
		{"[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)", "tool_input", "regex", `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`, "deny", "Declaring and sending HTTP DELETE requests in scripts is forbidden", 80},
		{"[built-in] Bulk clear / wipe endpoint paths", "tool_input", "regex", `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`, "deny", "Calling bulk-clear or destroy-style endpoints is forbidden (/clear /wipe /flush /purge etc.)", 80},
	}
	for _, r := range rules {
		if err := execIgnore(d, `INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
			SELECT $1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny'
			WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	for _, r := range []struct {
		name, pattern, action, message string
		enabled                        bool
		priority                       int
	}{
		{"[built-in] Destructive system commands", `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`, "deny", "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)", true, 100},
		{"[built-in] Data exfiltration pipe", `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`, "deny", "Suspected data exfiltration pipe rejected (command output piped out via curl/wget/nc)", false, 80},
	} {
		if err := execIgnore(d, `INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
			SELECT $1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny'
			WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	const name = "[built-in] Delete-style endpoint paths"
	if err := execIgnore(d, `INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
		SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
		WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name, deleteEndpointPathPattern,
		"Calling delete-style endpoints is forbidden (/delete /remove /unlink /erase etc.), regardless of the HTTP method — most apps' delete endpoints can be triggered with GET/POST and will still really delete target data"); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}

const (
	legacySQLTruncatePattern = `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`
	sqlTruncatePattern       = `(?i)\bTRUNCATE\s+(?:TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?[` + "`" + `"\[]?\w|ONLY\s+[` + "`" + `"\[]?\w|[` + "`" + `"\[]?[a-z_]\w*\.[` + "`" + `"\[]?[a-z_]\w*|[` + "`" + `"\[]?[a-z_]\w*[` + "`" + `"\]]?(?:\s*;|\s+(?:RESTART\s+IDENTITY|CONTINUE\s+IDENTITY|CASCADE|RESTRICT)\b))`
)

func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	if err := execIgnore(d, `UPDATE intercept_rules SET pattern = $1 WHERE name = '[built-in] SQL TRUNCATE' AND pattern = $2`, sqlTruncatePattern, legacySQLTruncatePattern); err != nil {
		return fmt.Errorf("migrate sql truncate rule: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}
