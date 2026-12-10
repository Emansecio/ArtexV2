package db

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// shippedMigrationSHA256 freezes all published migrations so historical SQL
// files are never edited in place. Add a new sequential migration instead.
var shippedMigrationSHA256 = map[string]string{
	"0001_llm_records.sql":                    "202d1b5f84f8091f5e676526b15fb66c888f39f73ddab60f46c251f19e19aa1e",
	"0002_llm_usage.sql":                      "3b3aece1c4c80bceef74d15652e1c97c972275d7c738a41938945f00588c8d39",
	"0003_task_scope_icp_index.sql":           "318e3e91b55552ed3322cb7fdb515133dc279d6fd76e5d94498bf56de1692331",
	"0004_llm_usage_ts_index.sql":             "1f27b2411ebb064b7b7cd4d0d8fdfc2021ad74082019e6c72e772f706a00d028",
	"0005_traffic_rewrite_rules.sql":          "db906aa09a94031325b75361342c6683c8c163b43f4a737f902887b667ee82ca",
	"0006_activity_outbox.sql":                "a320b7788c22a8acb8493885a69c06101b826649c5ad1bcce4f1fbda58283687",
	"0007_finding_report_state.sql":           "f224b62872f88e0182edb8153051b6016dec82492cc17bda229d768450724686",
	"0008_traffic_evidence_rewrite_flag.sql":  "16002a8c0118e9c72c3b977107cfc3b95f996d874c90edf6cec595397163c43a",
	"0009_llm_context.sql":                    "9a592562578d369dfdf2ef9bcc8567f05b60b3c13999bf844b95d9700b287d56",
	"0010_dashboard_usage_indexes.sql":        "46c6a9de2cc2cb1b78d280550db1c9de796bbb91ed1e088a9030b2ce576f09e0",
	"0011_traffic_tamper_hooks.sql":           "821126bbd4ff5f370cc49dcd5be0d5f2ce410dc895faa947e6ef2866c5b70ab4",
	"0012_perf_indexes.sql":                   "edfceca5de3435fdbce98a6ec12882607bec717dfe61fe32408520edd3db0c55",
	"0013_expnodes_updated_at_trigger.sql":    "e74bba91827ca008a86a0056d2734428d156976aa808ac4f92931a8d79ae1ab5",
	"0014_oauth_credentials.sql":              "8da12cfa40a19c4b3c24ae0988a74608377f3851815f6b412770e11331fd0a5e",
	"0015_audit_perf_indexes.sql":             "07d450331283b48da0fb74cf829b6267ec715e2de4f7fa094e7030d850f44b61",
	"0016_devin_antigravity.sql":              "86c1f5bbd72ada560dba9e7e22b50384e418d46b3b7aecf47c865036aec7a136",
	"0017_llm_thinking_and_ttft.sql":          "bb496fc0b9313891ba626d3cb14aea6eecb67cfb048543067444f1541a725044",
	"0018_task_role_llm_and_workers.sql":      "24fb068ea0ed474e0007023385bd24f2cf83b25602d330af625b87083cae5e36",
	"0019_claude_cli.sql":                     "eb38e5d532b36e541520d9ce9778e416f4021bf9cedb185529dd22347c5a5af0",
	"0020_consolidate_claude_cli.sql":         "987e0a29f3db4d079107ae46fc3708d8b2d320a0287fa6fc20acdf626087ddd9",
	"0021_scope_mainagent_secrag.sql":         "ab3af4aa7d7ed00cb59291cce19eb8cacfa275c14cf911519ed9473c3ab8be8a",
	"0022_task_engagement_charter.sql":        "6b0eca8760cb1d08560a16bedfaba0301a982febce965c1631422e053dfffa88",
	"0023_finding_playbook_state.sql":         "c240104af10d2445aa37f5ce3750867c108823f5e2007a5754a9ca6f0588df97",
	"0024_task_stop_loss.sql":                 "f343189f7afe81f73e53d2aaa10555f3b2830453ecc799dedc5e28a48309b290",
	"0025_finding_verification_pipeline.sql":  "a12ab3c9280721add1f42674e5b949210ca5fd60405a2a3ad7f0e96b8fdc71be",
	"0026_passive_signals.sql":                "8bcab5edb406eadbdb1be942af70b6bf8a3edd5e2f5bbbaab861297bea28e752",
	"0027_mcp_tool_metadata.sql":              "59b02875dc6fab8de691a7719761fa9f1e33177fd31055d8d0132967da296514",
	"0028_task_reference_dirs.sql":            "ab1fbcadeb4476eb29080df4c9b5247ed51e28d839e1d1da0ba9eded000ee1c2",
	"0029_traffic_sessions.sql":               "3d49ca6aa10d7426f1fb194e590233fecd83f8d58d091a3680306cebc7aafcce",
	"0030_oob_correlations.sql":               "b8a64199563644cd2f20d4cd8086515cdd060ce1e3764f1313fdee24dcd9a3bf",
	"0031_task_scoped_rewrites.sql":           "973b6a219dd94a7c789e44248d94924f75f79143dce6a3c92e65bd4cfae7d51a",
	"0032_oob_interactions_task_idx.sql":      "a181727a20bded13ed328768ad121fb9a8e2882b8db13c08e05a75888b0f0458",
	"0033_harden_rm_intercept_rule.sql":       "4bd0d1bc7eae581fba57111d1cce793af23a5869e2a00f072d7bb787068f265c",
	"0034_opendesign_qoder_cli.sql":           "7d7758265906fe56187fef00ccac2c1fc4ae0ab0b6cb6eced8a8bcfb3dd7a8e0",
	"0035_verification_pipeline_metrics.sql":  "4fc0cb05cd536478d9e7bbe46b5625b55b17ad57a2ef97997e14d534c33ed900",
	"0036_finding_screenshots.sql":            "1cadcf0ebaf555e5992edbaeef1d3883ff414f25647d2dc480ab325194706a73",
	"0037_surface_memory_and_kb_outcomes.sql": "ec4252084dec1d3bcd2b881c7781673abee6c817034b9a66259c688f1c220929",
	"0038_finding_dedup_key.sql":              "54ae08e3a8f1f59801a06e111deb912918afcf9e54b174a0afc06ca98511e018",
}

func TestMigrationsSequentialIdempotentAndImmutable(t *testing.T) {
	entries, err := os.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	var sqlFiles []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			sqlFiles = append(sqlFiles, e.Name())
		}
	}
	sort.Strings(sqlFiles)
	if len(sqlFiles) < len(shippedMigrationSHA256) {
		t.Fatalf("expected at least %d migrations, found %d", len(shippedMigrationSHA256), len(sqlFiles))
	}

	schemaRaw, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatalf("read schema.sql: %v", err)
	}
	schemaLower := strings.ToLower(string(schemaRaw))

	rePrefix := regexp.MustCompile(`^(\d{4})_`)
	reCreate := regexp.MustCompile(`(?i)\bCREATE\s+(?:UNIQUE\s+)?(TABLE|INDEX)\b`)
	reAddCol := regexp.MustCompile(`(?i)\bADD\s+COLUMN\b`)
	reCreateTableName := regexp.MustCompile(`(?i)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-zA-Z0-9_]+)`)

	seen := map[string]bool{}
	for idx, name := range sqlFiles {
		seen[name] = true
		m := rePrefix.FindStringSubmatch(name)
		if m == nil {
			t.Errorf("migration %s does not start with NNNN_ prefix", name)
			continue
		}
		num, err := strconv.Atoi(m[1])
		if err != nil || num != idx+1 {
			t.Errorf("migration %s has sequence %d, want %04d", name, num, idx+1)
		}

		raw, err := os.ReadFile(filepath.Join("migrations", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if wantHash, frozen := shippedMigrationSHA256[name]; frozen {
			sum := sha256.Sum256(raw)
			if gotHash := hex.EncodeToString(sum[:]); gotHash != wantHash {
				t.Errorf("shipped migration %s was modified (got sha256=%s, want %s); add a new sequential migration instead", name, gotHash, wantHash)
			}
		}

		for lineNo, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "--") {
				continue
			}
			upper := strings.ToUpper(trimmed)
			if reCreate.MatchString(trimmed) && !strings.Contains(upper, "IF NOT EXISTS") {
				t.Errorf("migration %s:%d CREATE statement must use IF NOT EXISTS: %s", name, lineNo+1, trimmed)
			}
			if reAddCol.MatchString(trimmed) && !strings.Contains(upper, "IF NOT EXISTS") {
				t.Errorf("migration %s:%d ADD COLUMN must use IF NOT EXISTS: %s", name, lineNo+1, trimmed)
			}
		}

		if num >= 25 {
			for _, tm := range reCreateTableName.FindAllStringSubmatch(string(raw), -1) {
				tbl := strings.ToLower(tm[1])
				if !strings.Contains(schemaLower, "create table if not exists "+tbl) {
					t.Errorf("migration %s creates table %q which is missing from db/schema.sql", name, tbl)
				}
			}
		}
	}

	for name := range shippedMigrationSHA256 {
		if !seen[name] {
			t.Errorf("shipped migration %s was deleted", name)
		}
	}
}

// nonSecretSchemaColumns explicitly documents columns whose names match
// sensitive keywords but store only masked/non-secret metadata.
var nonSecretSchemaColumns = map[string]bool{
	"llm_profiles.api_key_hint":        true,
	"company_surface_memory.auth_role": true,
}

func TestSecretSchemaColumnsRegistered(t *testing.T) {
	registered := map[string]bool{}
	for _, sc := range secretColumns {
		if sc.setting == "" {
			registered[strings.ToLower(sc.table+"."+sc.col)] = true
		}
	}

	sqlPaths := []string{"schema.sql"}
	if matches, err := filepath.Glob("migrations/*.sql"); err == nil {
		sort.Strings(matches)
		sqlPaths = append(sqlPaths, matches...)
	}

	reSensitive := regexp.MustCompile(`(?i)(secret|password|passwd|api_key|access_token|refresh_token|id_token|credential|proxy|auth|cookie|private_key)`)
	reTableStart := regexp.MustCompile(`(?i)^\s*CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+([a-zA-Z0-9_]+)\s*\(`)
	reAlterAdd := regexp.MustCompile(`(?i)ALTER\s+TABLE\s+([a-zA-Z0-9_]+)\s+ADD\s+COLUMN(?:\s+IF\s+NOT\s+EXISTS)?\s+([a-zA-Z0-9_]+)`)
	reConstraint := regexp.MustCompile(`(?i)^(PRIMARY|UNIQUE|FOREIGN|CHECK|CONSTRAINT)\b`)

	for _, p := range sqlPaths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		lines := strings.Split(string(raw), "\n")
		curTable := ""
		depth := 0
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "--") {
				continue
			}
			if curTable == "" {
				if m := reTableStart.FindStringSubmatch(trimmed); m != nil {
					curTable = strings.ToLower(m[1])
					depth = strings.Count(trimmed, "(") - strings.Count(trimmed, ")")
					if depth <= 0 {
						curTable = ""
					}
					continue
				}
			} else {
				if depth == 1 && !strings.HasPrefix(trimmed, ")") && !reConstraint.MatchString(trimmed) {
					fields := strings.Fields(trimmed)
					if len(fields) > 0 {
						col := strings.ToLower(strings.Trim(fields[0], `",`))
						if reSensitive.MatchString(col) {
							key := curTable + "." + col
							if !registered[key] && !nonSecretSchemaColumns[key] {
								t.Errorf("%s defines sensitive column %q not registered in db/secrets.go secretColumns", p, key)
							}
						}
					}
				}
				depth += strings.Count(trimmed, "(") - strings.Count(trimmed, ")")
				if depth <= 0 {
					curTable = ""
					depth = 0
				}
			}
		}

		for _, m := range reAlterAdd.FindAllStringSubmatch(string(raw), -1) {
			tbl, col := strings.ToLower(m[1]), strings.ToLower(m[2])
			if reSensitive.MatchString(col) {
				key := tbl + "." + col
				if !registered[key] && !nonSecretSchemaColumns[key] {
					t.Errorf("%s adds sensitive column %q not registered in db/secrets.go secretColumns", p, key)
				}
			}
		}
	}
}

func TestNoNestedQueriesDuringRowsIteration(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob db/*.go: %v", err)
	}
	fset := token.NewFileSet()
	dbQueryMethods := map[string]bool{
		"Query": true, "QueryRow": true, "QueryContext": true, "QueryRowContext": true,
		"Exec": true, "ExecContext": true,
	}

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			fl, ok := n.(*ast.ForStmt)
			if !ok || fl.Cond == nil {
				return true
			}
			call, ok := fl.Cond.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Next" {
				return true
			}
			// Inside `for rows.Next() { ... }`, disallow direct pool/tx queries.
			ast.Inspect(fl.Body, func(inner ast.Node) bool {
				ic, ok := inner.(*ast.CallExpr)
				if !ok {
					return true
				}
				isel, ok := ic.Fun.(*ast.SelectorExpr)
				if !ok || !dbQueryMethods[isel.Sel.Name] {
					return true
				}
				pos := fset.Position(ic.Pos())
				t.Errorf("%s:%d: nested %s() call while iterating open rows (collect, close rows, then query)", pos.Filename, pos.Line, isel.Sel.Name)
				return true
			})
			return true
		})
	}
}

func TestBrowserMCPUsesPatchrightOnly(t *testing.T) {
	if browserMCPCommand != "patchright-mcp" {
		t.Fatalf("browserMCPCommand = %q, want patchright-mcp", browserMCPCommand)
	}
	if !strings.Contains(browserMCPSeedArgs, `"--browser"`) || !strings.Contains(browserMCPSeedArgs, `"chromium"`) {
		t.Fatalf("browserMCPSeedArgs = %q, must include --browser chromium", browserMCPSeedArgs)
	}
	_ = fmt.Sprint(browserMCPName)
}
