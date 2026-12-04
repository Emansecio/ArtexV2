package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSanitizeFindingToPlaybookRedactsAndFailsClosed(t *testing.T) {
	f := &db.DBFinding{
		ID:        42,
		VulnClass: "oauth-open-redirect",
		Name:      "AcmeCorp OAuth return_to Bypass on auth.acme-internal.example",
		Severity:  "high",
		Summary:   "Callback at https://auth.acme-internal.example/oauth/callback?code=secret123&next=evil accepts lookalike suffix from 203.0.113.45 for alice@acme-internal.example using token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c.",
		Evidence:  "RAW SECRET EVIDENCE AKIAIOSFODNN7EXAMPLE Cookie: session=rawcookie1234567890",
		Report: strings.Join([]string{
			"## Verification Methodology",
			"Send a probe with Authorization: Bearer topsecretbearervalue9999 and check redirect handling on auth.acme-internal.example.",
			"```http",
			"GET /oauth/callback?state=abc HTTP/1.1",
			"Host: auth.acme-internal.example",
			"Cookie: session=supersecretrawcookie",
			"```",
			"## Raw Evidence",
			"Captured response containing AKIAIOSFODNN7EXAMPLE and ghp_abcdefghijklmnopqrstuvwxyz123456.",
			"## Mitigation",
			"Validate exact origin host and reject suffix-based URI allowlists.",
		}, "\n"),
	}

	pb, err := sanitizeFindingToPlaybook(f, []string{"auth.acme-internal.example", "acme-internal.example", "AcmeCorp", "203.0.113.45"})
	if err != nil {
		t.Fatalf("sanitizeFindingToPlaybook failed: %v", err)
	}
	for _, forbidden := range []string{
		"acme-internal.example",
		"AcmeCorp",
		"203.0.113.45",
		"alice@acme-internal.example",
		"eyJhbGciOiJIUzI1NiJ9",
		"topsecretbearervalue9999",
		"supersecretrawcookie",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz123456",
		"code=secret123",
	} {
		if strings.Contains(strings.ToLower(pb.Markdown), strings.ToLower(forbidden)) {
			t.Fatalf("sanitized playbook leaked %q:\n%s", forbidden, pb.Markdown)
		}
	}
	if !strings.Contains(pb.Markdown, "https://<target-host>/oauth/callback") {
		t.Fatalf("expected normalized URL path in playbook:\n%s", pb.Markdown)
	}
	if !strings.Contains(pb.Markdown, "Validate exact origin host") {
		t.Fatalf("expected safe mitigation section preserved:\n%s", pb.Markdown)
	}

	// Post-sanitization verifier must fail closed if any target term or secret survives.
	if err := verifySanitizedPlaybook("A long enough technical playbook referencing secret.victim.example directly in prose.", []string{"victim.example"}); !errors.Is(err, ErrPlaybookSanitizationFailed) {
		t.Fatalf("expected fail-closed error for leaked target domain, got: %v", err)
	}
	if err := verifySanitizedPlaybook("A long enough technical playbook referencing 198.51.100.22 directly in prose.", nil); !errors.Is(err, ErrPlaybookSanitizationFailed) {
		t.Fatalf("expected fail-closed error for literal IP, got: %v", err)
	}
	if err := verifySanitizedPlaybook("A long enough technical playbook referencing 2001:db8::1 directly in prose.", nil); !errors.Is(err, ErrPlaybookSanitizationFailed) {
		t.Fatalf("expected fail-closed error for compressed IPv6, got: %v", err)
	}
	if err := verifySanitizedPlaybook("A long enough technical playbook referencing Authorization: Bearer rawtoken1234567890.", nil); !errors.Is(err, ErrPlaybookSanitizationFailed) {
		t.Fatalf("expected fail-closed error for raw bearer token, got: %v", err)
	}

	// Wildcard company scope '*.wildcard-corp.test' and compressed IPv6 must both be stripped cleanly.
	f2 := &db.DBFinding{
		ID:        43,
		VulnClass: "ssrf",
		Name:      "SSRF to internal IPv6 on api.wildcard-corp.test",
		Severity:  "high",
		Summary:   "Pivot reached fe80::abcd:1234 and api.wildcard-corp.test via metadata redirect.",
	}
	pb2, err := sanitizeFindingToPlaybook(f2, []string{"*.wildcard-corp.test"})
	if err != nil {
		t.Fatalf("wildcard/ipv6 sanitization failed: %v", err)
	}
	if strings.Contains(pb2.Markdown, "wildcard-corp.test") || strings.Contains(pb2.Markdown, "fe80::") {
		t.Fatalf("leaked wildcard domain or compressed ipv6:\n%s", pb2.Markdown)
	}

	// UTF-8 safe preview truncation never splits multibyte runes.
	mb := strings.Repeat("á", 300) // 600 bytes
	trunc := truncateUTF8(mb, 500)
	if !strings.HasSuffix(trunc, "...") || len(trunc) > 503 {
		t.Fatalf("unexpected truncateUTF8 output len=%d", len(trunc))
	}
	for _, r := range trunc {
		if r == '\uFFFD' {
			t.Fatalf("truncateUTF8 produced invalid UTF-8 replacement rune")
		}
	}

	// Timestamps (HH:MM:SS) and C++/CSS '::' tokens must NOT be falsely flagged as IPv6.
	if err := verifySanitizedPlaybook("A long enough technical playbook noted at 12:34:56 mentioning std::bad and CSS ::cafe safely.", nil); err != nil {
		t.Fatalf("unexpected false positive on timestamp/:: token: %v", err)
	}

	// Raw HTTP/2 request block is stripped and CLI JSON error message is unwrapped cleanly.
	h2Method := extractSafeMethodology("## Steps\nVerify origin check.\n```http\nGET /admin HTTP/2\nHost: internal.test\n```\nDone.")
	if strings.Contains(h2Method, "GET /admin HTTP/2") {
		t.Fatalf("raw HTTP/2 block was not stripped: %q", h2Method)
	}
	if got := parsePlaybookCLIError([]byte(`{"ok":false,"error":"unsanitized ipv6 detected"}`)); got != "unsanitized ipv6 detected" {
		t.Fatalf("parsePlaybookCLIError=%q", got)
	}
}

func TestTaskKBTelemetryEndpointAndAggregation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	task, err := m.CreateTask("KB telemetry test task", "Verify KB telemetry aggregation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	// Seed an intent that yields a confirmed finding, plus secrag tool_use/tool_result activity.
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "Check CL.TE smuggling"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	findingNodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"vulnclass": "http-smuggling", "severity": "high", "summary": "Confirmed CL.TE"}, 0, "confirmed", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.Link(intentID, db.RelYields, findingNodeID); err != nil {
		t.Fatal(err)
	}
	// Second finding NOT linked to any KB-using intent.
	if _, err := task.Store.AddNode(db.KindFinding, map[string]any{"vulnclass": "info-leak", "severity": "low", "summary": "Header leak"}, 0, "confirmed", "work#2", nil); err != nil {
		t.Fatal(err)
	}

	acts := []db.Activity{
		{NodeID: &intentID, Worker: "work#1", Kind: "tool_use", Tool: "mcp__secrag__kb_search", Summary: "search smuggling"},
		{NodeID: &intentID, Worker: "work#1", Kind: "tool_result", Tool: "mcp__secrag__kb_search", Detail: "- ref: `doc_id=1`, `section_id=2` | source: `portswigger-labs` | category: `web`\n- ref: `doc_id=3`, `section_id=4` | source: `web-research` | category: `web`"},
		{NodeID: &intentID, Worker: "work#1", Kind: "tool_use", Tool: "mcp__secrag__kb_read_section", Summary: "read section"},
		{NodeID: &intentID, Worker: "work#1", Kind: "tool_result", Tool: "mcp__secrag__kb_read_section", Detail: "- source: `portswigger-labs` | category: `web`"},
		{Worker: "planner", Kind: "tool_use", Tool: "mcp__secrag__kb_check_package", Summary: "check next-auth"},
		{Worker: "planner", Kind: "tool_result", Tool: "mcp__secrag__kb_check_package", Detail: "- source: `ghsa-advisories` | severity: `high`"},
		{Worker: "work#1", Kind: "tool_use", Tool: "mcp__secrag__kb_lookup_cve", Summary: "lookup CVE legacy format"},
		{Worker: "work#1", Kind: "tool_result", Tool: "mcp__secrag__kb_lookup_cve", Detail: "### [1] [cisa-kev] Example KEV\n- ref: `doc_id=9`, `section_id=1`"},
		{Worker: "work#1", Kind: "tool_use", Tool: "mcp__secrag__kb_lookup_cve", Summary: "lookup CVE new format"},
		{Worker: "work#1", Kind: "tool_result", Tool: "mcp__secrag__kb_lookup_cve", Detail: "### [1] [cisa-kev] Example KEV\n- ref: `doc_id=9`, `section_id=1` | source: `cisa-kev`"},
	}
	for _, a := range acts {
		if _, err := task.Store.AppendActivity(a); err != nil {
			t.Fatal(err)
		}
	}

	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/kb-telemetry", nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskKBTelemetry(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	var got db.KBTelemetry
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if got.TotalCalls != 5 {
		t.Fatalf("total_calls=%d want 5", got.TotalCalls)
	}
	if got.TotalFindings != 2 || got.FindingsWithKB != 1 {
		t.Fatalf("findings=%d/%d want 1/2", got.FindingsWithKB, got.TotalFindings)
	}
	if len(got.ByTool) != 4 {
		t.Fatalf("by_tool=%+v want 4 tools", got.ByTool)
	}
	if len(got.ByWorker) != 2 || got.ByWorker[0].Worker != "work#1" || got.ByWorker[0].Calls != 4 {
		t.Fatalf("unexpected by_worker=%+v", got.ByWorker)
	}
	srcHits := map[string]int{}
	for _, sc := range got.TopSources {
		srcHits[sc.Source] = sc.Hits
	}
	if srcHits["portswigger-labs"] != 2 || srcHits["cisa-kev"] != 2 {
		t.Fatalf("unexpected top_sources=%+v (want portswigger-labs=2, cisa-kev=2 without double counting)", got.TopSources)
	}
}

func TestResolveSecragIngestBinFallback(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "tools", "secrag-mcp", "secrag-ingest")
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(tmp, "empty-path"))
	t.Setenv("HOME", tmp)
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	s := &Server{}
	got, err := s.resolveSecragIngestBin()
	if err != nil {
		t.Fatalf("resolveSecragIngestBin failed: %v", err)
	}
	want := filepath.Join("tools", "secrag-mcp", "secrag-ingest")
	if got != want {
		t.Fatalf("got=%q want=%q", got, want)
	}
}

func TestPlaybookOpsecHardening(t *testing.T) {
	awsSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	f := &db.DBFinding{
		ID:        99,
		VulnClass: "ssrf-credential-leak",
		Name:      "SSRF leaking secrets on api.acme-bank.example",
		Severity:  "critical",
		Summary:   "Secret key " + awsSecret + ` and {"client_secret":"super_secret_token_99","password":"my_raw_password1"} exposed; acme-bank internal panel unreachable externally.`,
		Report:    "## Steps\n```bash\ncurl -H 'Cookie: session=abc123def456' https://api.acme-bank.example/v1/admin\n```",
	}
	pb, err := sanitizeFindingToPlaybook(f, []string{"api.acme-bank.example"})
	if err != nil {
		t.Fatalf("sanitizeFindingToPlaybook failed: %v", err)
	}
	for _, leak := range []string{awsSecret, "super_secret_token_99", "my_raw_password1", "session=abc123def456", "acme-bank"} {
		if strings.Contains(strings.ToLower(pb.Markdown), strings.ToLower(leak)) {
			t.Fatalf("sanitized markdown leaked %q:\n%s", leak, pb.Markdown)
		}
	}
	if err := verifySanitizedPlaybook("## Check\n```bash\ncurl -H 'Cookie: rawcookie=secret123456' https://<target-host>/\n```", nil); !errors.Is(err, ErrPlaybookSanitizationFailed) {
		t.Fatalf("expected fail-closed on inline curl Cookie header, got %v", err)
	}
	if err := verifySanitizedPlaybook(`## Check\nConfig leaked {"client_secret": "raw_secret_val_99"} inside JS response body.`, nil); !errors.Is(err, ErrPlaybookSanitizationFailed) {
		t.Fatalf("expected fail-closed on JSON client_secret, got %v", err)
	}
}

func writeFakeSecragIngestCLI(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	logFile := filepath.Join(dir, "invocations.log")
	script := `#!/bin/sh
echo "$@" >> "` + logFile + `"
case "$*" in
  *--delete-playbook*)
    echo '{"ok":true,"deleted":true,"doc_id":777}'
    ;;
  *--add-playbooks-batch*)
    if [ -n "$ARTEX_TEST_BATCH_FAIL_FID" ]; then
      echo '{"ok":true,"results":[{"ok":true,"doc_id":888,"rel_path":"finding-'"$ARTEX_TEST_BATCH_FID"'.md","chunks":2,"unchanged":false},{"ok":false,"rel_path":"finding-'"$ARTEX_TEST_BATCH_FAIL_FID"'.md","error":"simulated batch item failure"}]}'
    else
      echo '{"ok":true,"results":[{"ok":true,"doc_id":888,"rel_path":"finding-'"$ARTEX_TEST_BATCH_FID"'.md","chunks":2,"unchanged":false}]}'
    fi
    ;;
  *)
    echo '{"ok":true,"doc_id":777,"title":"Confirmed XSS Pattern","category":"web","rel_path":"finding.md","chunks":2,"unchanged":false}'
    ;;
esac
`
	bin := filepath.Join(dir, "secrag-ingest")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, logFile
}

func TestExportFindingPlaybookDryRunAndStatusGuard(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	fakeBin, logFile := writeFakeSecragIngestCLI(t)
	s := &Server{m: m, dataDir: t.TempDir(), secragIngestBin: fakeBin}

	fid, err := m.pg.AddFinding(0, 0, "reflected-xss", "Reflected XSS in Search", "medium",
		"Parameter q reflects unescaped SVG payload in response body without CSP protection.",
		"raw evidence", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFinding(fid) })
	idStr := strconv.FormatInt(fid, 10)

	// 1. Dry-run on pending finding succeeds without spawning secrag-ingest and returns warning + markdown.
	reqDry := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+idStr+"/export-playbook", strings.NewReader(`{"dry_run":true}`))
	reqDry.SetPathValue("id", idStr)
	recDry := httptest.NewRecorder()
	s.exportFindingPlaybook(recDry, reqDry)
	if recDry.Code != http.StatusOK {
		t.Fatalf("dry_run status=%d body=%s", recDry.Code, recDry.Body.String())
	}
	var dryResp struct {
		OK       bool     `json:"ok"`
		DryRun   bool     `json:"dry_run"`
		Markdown string   `json:"markdown"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal(recDry.Body.Bytes(), &dryResp); err != nil || !dryResp.DryRun || dryResp.Markdown == "" || len(dryResp.Warnings) == 0 {
		t.Fatalf("unexpected dry_run response: err=%v body=%s", err, recDry.Body.String())
	}
	if _, stErr := os.Stat(logFile); !errors.Is(stErr, os.ErrNotExist) {
		t.Fatalf("dry_run must not invoke CLI")
	}

	// 2. Real export on pending finding without force=true returns 409 Conflict.
	reqGuard := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+idStr+"/export-playbook", strings.NewReader(`{}`))
	reqGuard.SetPathValue("id", idStr)
	recGuard := httptest.NewRecorder()
	s.exportFindingPlaybook(recGuard, reqGuard)
	if recGuard.Code != http.StatusConflict {
		t.Fatalf("expected 409 for pending finding without force, got %d: %s", recGuard.Code, recGuard.Body.String())
	}

	// 3. Confirmed finding with operator-edited markdown containing secret fails closed (422).
	if _, err := m.pg.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	reqLeaky := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+idStr+"/export-playbook",
		strings.NewReader(`{"markdown":"# Edited\nOperator accidentally pasted AKIAIOSFODNN7EXAMPLE in edited body text."}`))
	reqLeaky.SetPathValue("id", idStr)
	recLeaky := httptest.NewRecorder()
	s.exportFindingPlaybook(recLeaky, reqLeaky)
	if recLeaky.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on leaky edited markdown, got %d: %s", recLeaky.Code, recLeaky.Body.String())
	}

	// 4. Clean confirmed export invokes CLI with --data-dir and persists playbook_doc_id in PG.
	reqOK := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+idStr+"/export-playbook",
		strings.NewReader(`{"title":"Confirmed XSS Pattern","markdown":"# Confirmed XSS Pattern\nTest SVG onload reflection across query inputs."}`))
	reqOK.SetPathValue("id", idStr)
	recOK := httptest.NewRecorder()
	s.exportFindingPlaybook(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", recOK.Code, recOK.Body.String())
	}
	cliLog, err := os.ReadFile(logFile)
	if err != nil || !strings.Contains(string(cliLog), "--data-dir ") {
		t.Fatalf("expected --data-dir passed to CLI, log=%q err=%v", string(cliLog), err)
	}
	updated, err := m.pg.GetFinding(fid)
	if err != nil || updated.PlaybookDocID == nil || *updated.PlaybookDocID != 777 {
		t.Fatalf("expected PlaybookDocID=777 persisted in DB, got %+v err=%v", updated, err)
	}
}

func TestDeleteAndBulkExportFindingPlaybooks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	fakeBin, _ := writeFakeSecragIngestCLI(t)
	s := &Server{m: m, dataDir: t.TempDir(), secragIngestBin: fakeBin}

	fidConfirmed, err := m.pg.AddFinding(0, 0, "bola", "BOLA on Invoices", "high",
		"Missing object ownership check allows reading invoices for neighboring tenant identifiers.",
		"raw", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFinding(fidConfirmed) })
	if _, err := m.pg.SetFindingStatus(fidConfirmed, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	fidPending, err := m.pg.AddFinding(0, 0, "xss", "Pending XSS", "low",
		"Unverified pending reflection report with sufficient descriptive text length.",
		"raw", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFinding(fidPending) })

	// Second confirmed finding whose CLI batch result simulates a per-item failure
	fidFail, err := m.pg.AddFinding(0, 0, "sqli", "SQLi Batch Fail Test", "medium",
		"Parameter sort allows SQL injection in reporting endpoint with verified syntax response.",
		"raw", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.DeleteFinding(fidFail) })
	if _, err := m.pg.SetFindingStatus(fidFail, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ARTEX_TEST_BATCH_FID", strconv.FormatInt(fidConfirmed, 10))
	t.Setenv("ARTEX_TEST_BATCH_FAIL_FID", strconv.FormatInt(fidFail, 10))
	bodyJSON := `{"ids":[` + strconv.FormatInt(fidConfirmed, 10) + `,` + strconv.FormatInt(fidPending, 10) + `,` + strconv.FormatInt(fidFail, 10) + `]}`
	reqBulk := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/bulk-export-playbooks", strings.NewReader(bodyJSON))
	recBulk := httptest.NewRecorder()
	s.bulkExportFindingPlaybooks(recBulk, reqBulk)
	if recBulk.Code != http.StatusOK {
		t.Fatalf("bulk status=%d body=%s", recBulk.Code, recBulk.Body.String())
	}
	var bulkResp struct {
		OK       bool `json:"ok"`
		Exported int  `json:"exported"`
		Skipped  int  `json:"skipped"`
		Failed   int  `json:"failed"`
	}
	if err := json.Unmarshal(recBulk.Body.Bytes(), &bulkResp); err != nil {
		t.Fatal(err)
	}
	if !bulkResp.OK || bulkResp.Exported != 1 || bulkResp.Skipped != 1 || bulkResp.Failed != 1 {
		t.Fatalf("unexpected bulk counts: %+v", bulkResp)
	}
	gotConf, err := m.pg.GetFinding(fidConfirmed)
	if err != nil || gotConf.PlaybookDocID == nil || *gotConf.PlaybookDocID != 888 {
		t.Fatalf("expected fidConfirmed PlaybookDocID=888, got %+v err=%v", gotConf, err)
	}

	// DELETE unexports and clears DB state cleanly.
	idStr := strconv.FormatInt(fidConfirmed, 10)
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/exploration/findings/"+idStr+"/export-playbook", nil)
	reqDel.SetPathValue("id", idStr)
	recDel := httptest.NewRecorder()
	s.deleteFindingPlaybook(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("delete status=%d body=%s", recDel.Code, recDel.Body.String())
	}
	cleared, err := m.pg.GetFinding(fidConfirmed)
	if err != nil || cleared.PlaybookDocID != nil || cleared.PlaybookExportedAt != nil || cleared.PlaybookContentHash != "" {
		t.Fatalf("expected cleared playbook state after DELETE, got %+v err=%v", cleared, err)
	}

	// Missing CLI item from stdout results must synthesize error item for the requested ID (never zero-valued ID=0).
	t.Setenv("ARTEX_TEST_BATCH_FAIL_FID", "")
	reqOmit := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/bulk-export-playbooks",
		strings.NewReader(`{"ids":[`+strconv.FormatInt(fidConfirmed, 10)+`,`+strconv.FormatInt(fidFail, 10)+`]}`))
	recOmit := httptest.NewRecorder()
	s.bulkExportFindingPlaybooks(recOmit, reqOmit)
	if recOmit.Code != http.StatusOK {
		t.Fatalf("omit bulk status=%d body=%s", recOmit.Code, recOmit.Body.String())
	}
	var omitResp struct {
		Exported int `json:"exported"`
		Failed   int `json:"failed"`
		Results  []struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
			Error  string `json:"error"`
		} `json:"results"`
	}
	if err := json.Unmarshal(recOmit.Body.Bytes(), &omitResp); err != nil {
		t.Fatal(err)
	}
	if omitResp.Exported != 1 || omitResp.Failed != 1 || len(omitResp.Results) != 2 {
		t.Fatalf("unexpected omit counts: %+v", omitResp)
	}
	if omitResp.Results[1].ID != fidFail || omitResp.Results[1].Status != "error" || !strings.Contains(omitResp.Results[1].Error, "missing from indexer output") {
		t.Fatalf("expected synthesized missing error for id %d, got %+v", fidFail, omitResp.Results[1])
	}
}

func TestPlaybookRound1RegressionFixes(t *testing.T) {
	// 1. Placeholder & static-template self-corruption (api.target.com + task Name "Verification")
	f := &db.DBFinding{
		ID:        91,
		VulnClass: "ssrf",
		Name:      "SSRF via Webhook URL on api.target.com",
		Severity:  "high",
		Summary:   "Sending https://api.target.com/v1/hook reaches internal service during Verification phase.",
		Report:    "## Verification Methodology\n\nSend SSRF probe to https://api.target.com/v1/hook and inspect metadata response.",
	}
	pb, err := sanitizeFindingToPlaybook(f, []string{"api.target.com", "Verification"})
	if err != nil {
		t.Fatalf("unexpected self-corruption error: %v", err)
	}
	if !strings.Contains(pb.Markdown, "https://<target-host>/v1/hook") || strings.Contains(pb.Markdown, "<<target-app>") {
		t.Fatalf("corrupted placeholder in markdown:\n%s", pb.Markdown)
	}

	// 2. applyPlaybookOverrides OpSec checks for tags, title, category, and min markdown length
	base := pb
	if err := applyPlaybookOverrides(&base, exportPlaybookReq{
		Tags: []string{"ssrf", "AKIAIOSFODNN7EXAMPLE"},
	}, []string{"api.target.com"}); err == nil {
		t.Fatalf("expected tags secret override to fail")
	}
	base = pb
	if err := applyPlaybookOverrides(&base, exportPlaybookReq{
		Category: "../../bad-category",
	}, nil); err == nil {
		t.Fatalf("expected invalid category override to fail")
	}
	base = pb
	if err := applyPlaybookOverrides(&base, exportPlaybookReq{
		Title:    strings.Repeat("Safe Title ", 5),
		Markdown: "Too short body",
	}, nil); err == nil {
		t.Fatalf("expected short markdown override to fail even when title is long")
	}

	// 3. OpSec regex bypasses: indented headers, --header/-b/compact -H, quoted KV with ':', 32-char Base64 with ==
	opsecCases := []struct {
		name  string
		input string
	}{
		{"indented_auth", "Intro text of enough length for checks.\n    Authorization: Basic dXNlcjpwYXNz\nMore methodology text."},
		{"blockquote_cookie", "> Cookie: session=rawcookie1234567890\n\nAdditional verification details for length."},
		{"curl_long_header_mixed_quotes", "Run:\n```bash\ncurl --header \"Cookie: lang='en'; session=real_secret_999\" https://example/api\n```\nDone."},
		{"curl_compact_H", "Run:\n```bash\ncurl -H\"X-Api-Key: secret123456\" https://example/api\n```"},
		{"curl_cookie_flag", "Run:\n```bash\ncurl -b \"sid=secret123456\" https://example/api\n```"},
		{"redacted_prefix_suffix", "```bash\ncurl -H \"Cookie: <redacted> leaked_secret_999\" https://example/api\n```"},
		{"kv_redacted_prefix_suffix", "Debug env output: password=<redacted>leaked123 during session inspection."},
		{"kv_comma_prefix", "Debug env output: password=P@ss,w0rd1 and api_key=supersecret,part2 leaked in trace."},
		{"kv_backtick_inline", "Check snippet `password=secret123` and \"api_key=secret456\" in report."},
		{"kv_backtick_value", "Inline backtick pair `api_key`: `secret123` and password=`hunter2` leaked."},
		{"json_colon_secret", "Config block {\"password\":\"ab:supersecret999\"} returned from bundle."},
	}
	for _, tc := range opsecCases {
		redacted := redactPlaybookText(tc.input, nil)
		if err := verifySanitizedPlaybook(redacted, nil); err != nil {
			t.Fatalf("%s: redactPlaybookText should produce valid output, got err=%v\noutput=%s", tc.name, err, redacted)
		}
		if strings.Contains(redacted, "dXNlcjpwYXNz") || strings.Contains(redacted, "rawcookie") ||
			strings.Contains(redacted, "real_secret_999") || strings.Contains(redacted, "secret123456") ||
			strings.Contains(redacted, "leaked_secret_999") || strings.Contains(redacted, "leaked123") ||
			strings.Contains(redacted, "w0rd1") || strings.Contains(redacted, "part2") ||
			strings.Contains(redacted, "secret123") || strings.Contains(redacted, "secret456") ||
			strings.Contains(redacted, "hunter2") || strings.Contains(redacted, "supersecret999") {
			t.Fatalf("%s: leaked secret in redacted output:\n%s", tc.name, redacted)
		}
		// Unredacted original must fail verifySanitizedPlaybook directly
		padded := tc.input + "\n" + strings.Repeat("safe padding line ", 3)
		if err := verifySanitizedPlaybook(padded, nil); err == nil {
			t.Fatalf("%s: expected unredacted input to fail verifySanitizedPlaybook", tc.name)
		}
	}
	// 32-char base64 with trailing == must be redacted (len=32, has upper/lower/digit)
	b64Token := "dG9wc2VjcmV0dG9rZW4xMjM0NTY3OA=="
	if len(b64Token) != 32 {
		t.Fatalf("expected len 32, got %d", len(b64Token))
	}
	outB64 := redactPlaybookText("Header value token="+b64Token+" leaked in trace.", nil)
	if strings.Contains(outB64, b64Token) || !strings.Contains(outB64, "<redacted>") {
		t.Fatalf("expected 32-char base64== to redact cleanly, got %q", outB64)
	}

	// 4. resolveSecragDataDir respects SECRAG_DATA_DIR over s.dataDir/secrag
	envDir := filepath.Join(t.TempDir(), "custom-secrag")
	t.Setenv("SECRAG_DATA_DIR", envDir)
	srv := &Server{dataDir: t.TempDir()}
	if got := srv.resolveSecragDataDir(); got != envDir {
		t.Fatalf("resolveSecragDataDir() = %q, want %q", got, envDir)
	}
	// Prose ending in `password:\nvalidate` across a newline must not false-positive as kv_secret
	nlProse := "Missing ownership check on `password`:\nvalidate the server-side authorization token before saving."
	if err := verifySanitizedPlaybook(nlProse, nil); err != nil {
		t.Fatalf("unexpected newline kv false positive: %v", err)
	}
	if err := verifySanitizedPlaybook("Manual edit password=<redacted>,part2 should still be rejected as secret.", nil); err == nil {
		t.Fatalf("expected password=<redacted>,part2 to fail verifySanitizedPlaybook")
	}
	if err := verifySanitizedPlaybook("Check `password=<redacted>` and (api_key=<redacted>), see password=<redacted>.", nil); err != nil {
		t.Fatalf("unexpected inline/delimited redacted rejection: %v", err)
	}
}

func TestParsePlaybookCLIErrorExtractsLastJSONLine(t *testing.T) {
	stderr := []byte("[secrag-ingest] acquiring lock\n{\"ok\": false, \"code\": \"busy\", \"error\": \"KB indexer is currently busy\"}\n")
	if got := parsePlaybookCLIError(stderr); got != "KB indexer is currently busy" {
		t.Fatalf("parsePlaybookCLIError=%q, want busy message", got)
	}
	longRaw := []byte(strings.Repeat("x", 600))
	if got := parsePlaybookCLIError(longRaw); len(got) > 410 {
		t.Fatalf("expected raw fallback truncation, got len=%d", len(got))
	}
}
