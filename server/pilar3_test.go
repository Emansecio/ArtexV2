package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

func TestResolveAutoSkillsAndBuildMessages(t *testing.T) {
	got := resolveAutoSkills(agent.IntentModeStaticAnalysis, "Audit /api/v1/users GraphQL and k8s cluster")
	if len(got) != 2 || got[0] != "codeaudit" || got[1] != "api-security" {
		t.Fatalf("resolveAutoSkills(static_analysis) = %v, want [codeaudit api-security]", got)
	}
	gotAD := resolveAutoSkills(agent.IntentModeActiveVerification, "Enumerate ADCS templates via Kerberos")
	if !slices.Contains(gotAD, "ad-adcs-pentest") {
		t.Fatalf("resolveAutoSkills(ADCS) = %v, want ad-adcs-pentest", gotAD)
	}

	reg, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("skill.LoadDir: %v", err)
	}
	invoked := []string{}
	reg.OnInvoke = func(s skill.Skill) string {
		invoked = append(invoked, s.Name)
		return "unlocked mcp tools"
	}
	msgs := buildAutoSkillMessages(reg, []string{"api-security", "k8s-cluster-audit"})
	if len(msgs) != 2 || len(invoked) != 2 {
		t.Fatalf("buildAutoSkillMessages = %d msgs, invoked=%v; want 2", len(msgs), invoked)
	}
}

type stubSkillUsageWriter struct {
	rows []*db.SkillUsage
}

func (w *stubSkillUsageWriter) InsertSkillUsage(u *db.SkillUsage) error {
	w.rows = append(w.rows, u)
	return nil
}

func TestMeterSkillRecordsMissReason(t *testing.T) {
	allReg, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Fatalf("skill.LoadDir: %v", err)
	}
	visibleReg := skill.NewRegistry()
	if s, ok := allReg.Get("api-recon"); ok {
		visibleReg.Add(s)
	}
	writer := &stubSkillUsageWriter{}
	noop := actool.Build(actool.Spec{
		Name: "Skill",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
	metered := meterSkillTool(noop, writer, visibleReg, allReg, "worker", agent.RunInfo{TaskID: 1})

	_, _ = metered.Call(context.Background(), json.RawMessage(`{"name":"api-security"}`), nil)
	_, _ = metered.Call(context.Background(), json.RawMessage(`{"name":"nonexistent-skill-xyz"}`), nil)
	_, _ = metered.Call(context.Background(), json.RawMessage(`{"name":"api-recon"}`), nil)

	if len(writer.rows) != 3 {
		t.Fatalf("expected 3 skill_usage rows, got %d", len(writer.rows))
	}
	if writer.rows[0].Found || writer.rows[0].MissReason != "visibility_disabled" {
		t.Fatalf("row[0] = %+v, want Found=false MissReason=visibility_disabled", writer.rows[0])
	}
	if writer.rows[1].Found || writer.rows[1].MissReason != "not_found" {
		t.Fatalf("row[1] = %+v, want Found=false MissReason=not_found", writer.rows[1])
	}
	if !writer.rows[2].Found || writer.rows[2].MissReason != "" {
		t.Fatalf("row[2] = %+v, want Found=true MissReason=''", writer.rows[2])
	}
}

func TestParseSecragCVEOutputAndDocRefs(t *testing.T) {
	raw := "### [1] [cisa-kev] Next.js Auth Bypass\n- CVE-2025-29927 (GHSA-f82v-jwr5-mffw)\n- ref: `doc_id=42`, `section_id=7`\n- ref: `doc_id=99`, `section_id=3`"
	advs, refs, ok := parseSecragCVEOutput(raw)
	if !ok || len(advs) != 2 || advs[0] != "CVE-2025-29927" || advs[1] != "GHSA-F82V-JWR5-MFFW" {
		t.Fatalf("parseSecragCVEOutput = (%v, %v, %v)", advs, refs, ok)
	}
	if len(refs) != 2 || refs[0] != "42:7" || refs[1] != "99:3" {
		t.Fatalf("docRefs = %v, want [42:7 99:3]", refs)
	}
	if _, _, neg := parseSecragCVEOutput("No known vulnerabilities found for nginx 1.27.0"); neg {
		t.Fatal("negative response must return ok=false")
	}
}

func TestAutoExportVerifiedFindingPlaybook(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	task, err := pg.CreateTask("auto playbook export", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.DeleteFindingsByTask(task.ID)
		_ = pg.DeleteTask(task.ID)
	})

	es := pg.Exploration(task.ExplorationID)
	rec, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID:                    task.ID,
		VulnClass:                 "IDOR",
		Name:                      "Horizontal IDOR on invoice download",
		Severity:                  db.SeverityHigh,
		Summary:                   "Missing object ownership check allows reading another tenant's invoice by changing numeric id.",
		Evidence:                  "GET /api/invoices/102 with user A token returned user B invoice JSON.",
		InitialVerificationStatus: db.VerificationVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pg.Exec(`UPDATE findings SET report=$2, poe_level=3 WHERE id=$1`, rec.FindingID,
		"## Summary\nMissing object ownership check on GET /api/invoices/{id}.\n\n## Reproduction\n1. Authenticate as a low-privilege user.\n2. Replay GET /api/invoices/102.\n\n## Remediation\nEnforce tenant ownership checks on invoice queries.")

	// Fake secrag-ingest CLI that records invocations and returns valid JSON.
	tmpBinDir := t.TempDir()
	counterFile := filepath.Join(tmpBinDir, "calls.txt")
	fakeBin := filepath.Join(tmpBinDir, "secrag-ingest")
	script := "#!/bin/sh\necho 1 >> " + counterFile + "\necho '{\"ok\":true,\"doc_id\":555,\"unchanged\":false}'\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	s := &Server{
		m:               &Manager{pg: pg, assets: pg.Assets()},
		dataDir:         t.TempDir(),
		secragIngestBin: fakeBin,
	}
	s.autoExportVerifiedFindingPlaybook(rec.FindingID)

	f, err := pg.GetFinding(rec.FindingID)
	if err != nil || f == nil || f.PlaybookDocID == nil || *f.PlaybookDocID != 555 || f.PlaybookContentHash == "" {
		t.Fatalf("expected auto-exported playbook_doc_id=555 and hash, got %+v err=%v", f, err)
	}

	// Second call with unchanged content hash must be a no-op (idempotent).
	s.autoExportVerifiedFindingPlaybook(rec.FindingID)
	callsRaw, _ := os.ReadFile(counterFile)
	if lines := strings.Split(strings.TrimSpace(string(callsRaw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected exactly 1 secrag-ingest call (idempotent), got %d", len(lines))
	}
}
