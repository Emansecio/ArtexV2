package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestRedactFindingReportCredentialsAndPII(t *testing.T) {
	raw := strings.Join([]string{
		"## Evidence",
		"```http",
		"GET /api/v1/users/42 HTTP/1.1",
		"Host: api.acme.internal",
		"Authorization: Bearer topsecret.session.token1234",
		"Cookie: sid=live-session-cookie-value; csrf=tok123456",
		"X-Api-Key: secret-api-key-9999",
		"X-Request-Id: req-9f8e7d6c5b4a",
		"```",
		"",
		"```bash",
		`curl -s "https://api.acme.internal/me" -H "Authorization: Bearer another-secret-token" -b "sid=abc123def; theme=dark"`,
		"```",
		"",
		"Set-Cookie: auth_sid=supersecretcookie999; Path=/; HttpOnly; SameSite=Lax",
		"JWT leaked: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"AWS: AKIAIOSFODNN7EXAMPLE",
		"GH: ghp_1234567890abcdefghij1234",
		`{"password": "MyRealPassword123!", "user": "alice"}`,
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
		"Card: 4111-1111-1111-1111",
		"SSN: 123-45-6789",
		"CPF: 529.982.247-25",
		"Victim email: alice.smith@acme-corp.io",
	}, "\n")

	out, stats := redactFindingReport(raw)
	if stats.Credentials == 0 || stats.PII != 4 || stats.Total != stats.Credentials+stats.PII {
		t.Fatalf("unexpected redaction stats: %+v\nout:\n%s", stats, out)
	}
	for _, leaked := range []string{
		"topsecret.session.token1234",
		"live-session-cookie-value",
		"tok123456",
		"secret-api-key-9999",
		"another-secret-token",
		"abc123def",
		"supersecretcookie999",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"AKIAIOSFODNN7EXAMPLE",
		"ghp_1234567890abcdefghij1234",
		"MyRealPassword123!",
		"MIIEowIBAAKCAQEAtest",
		"4111-1111-1111-1111",
		"123-45-6789",
		"529.982.247-25",
		"alice.smith@acme-corp.io",
	} {
		if strings.Contains(out, leaked) {
			t.Fatalf("redacted report still contains sensitive string %q:\n%s", leaked, out)
		}
	}
	for _, kept := range []string{
		"https://api.acme.internal/me",
		"Host: api.acme.internal",
		"X-Request-Id: req-9f8e7d6c5b4a",
		"sid=<redacted>",
		"csrf=<redacted>",
		"auth_sid=<redacted>; Path=/; HttpOnly; SameSite=Lax",
		"<redacted-pan-1111>",
		"<redacted-ssn>",
		"<redacted-cpf>",
		"a***@acme-corp.io",
	} {
		if !strings.Contains(out, kept) {
			t.Fatalf("redacted report missing preserved structure %q:\n%s", kept, out)
		}
	}

	// Idempotent: second pass must change nothing.
	out2, stats2 := redactFindingReport(out)
	if out2 != out || stats2.Total != 0 {
		t.Fatalf("redactFindingReport is not idempotent: stats2=%+v", stats2)
	}
}

func TestRedactFindingReportPreservesTargetAndNonPII(t *testing.T) {
	raw := strings.Join([]string{
		"Target: https://10.20.30.40:8443/api/v2/orders/4111111111111112",
		"Synthetic PoC user: tester@example.com andqa@sub.test",
		"Non-SSN version: 000-12-3456, 912-34-5678, Non-CPF: 529.982.247-00",
		"Trace: 123e4567-e89b-12d3-a456-426614174000",
	}, "\n")
	out, stats := redactFindingReport(raw)
	if stats.Total != 0 || out != raw {
		t.Fatalf("unexpected redaction on target/non-PII input: stats=%+v\nout:\n%s", stats, out)
	}
}

func TestToolUpdateFindingReportAutoRedactsAndKeepsS1Verification(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	// Raw bound response contains an exact quote plus a live email & bearer token in evidence store.
	seedServerEvidenceFlow(t, s, "a", []byte("HTTP/1.1 200 OK\nemail=alice@victim-tenant.io secret_dump=token_xyz_123456\n"))
	w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/traffic", f.FindingID), `{"traffic_refs":[{"traffic_id":"a","role":"proof"}]}`)
	if w.Code != 200 {
		t.Fatalf("bind failed: %d %s", w.Code, w.Body)
	}

	report := "## Overview\nLeaked user dump from https://api.victim-tenant.io/users\n\n## Evidence\nCookie: sid=live-secret-999\nemail=alice@victim-tenant.io\nsecret_dump=token_xyz_123456\n"
	payload, _ := json.Marshal(map[string]any{
		"finding_id":       f.NodeID,
		"report":           report,
		"evidence_version": nil,
		"poe_level":        3,
		"evidence_quotes":  []string{"email=alice@victim-tenant.io secret_dump=token_xyz_123456"},
	})
	res, err := s.toolUpdateFindingReport().Call(context.Background(), payload, &actool.ToolContext{})
	if err != nil || res.IsError {
		t.Fatalf("update_finding_report failed: err=%v out=%s", err, res.Flatten())
	}
	msg := res.Flatten()
	if !strings.Contains(msg, "verification: verified (POE L3)") {
		t.Fatalf("expected S1 verification preserved, got:\n%s", msg)
	}
	if !strings.Contains(msg, "evidence_hygiene: automatically redacted") {
		t.Fatalf("expected evidence_hygiene summary, got:\n%s", msg)
	}
	status, poe, _, storedReport := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 {
		t.Fatalf("stored verification = (%s, %d), want (verified, 3)", status, poe)
	}
	if strings.Contains(storedReport, "live-secret-999") || strings.Contains(storedReport, "alice@victim-tenant.io") {
		t.Fatalf("stored report leaked unredacted data:\n%s", storedReport)
	}
	if !strings.Contains(storedReport, "https://api.victim-tenant.io/users") || !strings.Contains(storedReport, "a***@victim-tenant.io") {
		t.Fatalf("stored report missing expected preserved target URL / masked email:\n%s", storedReport)
	}
}

func TestUpgradeReporterPromptHygieneV1PreservesUserEdits(t *testing.T) {
	pg := openScratchPGForServerTest(t, "reporter_hygiene_upgrade")
	s := &Server{m: &Manager{pg: pg}}

	// 1. Custom reporter prompt must NOT be overwritten.
	aCustom, err := pg.CreateAgent("reporter", "Report writer", "desc")
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SeedPromptIfEmpty(aCustom.ID, "custom operator reporter prompt"); err != nil {
		t.Fatal(err)
	}
	s.upgradeReporterPromptHygieneV1()
	gotCustom, err := pg.CurrentPrompt(aCustom.ID)
	if err != nil || gotCustom != "custom operator reporter prompt" {
		t.Fatalf("custom reporter prompt overwritten: %q (err=%v)", gotCustom, err)
	}

	// 2. Legacy default prompt gets upgraded when flag is unset.
	if _, err := pg.ResetPromptToDefault(aCustom.ID, agent.ReporterLegacyDefaultPromptV1); err != nil {
		t.Fatal(err)
	}
	_ = pg.SetSetting("reporter_prompt_hygiene_v1", "false")
	s.upgradeReporterPromptHygieneV1()
	gotUpgraded, err := pg.CurrentPrompt(aCustom.ID)
	if err != nil || gotUpgraded != agent.ReporterDefaultPrompt || !strings.Contains(gotUpgraded, "Evidence hygiene & redaction") {
		t.Fatalf("legacy default prompt was not upgraded: err=%v len=%d", err, len(gotUpgraded))
	}
}
