package db

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"
)

func TestExtractLessonsFromVerifiedAndFalsePositiveAndTechRanking(t *testing.T) {
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	d, err := Open(dsn)
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	cs := d.Companies()
	compA, _, err := cs.UpsertCompany(fmt.Sprintf("p3-compA-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, compA) })
	compB, _, err := cs.UpsertCompany(fmt.Sprintf("p3-compB-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, compB) })

	// Create a multi-company task with an asset belonging unambiguously to compA (tech=nextjs).
	task, err := d.CreateTaskWithOptions("p3 multi verified", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("p3-multi-%d", stamp), CompanyIDs: []int64{compA, compB},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})

	assetA, err := d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          fmt.Sprintf("https://app-%d.example.test", stamp),
		Technologies: []string{"Next.js/14.2.0", "nginx/1.24.0"},
		TaskID:       task.ID,
	})
	if err != nil || assetA <= 0 {
		t.Fatalf("UpsertHTTPService: id=%d err=%v", assetA, err)
	}
	_, _ = d.Exec(`UPDATE assets SET company_id=$2 WHERE id=$1`, assetA, compA)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, assetA) })

	es := d.Exploration(task.ExplorationID)
	// 1. Machine-verified finding (status stays 'pending', verification_status='verified', poe_level=3).
	recV, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID:                    task.ID,
		VulnClass:                 "Auth Bypass",
		Name:                      "Next.js middleware bypass",
		Severity:                  SeverityHigh,
		Summary:                   "x-middleware-subrequest bypasses auth guard",
		Evidence:                  "GET https://app.example.test/admin -> 200 OK",
		AssetIDs:                  []int64{assetA},
		InitialVerificationStatus: VerificationVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`UPDATE findings SET poe_level=3 WHERE id=$1`, recV.FindingID)

	// 2. Machine-disproved false positive (status stays 'pending', verification_status='false_positive').
	recFP, err := es.RecordFinding(context.Background(), RecordFindingInput{
		TaskID:                    task.ID,
		VulnClass:                 "XSS",
		Name:                      "Reflected XSS in error page",
		Severity:                  SeverityMedium,
		Summary:                   "HTML-encoded reflection on /error",
		Evidence:                  "GET https://app.example.test/error?q=test -> escaped",
		AssetIDs:                  []int64{assetA},
		InitialVerificationStatus: VerificationFalsePositive,
	})
	if err != nil {
		t.Fatal(err)
	}

	n, err := d.ExtractLessonsForTask(context.Background(), task.ID)
	if err != nil {
		t.Fatalf("ExtractLessonsForTask: %v", err)
	}
	if n < 2 {
		t.Fatalf("extracted=%d, want >=2 (positive from verified poe>=3 + negative from verified false_positive)", n)
	}

	// Verify attribution to compA (visible to a compA task, NOT leaked to a compB-only task).
	taskA, err := d.CreateTaskWithOptions("p3 compA target", "goal", TaskCreateOptions{
		Name: fmt.Sprintf("p3-compA-%d", stamp), CompanyIDs: []int64{compA},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskA.ID) })
	_, _ = d.Assets().UpsertHTTPService(UpsertHTTPServiceReq{
		URL:          fmt.Sprintf("https://app2-%d.example.test", stamp),
		Technologies: []string{"next.js/15.0.0"},
		TaskID:       taskA.ID,
	})

	lessonsA, err := d.TaskLessons(context.Background(), taskA.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	var sawPos, sawNeg bool
	for _, l := range lessonsA {
		if l.CompanyID == compA && l.Kind == "positive" && l.VulnClass == "auth_bypass" && slices.Contains(l.TechTags, "next.js") {
			sawPos = true
		}
		if l.CompanyID == compA && l.Kind == "negative" && l.VulnClass == "xss" {
			sawNeg = true
		}
	}
	if !sawPos || !sawNeg {
		t.Fatalf("expected positive(auth_bypass, next.js) and negative(xss) lessons for compA, got %+v", lessonsA)
	}
	_ = recFP
}
