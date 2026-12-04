package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestFindingsMarkdownSegregatesVerifiedAndUnverified(t *testing.T) {
	now := time.Now()
	md := FindingsMarkdown([]*db.DBFinding{
		{
			ID:                 1,
			Name:               "Proven Redirect",
			Severity:           "high",
			VerificationStatus: db.VerificationVerified,
			PoELevel:           3,
			CreatedAt:          now,
		},
		{
			ID:                 2,
			Name:               "Ambiguous Flow",
			Severity:           "medium",
			VerificationStatus: db.VerificationNeedsReview,
			PoELevel:           0,
			CreatedAt:          now,
		},
	}, now)
	if !strings.Contains(md, "## Verified Vulnerability Details") {
		t.Fatalf("missing verified section header:\n%s", md)
	}
	if !strings.Contains(md, "## Needs Manual Review (Unverified)") {
		t.Fatalf("missing manual review section header:\n%s", md)
	}
	if !strings.Contains(md, "- **Verification**: Needs manual review") {
		t.Fatalf("missing needs_review label:\n%s", md)
	}
}

func TestReportExportInvariantCounterexamples(t *testing.T) {
	now := time.Now()
	md := FindingsMarkdown([]*db.DBFinding{
		{ID: 10, Name: "Info Note", Severity: "info", CreatedAt: now},
		{ID: 11, Name: "Critical RCE", Severity: "critical", Evidence: "```\n# injected heading\n```", CreatedAt: now},
	}, now)
	critIdx := strings.Index(md, "Critical RCE")
	infoIdx := strings.Index(md, "Info Note")
	if critIdx < 0 || infoIdx < 0 || critIdx > infoIdx {
		t.Fatalf("expected critical to sort before info:\n%s", md)
	}
	if !strings.Contains(md, "| Info / Other | 1 |") {
		t.Fatalf("expected Info / Other count row in summary:\n%s", md)
	}
	if !strings.Contains(md, "````\n```\n# injected heading\n```\n````") {
		t.Fatalf("expected 4-backtick dynamic fence around evidence containing triple backticks:\n%s", md)
	}
	longPrefix := strings.Repeat("A", 140)
	f1 := FindingFilename(&db.DBFinding{ID: 101, Severity: "high", Name: longPrefix})
	f2 := FindingFilename(&db.DBFinding{ID: 102, Severity: "high", Name: longPrefix})
	if f1 == f2 || !strings.HasSuffix(f1, "_#101.md") || !strings.HasSuffix(f2, "_#102.md") {
		t.Fatalf("long title filenames collided or dropped ID: f1=%q f2=%q", f1, f2)
	}
}
