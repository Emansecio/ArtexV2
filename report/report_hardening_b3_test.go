package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestB3A15MarkdownUsesRenderCurlHookAndAttachmentsGate(t *testing.T) {
	f := &db.DBFinding{
		ID:        77,
		VulnClass: "broken_access_control",
		Name:      "Admin Token Exposure",
		Severity:  "high",
		Status:    "confirmed",
		Summary:   "Summary text",
		Evidence:  "Evidence text",
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   10,
				Role: "proof",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method:  "POST",
					URL:     "https://api.example.com/v1/admin",
					Status:  200,
					ReqHead: "POST /v1/admin HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer RAW_SECRET\r\n",
					ReqHash: "reqhash",
					ReqLen:  128,
				},
			},
		},
	}

	opts := FindingMarkdownOptions{
		RenderCurl: func(b db.FindingTrafficBinding) string {
			return "curl -X POST 'https://api.example.com/v1/admin' -H 'Authorization: Bearer [REDACTED]'"
		},
	}

	// FindingsMarkdownWithOptions (md-single style, attachments=false) must NOT reference @request.bin/@payload.bin/@multipart.bin.
	withoutAttachments := FindingsMarkdownWithOptions([]*db.DBFinding{f}, time.Unix(1700000000, 0).UTC(), opts)
	if strings.Contains(withoutAttachments, "RAW_SECRET") || !strings.Contains(withoutAttachments, "[REDACTED]") {
		t.Fatalf("expected RenderCurl hook output in FindingsMarkdownWithOptions, got:\n%s", withoutAttachments)
	}
	for _, ref := range []string{"@request.bin", "@payload.bin", "@multipart.bin"} {
		if strings.Contains(withoutAttachments, ref) {
			t.Fatalf("unexpected %s reference when attachments=false:\n%s", ref, withoutAttachments)
		}
	}

	// SingleFindingMarkdownWithOptions (ZIP per-finding style, attachments=true) uses the RenderCurl hook cleanly.
	withAttachments := SingleFindingMarkdownWithOptions(f, time.Unix(1700000000, 0).UTC(), opts)
	if strings.Contains(withAttachments, "RAW_SECRET") || !strings.Contains(withAttachments, "[REDACTED]") {
		t.Fatalf("expected RenderCurl hook output in SingleFindingMarkdownWithOptions, got:\n%s", withAttachments)
	}
}
