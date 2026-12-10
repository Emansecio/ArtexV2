package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Rendering for the findings page "Export": renders a batch of findings table rows
// into a summary Markdown, a single-finding Markdown, or CSV. JSON is serialized
// directly from DTOs at the server layer, not here.

// sortFindingsForExport sorts by severity descending, then by time descending, consistent with the summary report's grouping.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri < rj // smaller severityRank means more severe
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle returns the vulnerability's readable title: name → class → "Uncategorized".
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "Uncategorized"))
}

// FindingsMarkdown combines a batch of findings into a summary report (summary + grouped by severity,
// each entry with class/status/owning task/evidence/detailed report).
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# Vulnerability Findings Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))

	// Summary: counts per severity.
	counts := map[string]int{}
	otherCount := 0
	for _, f := range items {
		k := strings.ToLower(strings.TrimSpace(f.Severity))
		switch k {
		case "critical", "high", "medium", "low":
			counts[k]++
		default:
			otherCount++
		}
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	if otherCount > 0 {
		fmt.Fprintf(&b, "| Info / Other | %d |\n", otherCount)
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_No matching vulnerabilities._\n")
		return b.String()
	}

	var verifiedItems, reviewItems []*db.DBFinding
	for _, f := range items {
		if f.VerificationStatus == db.VerificationVerified {
			verifiedItems = append(verifiedItems, f)
		} else {
			reviewItems = append(reviewItems, f)
		}
	}
	if len(verifiedItems) > 0 && len(reviewItems) > 0 {
		b.WriteString("## Verified Vulnerability Details\n\n")
		writeFindingMarkdownEntries(&b, verifiedItems)
		b.WriteString("## Needs Manual Review (Unverified)\n\n")
		writeFindingMarkdownEntries(&b, reviewItems)
		return b.String()
	}

	b.WriteString("## Vulnerability Details\n\n")
	writeFindingMarkdownEntries(&b, items)
	return b.String()
}

func writeFindingMarkdownEntries(b *strings.Builder, items []*db.DBFinding) {
	for i, f := range items {
		fmt.Fprintf(b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(b, "- **Class**: %s\n", f.VulnClass)
		}
		fmt.Fprintf(b, "- **Status**: %s\n", nz(f.Status, "pending"))
		fmt.Fprintf(b, "- **Report stage**: %s\n", nz(f.ReportState, "none"))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(b, "- **Task**: %s\n", desc)
		}
		fmt.Fprintf(b, "- **Found at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		q := qualityFromDBFinding(f)
		b.WriteString(qualityBullets(q, false))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(b, "%s\n\n", s)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fence := markdownFence(e)
			fmt.Fprintf(b, "**Evidence:**\n\n%s\n%s\n%s\n\n", fence, e, fence)
		}
		b.WriteString(qualityNarrative(q))
		b.WriteString(detailedReportFull(f.Report, "**Detailed report:**"))
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
}

// SingleFindingMarkdown renders a single vulnerability as a standalone Markdown (used for "one file per vulnerability" packaging).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Class**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Severity**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
	fmt.Fprintf(&b, "- **Report stage**: %s\n", nz(f.ReportState, "none"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **Found at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	q := qualityFromDBFinding(f)
	b.WriteString(qualityBullets(q, false))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Summary\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fence := markdownFence(e)
		fmt.Fprintf(&b, "## Evidence\n\n%s\n%s\n%s\n\n", fence, e, fence)
	}
	b.WriteString(qualityNarrative(q))
	b.WriteString(detailedReportFull(f.Report, "## Detailed Report"))
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename generates a safe .md filename for "one file per vulnerability", e.g.
// `critical_SQL_injection_#123.md`. Strips path separators and control characters to avoid illegal paths inside the zip.
func FindingFilename(f *db.DBFinding) string {
	sev := strings.Trim(unsafeFilenameChars.ReplaceAllString(nz(f.Severity, "info"), "_"), "._")
	title := strings.Trim(unsafeFilenameChars.ReplaceAllString(findingTitle(f), "_"), "._")
	suffix := fmt.Sprintf("_#%d", f.ID)
	// Truncate the title prefix BEFORE appending the unique ID suffix so long
	// titles sharing a prefix never lose their disambiguating #ID.
	prefix := sev
	if title != "" {
		if prefix != "" {
			prefix += "_" + title
		} else {
			prefix = title
		}
	}
	maxPrefix := 120 - len(suffix)
	if maxPrefix < 16 {
		maxPrefix = 16
	}
	if len(prefix) > maxPrefix {
		prefix = strings.TrimRight(strings.ToValidUTF8(prefix[:maxPrefix], ""), "._")
	}
	name := prefix + suffix
	name = strings.Trim(name, "._")
	if name == "" || name == strings.TrimLeft(suffix, "_") {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// Defensive: strip one more path layer to rule out zip slip.
	name = path.Base(name)
	return name + ".md"
}

// FindingsCSV renders a batch of findings as CSV (with a UTF-8 BOM so Excel detects the encoding correctly).
// It omits the long report/evidence full text and keeps only summary-level fields; use Markdown/JSON export for full text.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "Name", "Class", "Severity", "Status", "Report Stage", "Task", "Found At", "Summary", "Traffic Evidence Count", "Traffic Evidence IDs"})
	for _, f := range items {
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			csvCell(findingTitle(f)),
			csvCell(f.VulnClass),
			csvCell(nz(f.Severity, "info")),
			csvCell(nz(f.Status, "pending")),
			csvCell(nz(f.ReportState, "none")),
			csvCell(f.TaskDescription),
			csvCell(f.CreatedAt.Format("2006-01-02 15:04:05")),
			csvCell(strings.TrimSpace(f.Summary)),
			fmt.Sprint(len(f.TrafficBindings)),
			csvCell(findingTrafficIDs(f)),
		})
	}
	w.Flush()
	return buf.Bytes()
}

// csvCell prefixes cells that spreadsheet apps treat as formulas. encoding/csv
// only quotes delimiters; Excel/LibreOffice still evaluate a leading
// '=', '+', '-', '@', tab, or CR when the file is opened.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := reportStale(f.Report, f.EvidenceVersion, f.ReportEvidenceVersion)
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Related Traffic Evidence\n\n")
	fmt.Fprintf(&out, "Evidence version: %d; bindings: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	out.WriteString(staleReportNotice(stale))
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request message](evidence/%d/%d/request.http) · [Response message](evidence/%d/%d/response.http) · [cURL reproducer](evidence/%d/%d/reproducer.sh)\n", f.ID, b.ID, f.ID, b.ID, f.ID, b.ID)
		}
		if curlCmd := renderSanitizedCurlFromSnapshot(b.Snapshot); curlCmd != "" {
			out.WriteString("\n   ```sh\n   ")
			out.WriteString(strings.ReplaceAll(curlCmd, "\n", "\n   "))
			out.WriteString("\n   ```\n")
		}
	}
	out.WriteString("\n")
	return out.String()
}

var reportJWTRedactRE = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)

func posixQuoteReport(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func redactReportHeaderValue(name, val string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "authorization", "proxy-authorization", "x-api-key", "x-auth-token", "x-session-token":
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(val)), "bearer ") {
			return "Bearer <redacted>"
		}
		return "<redacted>"
	case "cookie", "set-cookie":
		parts := strings.Split(val, ";")
		for idx, part := range parts {
			k, _, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			lead := ""
			if strings.HasPrefix(part, " ") {
				lead = " "
			}
			parts[idx] = lead + strings.TrimSpace(k) + "=<redacted>"
			if low == "set-cookie" && idx == 0 {
				break
			}
		}
		return strings.Join(parts, ";")
	default:
		return reportJWTRedactRE.ReplaceAllString(val, "<redacted-jwt>")
	}
}

func renderSanitizedCurlFromSnapshot(snap db.TrafficEvidenceSnapshot) string {
	rawURL := strings.TrimSpace(snap.URL)
	if rawURL == "" {
		return ""
	}
	rawURL = reportJWTRedactRE.ReplaceAllString(rawURL, "<redacted-jwt>")
	method := strings.ToUpper(strings.TrimSpace(snap.Method))
	if method == "" {
		method = "GET"
	}
	parts := []string{"curl", "-i", "-sS", "-k"}
	if method != "GET" {
		parts = append(parts, "-X", posixQuoteReport(method))
	}
	for _, line := range strings.Split(strings.ReplaceAll(snap.ReqHead, "\r\n", "\n"), "\n") {
		name, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok || strings.HasPrefix(line, "HTTP/") || strings.HasPrefix(line, method+" ") {
			continue
		}
		name = strings.TrimSpace(name)
		low := strings.ToLower(name)
		switch low {
		case "", "host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-connection":
			continue
		}
		parts = append(parts, "-H", posixQuoteReport(name+": "+redactReportHeaderValue(name, strings.TrimSpace(val))))
	}
	if snap.ReqLen > 0 {
		parts = append(parts, "--data-binary", "'@request.bin'")
	}
	parts = append(parts, posixQuoteReport(rawURL))
	return strings.Join(parts, " ")
}
