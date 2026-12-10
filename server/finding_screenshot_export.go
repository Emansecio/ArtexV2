package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

const (
	// ScreenshotTrustLevel explicitly tags exported visual artifacts as untrusted
	// complementary context that can never substitute for S1 machine-verified proof.
	ScreenshotTrustLevel = "untrusted_complementary_visual_evidence"
	// ScreenshotS1Disclaimer is embedded in both Markdown appendices and ZIP manifests.
	ScreenshotS1Disclaimer = "Screenshots are untrusted complementary visual evidence only and never substitute for S1 machine-verified HTTP/traffic proof."
)

// ExportedScreenshotItem describes one screenshot entry inside a finding export bundle.
type ExportedScreenshotItem struct {
	BindingID  int64           `json:"binding_id,string"`
	FindingID  int64           `json:"finding_id,string"`
	BlobSHA256 string          `json:"blob_sha256"`
	ByteSize   int64           `json:"byte_size"`
	MimeType   string          `json:"mime_type"`
	Caption    string          `json:"caption,omitempty"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
	Position   int             `json:"position"`
	FilePath   string          `json:"file_path"`
	CreatedAt  time.Time       `json:"created_at"`
}

// ExportedScreenshotManifest is written to evidence/<findingID>/screenshots/manifest.json.
type ExportedScreenshotManifest struct {
	FindingID       int64                    `json:"finding_id,string"`
	TrustLevel      string                   `json:"trust_level"`
	ReplacesS1Proof bool                     `json:"replaces_s1_proof"`
	Disclaimer      string                   `json:"disclaimer"`
	Items           []ExportedScreenshotItem `json:"items"`
}

func screenshotExtensionForMime(mimeType string) string {
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/jpeg":
		return ".jpg"
	case "image/webp":
		return ".webp"
	default:
		return ".png"
	}
}

func screenshotExportFilePath(findingID int64, b db.FindingScreenshotBinding) string {
	return fmt.Sprintf("evidence/%d/screenshots/%d%s", findingID, b.ID, screenshotExtensionForMime(b.MimeType))
}

var (
	exportInlineCookieRE = regexp.MustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)([^\r\n]+)`)
	exportInlineAuthRE   = regexp.MustCompile(`(?i)\b((?:authorization|proxy-authorization|x-api-key|x-auth-token|x-session-token)\s*:\s*)([^\r\n]+)`)
)

func redactTextForExport(s string) string {
	redacted, _ := redactFindingReport(s)
	// Also scrub inline Cookie:/Authorization: fragments appearing mid-sentence
	// inside captions or metadata strings (rrCookieLineRE/rrAuthLineRE are line-anchored).
	redacted = exportInlineCookieRE.ReplaceAllStringFunc(redacted, func(m string) string {
		sub := exportInlineCookieRE.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		isSetCookie := strings.Contains(strings.ToLower(sub[1]), "set-cookie")
		masked, n := redactCookiePairs(sub[2], isSetCookie)
		if n == 0 {
			return m
		}
		return sub[1] + masked
	})
	redacted = exportInlineAuthRE.ReplaceAllStringFunc(redacted, func(m string) string {
		sub := exportInlineAuthRE.FindStringSubmatch(m)
		if len(sub) != 3 || rrIsRedactedValue(sub[2]) {
			return m
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(sub[2])), "bearer ") {
			return sub[1] + "Bearer <redacted>"
		}
		return sub[1] + "<redacted>"
	})
	return redacted
}

func redactJSONValue(v any) any {
	switch x := v.(type) {
	case string:
		return redactTextForExport(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = redactJSONValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = redactJSONValue(val)
		}
		return out
	default:
		return v
	}
}

func redactScreenshotMetadata(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return raw
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return json.RawMessage(`{}`)
	}
	b, err := json.Marshal(redactJSONValue(parsed))
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(b)
}

// BuildFindingScreenshotManifest builds the explicit untrusted-evidence manifest
// for one finding's bound screenshots with credentials/PII redacted from caption
// and metadata. ReplacesS1Proof is always false.
func BuildFindingScreenshotManifest(findingID int64, bindings []db.FindingScreenshotBinding) ExportedScreenshotManifest {
	items := make([]ExportedScreenshotItem, 0, len(bindings))
	for _, b := range bindings {
		items = append(items, ExportedScreenshotItem{
			BindingID:  b.ID,
			FindingID:  findingID,
			BlobSHA256: b.BlobSHA256,
			ByteSize:   b.ByteSize,
			MimeType:   b.MimeType,
			Caption:    redactTextForExport(b.Caption),
			Metadata:   redactScreenshotMetadata(b.Metadata),
			Position:   b.Position,
			FilePath:   screenshotExportFilePath(findingID, b),
			CreatedAt:  b.CreatedAt,
		})
	}
	return ExportedScreenshotManifest{
		FindingID:       findingID,
		TrustLevel:      ScreenshotTrustLevel,
		ReplacesS1Proof: false,
		Disclaimer:      ScreenshotS1Disclaimer,
		Items:           items,
	}
}

// RenderFindingScreenshotsMarkdown renders a Markdown appendix for a finding's
// bound screenshots with an explicit untrusted/non-S1 disclaimer and redacted captions.
func RenderFindingScreenshotsMarkdown(findingID int64, bindings []db.FindingScreenshotBinding) string {
	if len(bindings) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n## Complementary Visual Evidence (Untrusted Screenshots)\n\n")
	sb.WriteString("> **Trust Notice:** ")
	sb.WriteString(ScreenshotS1Disclaimer)
	sb.WriteString("\n\n")
	for i, b := range bindings {
		caption := strings.TrimSpace(redactTextForExport(b.Caption))
		if caption == "" {
			caption = fmt.Sprintf("Screenshot %d", i+1)
		}
		caption = strings.ReplaceAll(caption, "\n", " ")
		caption = strings.ReplaceAll(caption, "\r", " ")
		path := screenshotExportFilePath(findingID, b)
		fmt.Fprintf(&sb, "- **%s** (`%s`, `%s`, %d bytes, sha256:`%s`)\n", caption, path, b.MimeType, b.ByteSize, b.BlobSHA256)
	}
	return sb.String()
}

// RenderFindingsScreenshotsMarkdown renders a combined Markdown screenshot appendix
// for multi-finding exports (e.g. md-single) with redacted captions and S1 notice.
func RenderFindingsScreenshotsMarkdown(findings []*db.DBFinding, screenshotsByFinding map[int64][]db.FindingScreenshotBinding) string {
	if len(screenshotsByFinding) == 0 {
		return ""
	}
	var sb strings.Builder
	wroteHeader := false
	for _, f := range findings {
		bindings := screenshotsByFinding[f.ID]
		if len(bindings) == 0 {
			continue
		}
		if !wroteHeader {
			wroteHeader = true
			sb.WriteString("\n## Complementary Visual Evidence (Untrusted Screenshots)\n\n")
			sb.WriteString("> **Trust Notice:** ")
			sb.WriteString(ScreenshotS1Disclaimer)
			sb.WriteString("\n\n")
		}
		for i, b := range bindings {
			caption := strings.TrimSpace(redactTextForExport(b.Caption))
			if caption == "" {
				caption = fmt.Sprintf("Screenshot %d", i+1)
			}
			caption = strings.ReplaceAll(caption, "\n", " ")
			caption = strings.ReplaceAll(caption, "\r", " ")
			path := screenshotExportFilePath(f.ID, b)
			fmt.Fprintf(&sb, "- **Finding #%d** — **%s** (`%s`, `%s`, %d bytes, sha256:`%s`)\n", f.ID, caption, path, b.MimeType, b.ByteSize, b.BlobSHA256)
		}
	}
	return sb.String()
}

// WriteFindingScreenshotsToZip writes one finding's screenshot manifest and
// verified image blobs from stageDir into zw under evidence/<findingID>/screenshots/.
func WriteFindingScreenshotsToZip(zw *zip.Writer, findingID int64, bindings []db.FindingScreenshotBinding, stageDir string) error {
	if len(bindings) == 0 {
		return nil
	}
	stageStore := evidence.New(nil, nil, stageDir)
	manifest := BuildFindingScreenshotManifest(findingID, bindings)
	mw, err := zw.Create(fmt.Sprintf("evidence/%d/screenshots/manifest.json", findingID))
	if err != nil {
		return err
	}
	if err := json.NewEncoder(mw).Encode(manifest); err != nil {
		return err
	}
	for _, b := range bindings {
		if err := func() error {
			f, _, err := stageStore.OpenScreenshot(b)
			if err != nil {
				return err
			}
			defer f.Close()
			w, err := zw.Create(screenshotExportFilePath(findingID, b))
			if err != nil {
				return err
			}
			_, err = io.Copy(w, f)
			return err
		}(); err != nil {
			return err
		}
	}
	return nil
}

func writeFindingsEvidenceZipWithStagedScreenshots(out io.Writer, findings []*db.DBFinding, screenshotsByFinding map[int64][]db.FindingScreenshotBinding, stageDir string, now time.Time) error {
	zw := zip.NewWriter(out)
	stageStore := evidence.New(nil, nil, stageDir)
	used := map[string]bool{}
	for _, f := range findings {
		base := report.FindingFilename(f)
		name := base
		for n := 2; used[name]; n++ {
			name = fmt.Sprintf("%s-%d.md", strings.TrimSuffix(base, ".md"), n)
		}
		used[name] = true
		w, err := zw.Create(name)
		if err != nil {
			zw.Close()
			return err
		}
		md := redactTextForExport(report.SingleFindingMarkdownWithOptions(f, now, report.FindingMarkdownOptions{
			RenderCurl: func(b db.FindingTrafficBinding) string {
				return RenderDeterministicReproducer(stageStore, b).Curl
			},
		}))
		if ss := screenshotsByFinding[f.ID]; len(ss) > 0 {
			md += RenderFindingScreenshotsMarkdown(f.ID, ss)
		}
		if _, err := io.WriteString(w, md); err != nil {
			zw.Close()
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			mw, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				zw.Close()
				return err
			}
			redactedBinding := b
			redactedBinding.Note = redactTextForExport(b.Note)
			redactedBinding.Snapshot.URL = redactTextForExport(b.Snapshot.URL)
			redactedBinding.Snapshot.ReqHead = redactTextForExport(b.Snapshot.ReqHead)
			redactedBinding.Snapshot.RespHead = redactTextForExport(b.Snapshot.RespHead)
			if err := json.NewEncoder(mw).Encode(redactedBinding); err != nil {
				zw.Close()
				return err
			}
			repro := RenderDeterministicReproducer(stageStore, b)
			if repro.Curl != "" {
				rw, err := zw.Create(prefix + "reproducer.sh")
				if err != nil {
					zw.Close()
					return err
				}
				if _, err = io.WriteString(rw, "#!/bin/sh\n"+repro.Curl+"\n"); err != nil {
					zw.Close()
					return err
				}
			}
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					body, bodyLen, err := stageStore.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer body.Close()
					hw, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					head := b.Snapshot.ReqHead
					if side == "response" {
						head = b.Snapshot.RespHead
					}
					redactedHead := redactTextForExport(strings.TrimRight(head, "\r\n"))
					if _, err := io.WriteString(hw, redactedHead+"\n\n"); err != nil {
						return err
					}
					redactedPayload, omitBinaryNotice, isText, rerr := prepareExportBodyForZip(body, bodyLen)
					if rerr != nil {
						return rerr
					}
					if isText {
						if _, err := hw.Write(redactedPayload); err != nil {
							return err
						}
						bw, err := zw.Create(prefix + side + ".bin")
						if err != nil {
							return err
						}
						_, err = bw.Write(redactedPayload)
						return err
					}
					if omitBinaryNotice != "" {
						if _, err := io.WriteString(hw, omitBinaryNotice); err != nil {
							return err
						}
						bw, err := zw.Create(prefix + side + ".bin")
						if err != nil {
							return err
						}
						_, err = io.WriteString(bw, omitBinaryNotice)
						return err
					}
					if _, err := body.Seek(0, io.SeekStart); err != nil {
						return err
					}
					if _, err := io.Copy(hw, body); err != nil {
						return err
					}
					if _, err := body.Seek(0, io.SeekStart); err != nil {
						return err
					}
					bw, err := zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					_, err = io.Copy(bw, body)
					return err
				}(); err != nil {
					zw.Close()
					return err
				}
			}
		}
		if err := WriteFindingScreenshotsToZip(zw, f.ID, screenshotsByFinding[f.ID], stageDir); err != nil {
			zw.Close()
			return err
		}
	}
	return zw.Close()
}

// WriteFindingsEvidenceZipWithScreenshots stages both traffic and screenshot
// evidence into stageDir and writes a complete finding export ZIP containing
// Markdown reports (with untrusted screenshot appendix), raw traffic evidence,
// deterministic sanitized reproducers, and verified screenshot blobs + manifests.
func WriteFindingsEvidenceZipWithScreenshots(ctx context.Context, store *evidence.Store, out io.Writer, findings []*db.DBFinding, stageDir string, now time.Time) error {
	ids := make([]int64, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID)
	}
	if err := store.StageFindingsExport(ctx, findings, stageDir, true); err != nil {
		return err
	}
	screenshotsByFinding, err := store.StageScreenshotsExport(ctx, ids, stageDir, true)
	if err != nil {
		return err
	}
	return writeFindingsEvidenceZipWithStagedScreenshots(out, findings, screenshotsByFinding, stageDir, now)
}

func writeFindingsEvidenceZipFileWithScreenshots(ctx context.Context, store *evidence.Store, path string, findings []*db.DBFinding, stageDir string, now time.Time) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := WriteFindingsEvidenceZipWithScreenshots(ctx, store, f, findings, stageDir, now)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	archive, err := zip.OpenReader(path)
	if err != nil {
		return err
	}
	defer archive.Close()
	for _, entry := range archive.File {
		r, err := entry.Open()
		if err != nil {
			return err
		}
		_, readErr := io.Copy(io.Discard, r)
		if err := errors.Join(readErr, r.Close()); err != nil {
			return err
		}
	}
	return nil
}

func hasSensitiveExportBytes(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	check := func(b []byte) bool {
		if len(b) == 0 {
			return false
		}
		txt := string(bytes.ToValidUTF8(b, []byte(" ")))
		if _, st := redactFindingReport(txt); st.Total > 0 {
			return true
		}
		return redactTextForExport(txt) != txt
	}
	if check(raw) {
		return true
	}
	// Inspect gzipped binary bodies if applicable (bounded at 16 MiB).
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		if gr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
			defer gr.Close()
			if dec, err := io.ReadAll(io.LimitReader(gr, 16<<20)); err == nil && check(dec) {
				return true
			}
		}
	}
	return false
}

func prepareExportBodyForZip(r io.Reader, bodyLen int64) (redactedText []byte, omitNotice string, isText bool, err error) {
	const maxInMemoryRedactBytes = 16 << 20
	if bodyLen <= maxInMemoryRedactBytes {
		raw, err := io.ReadAll(r)
		if err != nil {
			return nil, "", false, err
		}
		if utf8.Valid(raw) && !bytes.ContainsRune(raw, 0) {
			return []byte(redactTextForExport(string(raw))), "", true, nil
		}
		if hasSensitiveExportBytes(raw) {
			return nil, fmt.Sprintf("[omitted unredactable binary payload containing sensitive data, %d bytes]", bodyLen), false, nil
		}
		return nil, "", false, nil
	}
	// Stream large (>16 MiB) bodies chunk-by-chunk so >2 MiB textual bodies are redacted without unbounded RAM.
	br := bufio.NewReaderSize(r, 1<<20)
	var out bytes.Buffer
	buf := make([]byte, 0, 1<<20)
	for {
		line, rerr := br.ReadBytes('\n')
		if len(line) > 0 {
			if !utf8.Valid(line) || bytes.ContainsRune(line, 0) {
				if hasSensitiveExportBytes(line) {
					return nil, fmt.Sprintf("[omitted unredactable binary payload containing sensitive data, %d bytes]", bodyLen), false, nil
				}
				return nil, "", false, nil
			}
			buf = append(buf, line...)
			if len(buf) >= 1<<20 {
				out.WriteString(redactTextForExport(string(buf)))
				buf = buf[:0]
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, "", false, rerr
		}
	}
	if len(buf) > 0 {
		out.WriteString(redactTextForExport(string(buf)))
	}
	return out.Bytes(), "", true, nil
}
