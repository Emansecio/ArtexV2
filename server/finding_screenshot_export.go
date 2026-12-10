package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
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
		md := redactTextForExport(report.SingleFindingMarkdown(f, now))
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
					const maxTextRedactBytes = 2 << 20
					if bodyLen <= maxTextRedactBytes {
						rawBody, err := io.ReadAll(body)
						if err != nil {
							return err
						}
						if utf8.Valid(rawBody) && !bytes.ContainsRune(rawBody, 0) {
							if _, err := io.WriteString(hw, redactTextForExport(string(rawBody))); err != nil {
								return err
							}
						} else {
							if _, err := hw.Write(rawBody); err != nil {
								return err
							}
						}
					} else {
						if _, err := io.Copy(hw, body); err != nil {
							return err
						}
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
