package server

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/report"
)

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	zw := zip.NewWriter(out)
	if err := writeFindingsZipEntries(zw, findings, stage, now); err != nil {
		zw.Close()
		return err
	}
	return zw.Close()
}

func writeFindingsZipEntries(zw *zip.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	store := evidence.New(nil, nil, stage) // private export copy; not subject to GC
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
			return err
		}
		if _, err = io.WriteString(w, report.SingleFindingMarkdown(f, now)); err != nil {
			return err
		}
		for _, b := range f.TrafficBindings {
			prefix := fmt.Sprintf("evidence/%d/%d/", f.ID, b.ID)
			w, err := zw.Create(prefix + "manifest.json")
			if err != nil {
				return err
			}
			if err = json.NewEncoder(w).Encode(b); err != nil {
				return err
			}
			repro := RenderDeterministicReproducer(store, b)
			if repro.Curl != "" {
				rw, err := zw.Create(prefix + "reproducer.sh")
				if err != nil {
					return err
				}
				if _, err = io.WriteString(rw, "#!/bin/sh\n"+repro.Curl+"\n"); err != nil {
					return err
				}
			}
			for _, side := range []string{"request", "response"} {
				if err := func() error {
					body, _, err := store.OpenBody(b.Snapshot, side)
					if err != nil {
						return err
					}
					defer body.Close()
					w, err := zw.Create(prefix + side + ".http")
					if err != nil {
						return err
					}
					rawHTTP := repro.RawHTTPRequest
					if side == "response" {
						rawHTTP = repro.RawHTTPResponse
					}
					if rawHTTP == "" {
						head := b.Snapshot.ReqHead
						if side == "response" {
							head = b.Snapshot.RespHead
						}
						redHead, _ := redactFindingReport(strings.TrimRight(head, "\r\n"))
						rawHTTP = redHead + "\n\n"
					}
					if _, err = io.WriteString(w, rawHTTP); err != nil {
						return err
					}
					if _, err = body.Seek(0, io.SeekStart); err != nil {
						return err
					}
					w, err = zw.Create(prefix + side + ".bin")
					if err != nil {
						return err
					}
					_, err = io.Copy(w, body)
					return err
				}(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func buildFindingsEvidenceZip(path string, findings []*db.DBFinding, stage string, now time.Time) error {
	return buildFindingsEvidenceZipWithScreenshots(path, findings, nil, stage, now)
}

func buildFindingsEvidenceZipWithScreenshots(path string, findings []*db.DBFinding, screenshotsByFinding map[int64][]db.FindingScreenshotBinding, stage string, now time.Time) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	writeErr := writeFindingsEvidenceZipWithStagedScreenshots(f, findings, screenshotsByFinding, stage, now)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	// Re-read every compressed entry to validate the finished ZIP, including CRCs,
	// before the caller starts an HTTP download response.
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
