package server

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"time"

	"github.com/Autumn-27/artex/db"
)

func writeFindingsEvidenceZip(out io.Writer, findings []*db.DBFinding, stage string, now time.Time) error {
	return writeFindingsEvidenceZipWithStagedScreenshots(out, findings, nil, stage, now)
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
