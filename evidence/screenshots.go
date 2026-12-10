package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	// MaxScreenshotBytes caps any single screenshot evidence blob at 10 MiB.
	MaxScreenshotBytes int64 = 10 << 20
	screenshotGCGrace        = 24 * time.Hour
)

var (
	ErrScreenshotEmpty   = errors.New("screenshot payload is empty")
	ErrScreenshotTooBig  = errors.New("screenshot exceeds maximum allowed size")
	ErrScreenshotInvalid = errors.New("screenshot payload is not a supported image (png, jpeg, webp)")
)

func screenshotBlobPath(dir, hash string) (string, error) {
	if !db.ValidScreenshotSHA256(hash) {
		return "", errors.New("invalid screenshot hash")
	}
	return filepath.Join(dir, "screenshots", hash[:2], hash+".blob"), nil
}

func detectScreenshotMime(header []byte) (string, bool) {
	if len(header) >= 12 && bytes.Equal(header[:4], []byte("RIFF")) && bytes.Equal(header[8:12], []byte("WEBP")) {
		return "image/webp", true
	}
	detected := strings.ToLower(strings.TrimSpace(http.DetectContentType(header)))
	switch detected {
	case "image/png", "image/jpeg", "image/webp":
		return detected, true
	default:
		return "", false
	}
}

// writeScreenshotBlob persists a content-addressed screenshot image under
// <Dir>/screenshots/<sha[:2]>/<sha>.blob via atomic rename after fsync.
func (s *Store) writeScreenshotBlob(r io.Reader, declaredMime string) (hash string, size int64, mimeType string, err error) {
	if s == nil || s.Dir == "" {
		return "", 0, "", errors.New("evidence store directory not configured")
	}
	if r == nil {
		return "", 0, "", ErrScreenshotEmpty
	}
	if declaredMime != "" {
		if declaredMime, err = db.NormalizeScreenshotMimeType(declaredMime); err != nil {
			return "", 0, "", err
		}
	}
	stage := filepath.Join(s.Dir, ".staging")
	if err = os.MkdirAll(stage, 0o700); err != nil {
		return "", 0, "", err
	}
	f, err := os.CreateTemp(stage, "screenshot-*")
	if err != nil {
		return "", 0, "", err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()

	// Sniff the first 512 bytes to reject active/non-image payloads (e.g. HTML/SVG).
	head := make([]byte, 512)
	hn, herr := io.ReadFull(r, head)
	if herr != nil && !errors.Is(herr, io.EOF) && !errors.Is(herr, io.ErrUnexpectedEOF) {
		return "", 0, "", herr
	}
	head = head[:hn]
	if len(head) == 0 {
		return "", 0, "", ErrScreenshotEmpty
	}
	detected, ok := detectScreenshotMime(head)
	if !ok {
		return "", 0, "", ErrScreenshotInvalid
	}
	if declaredMime != "" && declaredMime != detected {
		return "", 0, "", fmt.Errorf("screenshot mime mismatch: declared %s, detected %s", declaredMime, detected)
	}
	mimeType = detected

	h := sha256.New()
	limited := io.LimitReader(io.MultiReader(bytes.NewReader(head), r), MaxScreenshotBytes+1)
	n, err := io.Copy(io.MultiWriter(f, h), limited)
	if err != nil {
		return "", 0, "", err
	}
	if n > MaxScreenshotBytes {
		return "", 0, "", ErrScreenshotTooBig
	}
	hash = hex.EncodeToString(h.Sum(nil))
	size = n

	if err = f.Sync(); err != nil {
		return "", 0, "", err
	}
	if err = f.Close(); err != nil {
		return "", 0, "", err
	}

	target, err := screenshotBlobPath(s.Dir, hash)
	if err != nil {
		return "", 0, "", err
	}
	if _, statErr := os.Stat(target); statErr == nil {
		if err = verifyFile(target, hash, size); err != nil {
			return "", 0, "", err
		}
		now := time.Now()
		return hash, size, mimeType, os.Chtimes(target, now, now)
	} else if !os.IsNotExist(statErr) {
		return "", 0, "", statErr
	}
	if err = os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return "", 0, "", err
	}
	if err = os.Rename(f.Name(), target); err != nil {
		return "", 0, "", err
	}
	d, err := os.Open(filepath.Dir(target))
	if err != nil {
		return "", 0, "", err
	}
	defer d.Close()
	return hash, size, mimeType, d.Sync()
}

// AttachScreenshot stores the image as a content-addressed blob and binds it to
// findingID in finding_screenshot_bindings. Disk I/O happens before acquiring the
// global evidence advisory lock; the 24h GC grace period protects uncommitted blobs.
func (s *Store) AttachScreenshot(ctx context.Context, findingID int64, r io.Reader, mimeType, caption string, metadata map[string]any) (*db.FindingScreenshotBinding, error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("evidence database not configured")
	}
	hash, size, detectedMime, err := s.writeScreenshotBlob(r, mimeType)
	if err != nil {
		return nil, err
	}
	var out *db.FindingScreenshotBinding
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var berr error
		out, berr = db.AddFindingScreenshotTx(tx, findingID, db.ScreenshotBindingInput{
			BlobSHA256: hash,
			ByteSize:   size,
			MimeType:   detectedMime,
			Caption:    caption,
			Metadata:   metadata,
		})
		return berr
	})
	return out, err
}

// OpenScreenshot verifies the content-addressed screenshot blob on disk and opens
// it read-only. Safe to call without holding the evidence lock.
func (s *Store) OpenScreenshot(binding db.FindingScreenshotBinding) (*os.File, int64, error) {
	if s == nil || s.Dir == "" {
		return nil, 0, errors.New("evidence store directory not configured")
	}
	path, err := screenshotBlobPath(s.Dir, binding.BlobSHA256)
	if err != nil {
		return nil, 0, err
	}
	if err = verifyFile(path, binding.BlobSHA256, binding.ByteSize); err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	return f, binding.ByteSize, err
}

// StageScreenshotsExport reads screenshot bindings for findingIDs under a shared
// evidence read lock and optionally copies verified blobs into dest.
func (s *Store) StageScreenshotsExport(ctx context.Context, findingIDs []int64, dest string, copyBlobs bool) (map[int64][]db.FindingScreenshotBinding, error) {
	if s == nil || s.DB == nil {
		return map[int64][]db.FindingScreenshotBinding{}, nil
	}
	var out map[int64][]db.FindingScreenshotBinding
	err := s.DB.WithEvidenceReadTx(ctx, func(tx *sql.Tx) error {
		var qerr error
		out, qerr = db.FindingScreenshotsByFindingIDsTx(tx, findingIDs)
		if qerr != nil {
			return qerr
		}
		if !copyBlobs {
			return nil
		}
		copied := map[string]bool{}
		for _, bindings := range out {
			for _, b := range bindings {
				if copied[b.BlobSHA256] {
					continue
				}
				if err := s.copyScreenshotBlob(b, dest); err != nil {
					return err
				}
				copied[b.BlobSHA256] = true
			}
		}
		return nil
	})
	return out, err
}

func (s *Store) copyScreenshotBlob(binding db.FindingScreenshotBinding, dest string) error {
	src, length, err := s.OpenScreenshot(binding)
	if err != nil {
		return err
	}
	defer src.Close()
	target, err := screenshotBlobPath(dest, binding.BlobSHA256)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return verifyFile(target, binding.BlobSHA256, length)
	}
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, src)
	syncErr := out.Sync()
	closeErr := out.Close()
	return errors.Join(copyErr, syncErr, closeErr)
}

// CollectScreenshots reaps unreferenced screenshot blobs older than the 24h
// grace period under the evidence advisory lock.
func (s *Store) CollectScreenshots(ctx context.Context, now time.Time) (int, error) {
	if s == nil || s.DB == nil || s.Dir == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	removed := 0
	err := s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		refs, err := db.ReferencedScreenshotHashesTx(tx)
		if err != nil {
			return err
		}
		screenshotsRoot := filepath.Join(s.Dir, "screenshots")
		err = filepath.WalkDir(screenshotsRoot, func(path string, entry fs.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() {
				return nil
			}
			hash := strings.TrimSuffix(entry.Name(), ".blob")
			if refs[hash] {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if now.Sub(info.ModTime()) < screenshotGCGrace {
				return nil
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			removed++
			return nil
		})
		if err != nil {
			return err
		}
		stagingRoot := filepath.Join(s.Dir, ".staging")
		return filepath.WalkDir(stagingRoot, func(path string, entry fs.DirEntry, walkErr error) error {
			if os.IsNotExist(walkErr) {
				return nil
			}
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasPrefix(entry.Name(), "screenshot-") {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if now.Sub(info.ModTime()) < screenshotGCGrace {
				return nil
			}
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				return err
			}
			removed++
			return nil
		})
	})
	return removed, err
}
