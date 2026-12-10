package evidence

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func openEvidenceTestPG(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for evidence screenshot tests")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close() })
	return pg
}

func makeTestPNG(t *testing.T, r, g, b uint8) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	for y := range 4 {
		for x := range 4 {
			img.Set(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestScreenshotAttachDeduplicateStageAndGC(t *testing.T) {
	pg := openEvidenceTestPG(t)
	ctx := context.Background()
	store := New(pg, nil, t.TempDir())

	task, err := pg.CreateTask("screenshot evidence test", "verify blobs and gc", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	f1, err := pg.AddFinding(task.ID, 0, "xss", "Reflected XSS", "high", "sum", "ev", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	f2, err := pg.AddFinding(task.ID, 0, "xss", "Stored XSS", "high", "sum2", "ev2", "work#2", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Non-image content (HTML/SVG script) must be rejected.
	if _, err := store.AttachScreenshot(ctx, f1, bytes.NewReader([]byte("<html><script>alert(1)</script></html>")), "image/png", "evil", nil); !errors.Is(err, ErrScreenshotInvalid) {
		t.Fatalf("expected ErrScreenshotInvalid for HTML payload, got %v", err)
	}

	pngA := makeTestPNG(t, 255, 0, 0)
	pngB := makeTestPNG(t, 0, 255, 0)

	b1, err := store.AttachScreenshot(ctx, f1, bytes.NewReader(pngA), "image/png", "XSS dialog proof", map[string]any{"url": "https://app.example/search"})
	if err != nil {
		t.Fatalf("AttachScreenshot f1: %v", err)
	}
	// Content-addressed deduplication across two findings shares one blob file.
	b2, err := store.AttachScreenshot(ctx, f2, bytes.NewReader(pngA), "image/png", "Shared visual", nil)
	if err != nil {
		t.Fatalf("AttachScreenshot f2 shared: %v", err)
	}
	if b1.BlobSHA256 != b2.BlobSHA256 {
		t.Fatalf("expected identical sha256 for identical png, got %s vs %s", b1.BlobSHA256, b2.BlobSHA256)
	}

	b3, err := store.AttachScreenshot(ctx, f2, bytes.NewReader(pngB), "", "Second unique screenshot", nil)
	if err != nil {
		t.Fatalf("AttachScreenshot f2 unique: %v", err)
	}

	// OpenScreenshot verifies integrity and returns exact bytes.
	file, size, err := store.OpenScreenshot(*b1)
	if err != nil {
		t.Fatalf("OpenScreenshot: %v", err)
	}
	gotBytes, err := io.ReadAll(file)
	file.Close()
	if err != nil || int64(len(gotBytes)) != size || !bytes.Equal(gotBytes, pngA) {
		t.Fatalf("OpenScreenshot bytes mismatch: len=%d size=%d err=%v", len(gotBytes), size, err)
	}

	// StageScreenshotsExport copies verified blobs into an isolated export directory.
	exportDir := t.TempDir()
	staged, err := store.StageScreenshotsExport(ctx, []int64{f1, f2}, exportDir, true)
	if err != nil {
		t.Fatalf("StageScreenshotsExport: %v", err)
	}
	if len(staged[f1]) != 1 || len(staged[f2]) != 2 {
		t.Fatalf("unexpected staged counts: f1=%d f2=%d", len(staged[f1]), len(staged[f2]))
	}
	exportStore := New(nil, nil, exportDir)
	ef, _, err := exportStore.OpenScreenshot(staged[f2][1])
	if err != nil {
		t.Fatalf("open staged screenshot: %v", err)
	}
	ebytes, _ := io.ReadAll(ef)
	ef.Close()
	if !bytes.Equal(ebytes, pngB) {
		t.Fatal("staged screenshot blob content mismatch")
	}

	// Deleting finding f2 cascades its bindings: pngA is still referenced by f1, pngB is now unreferenced.
	if _, err := pg.ExecContext(ctx, `DELETE FROM findings WHERE id=$1`, f2); err != nil {
		t.Fatalf("delete f2: %v", err)
	}

	// Within the 24h grace period, GC must keep unreferenced pngB.
	removedNow, err := store.CollectScreenshots(ctx, time.Now())
	if err != nil {
		t.Fatalf("CollectScreenshots(now): %v", err)
	}
	if removedNow != 0 {
		t.Fatalf("expected 0 removed within 24h grace, got %d", removedNow)
	}

	// Past the 24h grace period, GC must reap pngB while keeping pngA (still bound to f1).
	removedLater, err := store.CollectScreenshots(ctx, time.Now().Add(25*time.Hour))
	if err != nil {
		t.Fatalf("CollectScreenshots(+25h): %v", err)
	}
	if removedLater != 1 {
		t.Fatalf("expected 1 unreferenced screenshot reaped, got %d", removedLater)
	}

	pathA, _ := screenshotBlobPath(store.Dir, b1.BlobSHA256)
	pathB, _ := screenshotBlobPath(store.Dir, b3.BlobSHA256)
	if _, err := os.Stat(pathA); err != nil {
		t.Fatalf("referenced screenshot blob A was unexpectedly removed: %v", err)
	}
	if _, err := os.Stat(pathB); !os.IsNotExist(err) {
		t.Fatalf("unreferenced screenshot blob B should have been reaped, stat err=%v", err)
	}

	// Corrupting a blob on disk must be caught by OpenScreenshot.
	if err := os.WriteFile(pathA, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.OpenScreenshot(*b1); err == nil {
		t.Fatal("expected OpenScreenshot integrity failure on corrupted blob")
	}

	_ = filepath.Clean(exportDir)
	_ = db.ErrScreenshotNotFound
}
