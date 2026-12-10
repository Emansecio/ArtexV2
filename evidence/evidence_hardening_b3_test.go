package evidence

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func b3ScreenshotPath(dir, hash string) string {
	return filepath.Join(dir, "screenshots", hash[:2], hash+".blob")
}

func TestB3A04CollectCallsCollectScreenshotsOutsideTx(t *testing.T) {
	pg := openEvidenceTestPG(t)
	ctx := context.Background()
	dir := t.TempDir()
	store := New(pg, nil, dir)

	task, err := pg.CreateTask("b3-a04-collect", "test screenshot gc via Collect", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	fID, err := pg.AddFinding(task.ID, 0, "xss", "Reflected XSS", "high", "sum", "ev", "work#1", nil)
	if err != nil {
		t.Fatal(err)
	}
	attached, err := store.AttachScreenshot(ctx, fID, bytes.NewReader(makeTestPNG(t, 12, 34, 56)), "image/png", "proof", nil)
	if err != nil {
		t.Fatalf("AttachScreenshot: %v", err)
	}
	referencedPath := b3ScreenshotPath(dir, attached.BlobSHA256)
	if _, err := os.Stat(referencedPath); err != nil {
		t.Fatalf("expected attached screenshot at %s: %v", referencedPath, err)
	}

	orphanSHA := "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	orphanPath := b3ScreenshotPath(dir, orphanSHA)
	if err := os.MkdirAll(filepath.Dir(orphanPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanPath, []byte("orphan"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(orphanPath, old, old); err != nil {
		t.Fatal(err)
	}

	if err := store.Collect(ctx, time.Now()); err != nil {
		t.Fatalf("Store.Collect: %v", err)
	}
	if _, err := os.Stat(orphanPath); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced old screenshot %s to be pruned by Collect, stat err=%v", orphanPath, err)
	}
	if _, err := os.Stat(referencedPath); err != nil {
		t.Fatalf("expected referenced screenshot %s to remain after Collect: %v", referencedPath, err)
	}
}
