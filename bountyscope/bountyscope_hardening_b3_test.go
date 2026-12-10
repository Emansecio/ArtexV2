package bountyscope

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestB3A25DefaultSourcesExcludesHackenProofAndPreservesTTL(t *testing.T) {
	srcs := DefaultSources()
	if _, ok := srcs[PlatformHackenProof]; ok {
		t.Fatalf("DefaultSources must exclude obsolete hackenproof source, got %+v", srcs)
	}

	dir := t.TempDir()
	now := time.Now().UTC()
	st := etagState{
		ETags:     map[string]string{},
		CheckedAt: map[string]time.Time{},
	}
	for plat := range srcs {
		st.CheckedAt[plat] = now.Add(-1 * time.Hour)
	}
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "etags.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	syncer := NewSyncer(NewIndex(), SyncConfig{Dir: dir})
	if syncer.needsInitialSync() {
		t.Fatal("needsInitialSync should stay false within 8h TTL when CheckedAt is fresh")
	}

	// Verify HTTP 404 persists CheckedAt without breaking SyncOnce.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dir404 := t.TempDir()
	syncer404 := NewSyncer(NewIndex(), SyncConfig{
		Dir:     dir404,
		Client:  srv.Client(),
		Sources: map[string]string{PlatformHackenProof: srv.URL + "/hackenproof_data.json"},
	})
	_ = syncer404.SyncOnce(context.Background())

	metaRaw, err := os.ReadFile(filepath.Join(dir404, "etags.json"))
	if err != nil {
		t.Fatalf("expected etags.json to be written after SyncOnce: %v", err)
	}
	var saved etagState
	if err := json.Unmarshal(metaRaw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.CheckedAt[PlatformHackenProof].IsZero() {
		t.Fatalf("expected CheckedAt to record 404 attempt, got %+v", saved.CheckedAt)
	}
}

func TestB3A42BugcrowdDeserializesIPAddress(t *testing.T) {
	payload := `[
  {
    "name": "Example Corp",
    "url": "https://bugcrowd.com/example",
    "targets": {
      "in_scope": [
        {"type": "ip_address", "ipAddress": "198.51.100.42", "name": "Edge Gateway"}
      ],
      "out_of_scope": []
    }
  }
]`
	progs, err := parseBugcrowd([]byte(payload))
	if err != nil {
		t.Fatalf("parseBugcrowd: %v", err)
	}
	if len(progs) != 1 || len(progs[0].InScope) != 1 {
		t.Fatalf("unexpected programs parsed: %+v", progs)
	}
	if got := progs[0].InScope[0].Raw; got != "198.51.100.42" {
		t.Fatalf("InScope[0].Raw = %q, want %q", got, "198.51.100.42")
	}
}
