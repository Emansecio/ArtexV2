package oauth

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestQoderCLIStatusCacheAndMissingBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix script test")
	}
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "count")
	bin := filepath.Join(dir, "qodercli")
	script := `#!/bin/sh
echo x >> ` + counterFile + `
if [ "$1" = "status" ]; then
  printf '{"logged_in":true,"version":"1.1.108","email":"qoder@example.com","user_type":"personal_ultra"}\n'
  exit 0
fi
exit 0
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_QODER_CLI_PATH", bin)

	mgr := NewManager(nil)
	if !ValidProvider(ProviderQoderCLI) {
		t.Fatal("ProviderQoderCLI must be valid")
	}
	st := mgr.StatusOf(ProviderQoderCLI)
	if !st.Connected || st.State != "connected" || st.AccountHint != "qoder@example.com (personal_ultra)" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if !mgr.IsConnected(ProviderQoderCLI) {
		t.Fatal("expected IsConnected=true")
	}
	// Cached call should not invoke binary a second time.
	raw, _ := os.ReadFile(counterFile)
	if len(strings.Fields(string(raw))) != 1 {
		t.Fatalf("expected 1 probe call under 60s cache, got %d", len(strings.Fields(string(raw))))
	}
	// Forced verify refreshes live.
	st2 := mgr.Verify(context.Background(), ProviderQoderCLI, true)
	if !st2.Connected {
		t.Fatalf("expected connected after force verify: %+v", st2)
	}
	raw2, _ := os.ReadFile(counterFile)
	if len(strings.Fields(string(raw2))) != 2 {
		t.Fatalf("expected 2 probe calls after force verify, got %d", len(strings.Fields(string(raw2))))
	}

	// CompleteManual must explain browser flow clearly.
	if _, err := mgr.CompleteManual(context.Background(), ProviderQoderCLI, "code"); err == nil {
		t.Fatal("expected CompleteManual error for qoder-cli")
	}

	// Missing binary reports disconnected without fatal error.
	t.Setenv("ARTEX_QODER_CLI_PATH", filepath.Join(dir, "nonexistent-qodercli"))
	st3 := mgr.Verify(context.Background(), ProviderQoderCLI, true)
	if st3.Connected || st3.State != "disconnected" {
		t.Fatalf("expected disconnected for missing binary, got %+v", st3)
	}
}
