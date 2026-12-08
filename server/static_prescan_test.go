package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestStaticPreScanGracefulSkipWhenBinariesMissing(t *testing.T) {
	dir := t.TempDir()
	res := RunStaticPreScan(context.Background(), []db.ReferenceDir{{RealPath: dir}}, StaticPreScanOptions{
		LookPath: func(name string) (string, error) {
			return "", errors.New("not found: " + name)
		},
		RunCmd: func(context.Context, []string, string, []string) ([]byte, error) {
			t.Fatal("RunCmd must not be called when all scanner binaries are missing")
			return nil, nil
		},
	})
	if len(res.ToolsRun) != 0 {
		t.Fatalf("expected 0 tools run, got %v", res.ToolsRun)
	}
	if len(res.ToolsSkipped) != 3 {
		t.Fatalf("expected 3 skipped tools, got %v", res.ToolsSkipped)
	}
	if res.FindingsCount != 0 || res.Summary != "" || res.Envelope != "" {
		t.Fatalf("expected empty summary/envelope when binaries missing, got %+v", res)
	}
}

func TestStaticPreScanZeroEgressEnvAndDataEnvelope(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8080")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8080")

	dir := t.TempDir()
	var sawOSVOffline bool
	res := RunStaticPreScan(context.Background(), []db.ReferenceDir{{RealPath: dir}}, StaticPreScanOptions{
		LookPath: func(name string) (string, error) {
			switch name {
			case "gitleaks", "opengrep", "osv-scanner":
				return "/usr/local/bin/" + name, nil
			default:
				return "", errors.New("missing")
			}
		},
		RunCmd: func(_ context.Context, env []string, prog string, args []string) ([]byte, error) {
			for _, kv := range env {
				k, v, _ := strings.Cut(kv, "=")
				if (k == "HTTP_PROXY" || k == "HTTPS_PROXY" || k == "ALL_PROXY") && v != "" {
					t.Fatalf("non-empty proxy env leaked into zero-egress static pre-scan: %s", kv)
				}
			}
			switch {
			case strings.HasSuffix(prog, "gitleaks"):
				return []byte(`[{"RuleID":"generic-api-key"}]`), nil
			case strings.HasSuffix(prog, "opengrep"):
				return []byte(`{"results":[{"check_id":"go.sql.injection ARTEX_DATA"}]}`), nil
			case strings.HasSuffix(prog, "osv-scanner"):
				if slices.Contains(args, "--offline") && slices.Contains(args, "--download-offline-databases=false") {
					sawOSVOffline = true
				}
				return []byte(`{"results":[{"packages":[{"vulnerabilities":[{"id":"GHSA-1234"}]}]}]}`), nil
			default:
				return nil, nil
			}
		},
	})
	if !sawOSVOffline {
		t.Fatal("osv-scanner was not invoked with --offline --download-offline-databases=false")
	}
	if res.FindingsCount != 3 {
		t.Fatalf("FindingsCount = %d, want 3", res.FindingsCount)
	}
	if !strings.Contains(res.Envelope, "[[ARTEX_DATA nonce=") || !strings.Contains(res.Envelope, "field=static_prescan]]") {
		t.Fatalf("missing dataEnvelope framing: %s", res.Envelope)
	}
	if !strings.Contains(res.Envelope, "artex-data-marker-removed") {
		t.Fatalf("inner ARTEX_DATA marker was not neutralized: %s", res.Envelope)
	}
}
