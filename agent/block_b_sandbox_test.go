package agent

import (
	"path/filepath"
	"testing"
)

func TestLandlockPolicyDenyNetworkAndOverlapDetection(t *testing.T) {
	base := "/srv/artex-sandbox-test"
	dataDir := filepath.Join(base, "data")
	taskDir := filepath.Join(dataDir, "tasks", "42")
	runDir := filepath.Join(taskDir, "runs", "r1")

	pol := buildLandlockPolicy(SandboxConfig{
		DataDir:     dataDir,
		TaskDir:     taskDir,
		RunDir:      runDir,
		DenyNetwork: true,
	}, runDir)
	if !pol.DenyNetwork {
		t.Fatal("expected landlockPolicy.DenyNetwork to be true")
	}

	// Secret files directly under dataDir or a separate keyDir do NOT overlap ro_dirs/rw_dirs
	// because buildLandlockPolicy allows only dataDir/toolbox, not dataDir itself.
	outsideSecrets := []string{
		filepath.Join(dataDir, "jwt.key"),
		filepath.Join(dataDir, "secret.key"),
		filepath.Join(base, "config.json"),
	}
	if overlaps := findOverlappingDenyFiles(pol, outsideSecrets); len(overlaps) != 0 {
		t.Fatalf("expected no overlap for secrets outside allowed dirs, got %v", overlaps)
	}

	// A denied file placed inside TaskDir or RunDir MUST be detected as overlapping.
	insideSecret := filepath.Join(runDir, "secret.key")
	overlaps := findOverlappingDenyFiles(pol, append(outsideSecrets, insideSecret))
	if len(overlaps) != 1 || overlaps[0] != insideSecret {
		t.Fatalf("expected overlap [%s], got %v", insideSecret, overlaps)
	}
}
