package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProxyOnlyPortSandboxProfiles(t *testing.T) {
	runDir := t.TempDir()
	taskDir := t.TempDir()
	profile, err := buildSeatbeltProfile(SandboxConfig{
		RunDir:        runDir,
		TaskDir:       taskDir,
		ProxyOnlyPort: 8798,
	}, runDir)
	if err != nil {
		t.Fatalf("buildSeatbeltProfile: %v", err)
	}
	for _, want := range []string{
		`(deny network-outbound)`,
		`(allow network-outbound (local unix))`,
		`(allow network-outbound (remote tcp "localhost:8798"))`,
		`shared_scripts`,
	} {
		if !strings.Contains(profile, want) {
			t.Fatalf("seatbelt profile missing %q:\n%s", want, profile)
		}
	}
	if strings.Contains(profile, `"127.0.0.1:8798"`) {
		t.Fatalf("seatbelt profile must not emit literal IP rule (breaks sandbox-exec with exit 65):\n%s", profile)
	}
	if runtime.GOOS == "darwin" {
		if _, err := exec.LookPath("/usr/bin/sandbox-exec"); err == nil {
			out, err := exec.Command("/usr/bin/sandbox-exec", "-p", profile, "/bin/sh", "-c", "true").CombinedOutput()
			if err != nil {
				t.Fatalf("sandbox-exec rejected ProxyOnlyPort profile: %v\noutput: %s\nprofile:\n%s", err, string(out), profile)
			}
		}
	}

	pol := buildLandlockPolicy(SandboxConfig{
		RunDir:        "/tmp/run",
		TaskDir:       "/tmp/task",
		ProxyOnlyPort: 8798,
	}, "/tmp/run")
	if pol.ProxyOnlyPort != 8798 {
		t.Fatalf("landlockPolicy.ProxyOnlyPort = %d, want 8798", pol.ProxyOnlyPort)
	}

	// Internal pivoting charter disables automatic proxy-only port unless forced.
	if got := resolveBashProxyOnlyPort("127.0.0.1:8798", db.EngagementCharter{}); got != 8798 {
		t.Fatalf("resolveBashProxyOnlyPort(web) = %d, want 8798", got)
	}
	if got := resolveBashProxyOnlyPort("127.0.0.1:8798", db.EngagementCharter{AllowInternalPivoting: true}); got != 0 {
		t.Fatalf("resolveBashProxyOnlyPort(internal pivot) = %d, want 0", got)
	}
	t.Setenv("ARTEX_BASH_PROXY_ONLY_EGRESS", "1")
	if got := resolveBashProxyOnlyPort("127.0.0.1:8798", db.EngagementCharter{AllowInternalPivoting: true}); got != 8798 {
		t.Fatalf("resolveBashProxyOnlyPort(forced) = %d, want 8798", got)
	}
}

func TestPlantedArtifactLifecycleAndOverviewReuse(t *testing.T) {
	ts, _ := openCleanSlateTestStore(t)
	toolSet := NewToolSet(ts, "worker-1")

	recTool := toolSet.recordPlantedArtifact()
	listTool := toolSet.listPlantedArtifacts()
	cleanTool := toolSet.markArtifactCleaned()

	in1 := json.RawMessage(`{"artifact_kind":"webshell","host":"web01","location":"/uploads/kyc/y.ashx","access_handle":"https://portal/uploads/kyc/y.ashx?cmd=","cleanup_cmd":"del C:\\inetpub\\y.ashx"}`)
	res1, err := recTool.Call(context.Background(), in1, nil)
	if err != nil || res1.IsError {
		t.Fatalf("record_planted_artifact #1 failed: err=%v out=%s", err, res1.Flatten())
	}
	var out1 struct {
		ID     int64  `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(res1.Flatten()), &out1); err != nil || out1.ID <= 0 || out1.Status != "active" {
		t.Fatalf("unexpected record output: %s (err=%v)", res1.Flatten(), err)
	}

	// Idempotent update on same (host, location) keeps same node ID.
	res2, err := recTool.Call(context.Background(), in1, nil)
	if err != nil || res2.IsError {
		t.Fatalf("record_planted_artifact #2 failed: err=%v out=%s", err, res2.Flatten())
	}
	var out2 struct {
		ID      int64 `json:"id"`
		Updated bool  `json:"updated"`
	}
	if err := json.Unmarshal([]byte(res2.Flatten()), &out2); err != nil || out2.ID != out1.ID || !out2.Updated {
		t.Fatalf("expected idempotent update on id=%d, got %s", out1.ID, res2.Flatten())
	}

	// Active artifact appears in graph overview and is isolated inside the untrusted data envelope.
	ov := toolSet.graphOverviewDataCtx(context.Background())
	planted, ok := ov["active_planted_artifacts"].([]map[string]any)
	if !ok || len(planted) != 1 || planted[0]["host"] != "web01" {
		t.Fatalf("active_planted_artifacts in overview = %#v, want 1 item for web01", ov["active_planted_artifacts"])
	}
	env := newDataEnvelope()
	rendered := renderOverviewSections(ov, env)
	wantFrame := "[[ARTEX_DATA nonce=" + env.nonce + " field=active_planted_artifacts]]"
	if !strings.Contains(rendered, wantFrame) || !strings.Contains(rendered, `"web01"`) {
		t.Fatalf("active_planted_artifacts not framed inside derived data envelope (%q):\n%s", wantFrame, rendered)
	}

	// Mark cleaned removes it from active list and overview.
	cleanIn, _ := json.Marshal(map[string]any{"id": out1.ID, "evidence": "404 Not Found confirmed"})
	cRes, err := cleanTool.Call(context.Background(), cleanIn, nil)
	if err != nil || cRes.IsError {
		t.Fatalf("mark_artifact_cleaned failed: err=%v out=%s", err, cRes.Flatten())
	}

	lRes, err := listTool.Call(context.Background(), json.RawMessage(`{"status":"active"}`), nil)
	if err != nil || lRes.IsError {
		t.Fatalf("list_planted_artifacts(active) failed: err=%v out=%s", err, lRes.Flatten())
	}
	var lOut struct {
		Artifacts []map[string]any `json:"artifacts"`
	}
	if err := json.Unmarshal([]byte(lRes.Flatten()), &lOut); err != nil || len(lOut.Artifacts) != 0 {
		t.Fatalf("expected 0 active artifacts after cleanup, got %s", lRes.Flatten())
	}
}

func TestTaskToolOutputDirAndSharedScripts(t *testing.T) {
	base := t.TempDir()
	// F-03: Empty runDir without spillDirMaker must stay under base/tasks/<id>/cmd-output, never bare "cmd-output".
	got := TaskToolOutputDir(base, 42, "")
	want := filepath.Join(base, "tasks", "42", "cmd-output")
	if got != want {
		t.Fatalf("TaskToolOutputDir(%q, 42, \"\") = %q, want %q", base, got, want)
	}
	if empty := TaskToolOutputDir("", 0, ""); empty != "" {
		t.Fatalf("TaskToolOutputDir(\"\", 0, \"\") = %q, want empty", empty)
	}

	// F-04: ensureAndListSharedScripts must delegate directory creation to runDirMaker when base is set
	// and explicitly instruct Bash access in the prompt note.
	var makerBase, makerLeaf string
	SetRunDirMaker(func(b, leaf string) error {
		makerBase, makerLeaf = b, leaf
		return os.MkdirAll(leaf, 0o775)
	})
	t.Cleanup(func() { SetRunDirMaker(nil) })

	taskDir := filepath.Join(base, "tasks", "42")
	note := ensureAndListSharedScripts(base, taskDir)
	wantLeaf := filepath.Join(taskDir, "shared_scripts")
	if makerBase != base || makerLeaf != wantLeaf {
		t.Fatalf("runDirMaker called with (%q, %q), want (%q, %q)", makerBase, makerLeaf, base, wantLeaf)
	}
	if !strings.Contains(note, "via Bash") {
		t.Fatalf("shared_scripts note must instruct Bash access, got %q", note)
	}
}

func TestRenderTriggersFindingVerifiedAndOOBHit(t *testing.T) {
	env := newDataEnvelope()
	rendered := renderTriggers([]TriggerEvent{
		{Kind: "finding_verified", IntentID: 42, Detail: "[high] SQLi in /api/items (sqli)"},
		{Kind: "oob_hit", Detail: "2 new out-of-band callback(s) captured"},
	}, env, triggerLookup{})
	if !strings.Contains(rendered, "Finding #42 was promoted to VERIFIED") {
		t.Fatalf("missing finding_verified trigger line:\n%s", rendered)
	}
	if !strings.Contains(rendered, "[[ARTEX_DATA nonce="+env.nonce+" field=finding]]") {
		t.Fatalf("finding_verified detail must be wrapped in data envelope:\n%s", rendered)
	}
	if !strings.Contains(rendered, "Asynchronous out-of-band (OOB) callback received (2 new out-of-band callback(s) captured)") {
		t.Fatalf("missing oob_hit trigger line:\n%s", rendered)
	}
	if strings.Contains(rendered, "The worker of intent #") {
		t.Fatalf("finding_verified/oob_hit fell through to default worker-done branch:\n%s", rendered)
	}
}

func TestChatDetectSoftRefusalRoles(t *testing.T) {
	for _, role := range []string{"retester", "pentest", "reporter", "RETESTER"} {
		if !chatDetectSoftRefusal(role) {
			t.Fatalf("chatDetectSoftRefusal(%q) = false, want true", role)
		}
	}
	for _, role := range []string{"mainagent", "chat", ""} {
		if chatDetectSoftRefusal(role) {
			t.Fatalf("chatDetectSoftRefusal(%q) = true, want false", role)
		}
	}
}
