package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestGoalGateCheckWithContext(t *testing.T) {
	longNoTarget := strings.Repeat("review the authentication flow and session handling logic carefully for authorization bugs ", 2)
	if err := goalGateCheckWithContext(longNoTarget, "", true); err != nil {
		t.Fatalf("expected attached reference dir to satisfy target requirement: %v", err)
	}
	if err := goalGateCheckWithContext(longNoTarget, "", false); err == nil {
		t.Fatal("expected error without target or reference dir")
	}
	if err := goalGateCheckWithContext("[targetless] short analysis", "", false); err != nil {
		t.Fatalf("expected [targetless] in description to pass: %v", err)
	}
	if err := goalGateCheckWithContext("too short", "", true); err == nil {
		t.Fatal("expected short description and goal to fail even with reference dir")
	}
}

func TestCreateTaskUnifiedBriefAndReferenceDirs(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	home := filepath.Join(t.TempDir(), "home")
	repoDir := filepath.Join(home, "repo-audit")
	sshDir := filepath.Join(home, ".ssh")
	for _, d := range []string{repoDir, sshDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("ARTEX_REFERENCE_DIR_ROOTS", "")

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	postCreate := func(body string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8797/api/tasks", strings.NewReader(body))
		r.Host = "127.0.0.1:8797"
		r.RemoteAddr = "127.0.0.1:50001"
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}

	// 1. Unified brief + reference_dirs (no separate goal, no URL) passes gate and persists both.
	brief := strings.Repeat("Inspect authentication and tenant authorization handlers in the attached codebase for IDOR flaws. ", 2)
	payload, _ := json.Marshal(map[string]any{
		"name":           "local code audit",
		"brief":          brief,
		"reference_dirs": []string{repoDir},
	})
	code, out := postCreate(string(payload))
	if code != 201 {
		t.Fatalf("unified brief + refDir failed: %d %v", code, out)
	}
	tid1, _ := strconv.ParseInt(out["id"].(string), 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid1) })
	if out["description"] != strings.TrimSpace(brief) || out["goal"] != strings.TrimSpace(brief) {
		t.Fatalf("brief derivation mismatch: desc=%q goal=%q", out["description"], out["goal"])
	}
	refs, ok := out["reference_dirs"].([]any)
	if !ok || len(refs) != 1 {
		t.Fatalf("reference_dirs missing in DTO: %v", out["reference_dirs"])
	}
	ref0 := refs[0].(map[string]any)
	if ref0["alias"] != "repo-audit" || ref0["read_only"] != true {
		t.Fatalf("unexpected reference_dir DTO: %v", ref0)
	}

	// 2. Unified brief + explicit goal preserves separate completion criteria.
	explicitGoal := "Produce verified findings for every broken RBAC endpoint in https://app.example.test/api/v1 and stop."
	payload, _ = json.Marshal(map[string]any{
		"brief": brief,
		"goal":  explicitGoal,
	})
	code, out = postCreate(string(payload))
	if code != 201 {
		t.Fatalf("brief + explicit goal failed: %d %v", code, out)
	}
	tid2, _ := strconv.ParseInt(out["id"].(string), 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid2) })
	if out["description"] != strings.TrimSpace(brief) || out["goal"] != explicitGoal {
		t.Fatalf("explicit goal overwritten: desc=%q goal=%q", out["description"], out["goal"])
	}

	// 3. Denied reference_dir returns 400.
	payload, _ = json.Marshal(map[string]any{
		"brief":          brief,
		"reference_dirs": []string{sshDir},
	})
	if code, _ := postCreate(string(payload)); code != 400 {
		t.Fatalf("expected 400 for denied ~/.ssh reference_dir, got %d", code)
	}

	// 4. Short brief without [targetless] returns 400.
	if code, _ := postCreate(`{"brief":"short brief"}`); code != 400 {
		t.Fatalf("expected 400 for short brief, got %d", code)
	}

	// 5. [targetless] brief returns 201.
	code, out = postCreate(`{"brief":"[targetless] analyze uploaded artifacts"}`)
	if code != 201 {
		t.Fatalf("expected 201 for [targetless] brief, got %d %v", code, out)
	}
	tid3, _ := strconv.ParseInt(out["id"].(string), 10, 64)
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid3) })
}

func TestAskOperatorUsesDescriptionAndGoalTargets(t *testing.T) {
	skipWithoutDSN(t)
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", dir, dir)
	t.Cleanup(func() {
		cancel()
		_ = s.Wait(context.Background())
	})

	created, err := m.CreateTaskWithOptions(
		"Audit https://portal.target.example/login for MFA bypass.",
		"Confirm whether user accounts can bypass step-up auth cleanly.",
		db.TaskCreateOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, _ := m.Task(created.ID)
	taskNum, _ := strconv.ParseInt(created.ID, 10, 64)

	iid, err := tt.Store.AddIntent(map[string]any{"summary": "test intent"}, 0, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := tt.Store.SetIntentState(iid, "running"); err != nil {
		t.Fatal(err)
	}
	_ = m.SetUnattendedMode(true)

	tool := s.toolAskOperator()
	runCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskNum, IntentID: iid})
	res, err := tool.Call(runCtx, json.RawMessage(`{"question":"Please enter OTP from portal.target.example"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("ask_operator failed: res=%+v err=%v", res, err)
	}

	acts, _, err := tt.Store.ActivityList(&iid, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range acts {
		if strings.Contains(a.Summary, "OPERATOR INPUT REQUESTED") && strings.Contains(a.Detail, "target_derived_hosts") {
			t.Fatalf("host in description should not be flagged as target_derived_host: %+v", a)
		}
	}
}
