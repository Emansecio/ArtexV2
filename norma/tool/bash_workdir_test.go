package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBashWorkdirRelativeAbsoluteAndInvalid(t *testing.T) {
	base := t.TempDir()
	sub := filepath.Join(base, "dslib", "x")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "marker.txt"), []byte("FOUND-IN-SUB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	notDir := filepath.Join(base, "plain.txt")
	if err := os.WriteFile(notDir, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	bash := NewBash()

	check := func(t *testing.T, tc *ToolContext) {
		t.Helper()

		// 1. Relative workdir resolves under tc.WorkingDir.
		rawRel, _ := json.Marshal(map[string]any{
			"command": "cat marker.txt",
			"workdir": filepath.Join("dslib", "x"),
		})
		res, err := bash.Call(context.Background(), rawRel, tc)
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), "FOUND-IN-SUB") {
			t.Fatalf("relative workdir failed: res=%q isErr=%v err=%v", res.Flatten(), res.IsError, err)
		}

		// 2. Absolute workdir works directly.
		rawAbs, _ := json.Marshal(map[string]any{
			"command": "cat marker.txt",
			"workdir": sub,
		})
		res, err = bash.Call(context.Background(), rawAbs, tc)
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), "FOUND-IN-SUB") {
			t.Fatalf("absolute workdir failed: res=%q isErr=%v err=%v", res.Flatten(), res.IsError, err)
		}

		// 3. Subsequent call without workdir starts back in base (cd does not persist).
		rawDefault, _ := json.Marshal(map[string]any{"command": "pwd"})
		res, err = bash.Call(context.Background(), rawDefault, tc)
		if err != nil || res.IsError {
			t.Fatalf("default workdir failed: res=%q isErr=%v err=%v", res.Flatten(), res.IsError, err)
		}
		gotPwd, _ := filepath.EvalSymlinks(strings.TrimSpace(res.Flatten()))
		wantBase, _ := filepath.EvalSymlinks(base)
		if gotPwd != wantBase {
			t.Errorf("default pwd = %q, want %q", gotPwd, wantBase)
		}

		// 4. Non-existent workdir returns a clear error.
		rawMissing, _ := json.Marshal(map[string]any{
			"command": "pwd",
			"workdir": "does-not-exist",
		})
		res, err = bash.Call(context.Background(), rawMissing, tc)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "does not exist or is not a directory") {
			t.Fatalf("missing workdir expected clear error: res=%q isErr=%v err=%v", res.Flatten(), res.IsError, err)
		}

		// 5. File path passed as workdir returns a clear error.
		rawFile, _ := json.Marshal(map[string]any{
			"command": "pwd",
			"workdir": "plain.txt",
		})
		res, err = bash.Call(context.Background(), rawFile, tc)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "does not exist or is not a directory") {
			t.Fatalf("file workdir expected clear error: res=%q isErr=%v err=%v", res.Flatten(), res.IsError, err)
		}
	}

	t.Run("sync", func(t *testing.T) {
		check(t, &ToolContext{WorkingDir: base})
	})

	t.Run("managed", func(t *testing.T) {
		tm := newTestManager(t)
		check(t, &ToolContext{WorkingDir: base, Tasks: tm})
	})
}

func TestBashPromptDocumentsCwdAndHeredoc(t *testing.T) {
	bash := NewBash()
	prompt := bash.Prompt()
	if !strings.Contains(prompt, "cd does not persist") {
		t.Errorf("Bash prompt should warn that cd does not persist: %s", prompt)
	}
	if !strings.Contains(prompt, "opening line") || !strings.Contains(prompt, "closing delimiter") {
		t.Errorf("Bash prompt should document heredoc redirect placement: %s", prompt)
	}
	props, _ := bash.InputSchema()["properties"].(map[string]any)
	if _, ok := props["workdir"]; !ok {
		t.Errorf("Bash input schema missing optional workdir property")
	}
}
