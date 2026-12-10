package agent

import (
	"bytes"
	"context"
	"log"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// Server-owned spill directories prevent unprivileged executors from symlinking <runDir>/cmd-output.
var (
	spillDirMaker   func(base, dir string) error
	spillFileSharer func(dir string) error
	spillMarker     = []byte("persisted-output")
)

func SetSpillDirMaker(mkdir func(base, dir string) error, share func(dir string) error) {
	spillDirMaker, spillFileSharer = mkdir, share
}

func TaskSpillDir(base, taskID string) string { return filepath.Join(base, "spill", "tasks", taskID) }
func SessionSpillDir(base, sessionID string) string {
	return filepath.Join(base, "spill", "sessions", sessionID)
}

func toolOutputDir(base, runDir, spillDir string) string {
	if spillDirMaker == nil {
		if strings.TrimSpace(runDir) == "" {
			if strings.TrimSpace(base) == "" {
				return ""
			}
			return filepath.Join(base, "cmd-output")
		}
		return filepath.Join(runDir, "cmd-output")
	}
	if err := spillDirMaker(base, spillDir); err != nil {
		log.Printf("[agent] spill directory %s: %v", spillDir, err)
		return ""
	}
	return spillDir
}

func TaskToolOutputDir(base string, taskID int64, runDir string) string {
	if strings.TrimSpace(runDir) == "" && strings.TrimSpace(base) != "" && taskID > 0 {
		runDir = filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	}
	return toolOutputDir(base, runDir, TaskSpillDir(base, strconv.FormatInt(taskID, 10)))
}

func SessionToolOutputDir(base, sessionID, runDir string) string {
	return toolOutputDir(base, runDir, SessionSpillDir(base, sessionID))
}

type spillHooks struct {
	inner harness.HookRunner
	share func(dir string) error
	dir   string
}

func ShareSpillDir(dir string) {
	if spillFileSharer == nil || dir == "" {
		return
	}
	if err := spillFileSharer(dir); err != nil {
		log.Printf("[agent] share the spill files in %s: %v", dir, err)
	}
}

func SpillHooks(hooks harness.HookRunner, dir string) harness.HookRunner {
	if spillFileSharer == nil || dir == "" {
		return hooks
	}
	return spillHooks{inner: hooks, share: spillFileSharer, dir: dir}
}

func (h spillHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h spillHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if bytes.Contains(result, spillMarker) {
		if err := h.share(h.dir); err != nil {
			log.Printf("[agent] share the spill files in %s: %v", h.dir, err)
		}
	}
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h spillHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

func (h spillHooks) FireSessionStart(ctx context.Context) {
	delegateSessionStart(ctx, h.inner)
}

func (h spillHooks) FireUserPromptSubmit(ctx context.Context, prompt string) string {
	return delegateUserPromptSubmit(ctx, h.inner, prompt)
}
