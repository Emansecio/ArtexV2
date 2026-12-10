package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// ChatAgent is the task-independent conversational runner behind the chat page.
type ChatAgent struct {
	runnerBase
	guard *guard.Guard
}

func NewChatAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	return &ChatAgent{runnerBase: runnerBase{prov: prov, model: model, workDir: workDir, tx: tx, window: window}}
}

func (c *ChatAgent) SetGuard(g *guard.Guard) { c.guard = g }

func chatWorkDirSpec(workDir string) string {
	return "\n\n**File output rules**: whenever you need to write a file, write it to the working directory " + workDir + " (this is the default CWD — relative paths land here, and you may also use this absolute path) — do not write to /tmp or other absolute paths."
}

func chatSystem(agentKey, dataDir, workDir string) string {
	body := renderSystem(agentKey, DefaultAssistantPrompt, chatVars{DataDir: dataDir, Now: nowStr()})
	return body + untrustedContentTail(body) + chatWorkDirSpec(workDir) + noiseProfileBlock()
}

type chatVars struct{ DataDir, Now string }

const maxChatSessionID = 64

func validChatSessionID(id string) bool {
	if id == "" || len(id) > maxChatSessionID {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func sessionDirInside(workDir, sessionWorkDir string) bool {
	base := filepath.Clean(filepath.Join(workDir, "sessions"))
	clean := filepath.Clean(sessionWorkDir)
	return clean == base || strings.HasPrefix(clean, base+string(os.PathSeparator))
}

type chatRefDirsKey struct{}
type chatExtraSystemKey struct{}

// WithChatReferenceDirs attaches read-only reference directories for a ChatAgent turn.
func WithChatReferenceDirs(ctx context.Context, dirs []db.ReferenceDir) context.Context {
	if len(dirs) == 0 {
		return ctx
	}
	return context.WithValue(ctx, chatRefDirsKey{}, dirs)
}

func chatRefDirsFrom(ctx context.Context) []db.ReferenceDir {
	if ctx == nil {
		return nil
	}
	if v, ok := ctx.Value(chatRefDirsKey{}).([]db.ReferenceDir); ok {
		return v
	}
	return nil
}

// WithChatExtraSystem appends extra prompt context (such as a task's EngagementCharter) to a ChatAgent turn.
func WithChatExtraSystem(ctx context.Context, extra string) context.Context {
	if strings.TrimSpace(extra) == "" {
		return ctx
	}
	return context.WithValue(ctx, chatExtraSystemKey{}, extra)
}

func chatExtraSystemFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(chatExtraSystemKey{}).(string); ok {
		return v
	}
	return ""
}

func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}
	if !validChatSessionID(sessionID) {
		return "", fmt.Errorf("invalid session id %q", sessionID)
	}
	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	if !sessionDirInside(c.workDir, sessionWorkDir) {
		return "", fmt.Errorf("invalid session id %q", sessionID)
	}
	makeRunDir(c.workDir, sessionWorkDir)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)

	ri := RunInfoFrom(ctx)
	ri.SessionID = sessionID
	ctx = WithRunInfo(ctx, ri)
	refDirs := chatRefDirsFrom(ctx)
	if len(refDirs) > 0 || len(c.secretDenyFiles) > 0 {
		ctx = WithReferenceMounts(ctx, ToReferenceMounts(refDirs), c.secretDenyFiles)
	}
	tools, def, cleanup := AugmentTools(ctx, agentKey, defaultTools(c.workDir))
	defer cleanup()
	def = deferBuiltinTools(tools, def, chatDeferredBuiltins)

	extraSys := chatExtraSystemFrom(ctx) + referenceDirsBlock(refDirs)
	system, boundary := deferredSystem(chatSystem(agentKey, c.workDir, sessionWorkDir)+extraSys, def)
	toolOutDir := SessionToolOutputDir(c.workDir, sessionID, sessionWorkDir)
	kbDedup, kbBudget := newKBReadDedup(), newKBCallBudget(resolveKBBudget(defaultChatKBBudget))
	compCfg := compactionConfigWithSpill(c.compactionWindowCtx(ctx), toolOutDir)
	compCfg.MicroCacheTTL = microCacheTTLFor("1h")
	attachKBCompactionResetWithBudget(compCfg, kbDedup, kbBudget)
	chatTools := wrapKBTools(withWebFetch(ctx, tools, c.proxyAddr, c.proxyCACert), kbDedup, kbBudget, nil)
	opts := c.baseOptions(runnerOptSpec{
		WS: ws, System: system, Boundary: boundary, Tools: chatTools, Def: def,
		WorkDir: sessionWorkDir, ToolOutDir: toolOutDir, CompCfg: compCfg, Todos: actool.NewTodoStore(),
		Settle: wrapupSettlement(agentKey, nil), MaxTurns: maxTurns, MaxDur: maxDuration,
		PromptCacheKey: fmt.Sprintf("artex-chat-%s", sessionID), PromptCacheTTL: "1h", PromptCacheTailTTL: "1h",
		DetectSoftRefusal:       chatDetectSoftRefusal(agentKey),
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	})
	var hooks harness.HookRunner
	if c.guard != nil {
		hooks = c.guard.Hooks()
	}
	ctx = c.finalizeSessionOptions(ctx, &opts, hooks, sessionID, "chat-"+sessionID)
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	if c.tx != nil {
		if err := resumeSession(s, opts.SessionID); err != nil {
			return "", err
		}
	}
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}

func chatDetectSoftRefusal(agentKey string) bool {
	switch strings.ToLower(strings.TrimSpace(agentKey)) {
	case "retester", "pentest", "reporter":
		return true
	default:
		return false
	}
}

var chatDeferredBuiltins = []string{
	"Monitor", "TaskList", "TaskStop", "TaskOutput", "sleep", "MultiEdit",
	"delete_assets_by_host", "create_mcp", "update_mcp", "create_custom_tool", "update_custom_tool", "install_skill",
}
