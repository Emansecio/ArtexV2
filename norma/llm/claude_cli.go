package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	claudeCLIStartupTimeout    = 60 * time.Second
	claudeCLIDefaultEventIdle  = 300 * time.Second
	claudeCLIDefaultMaxProcs   = 6
	claudeCLIMaxStderrTail     = 8192
	claudeCLIMaxStreamedMsgIDs = 512
)

var (
	claudeCLIIdleRetire   = 5 * time.Minute
	claudeCLIParkRetire   = 30 * time.Minute
	claudeCLIReapInterval = time.Minute
)

func claudeCLIMaxProcs() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_CLI_MAX_PROCS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return claudeCLIDefaultMaxProcs
}

type claudeCLIPermReq struct {
	requestID string
	input     json.RawMessage
}

type claudeCLITailBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *claudeCLITailBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len()+len(p) > claudeCLIMaxStderrTail {
		excess := b.buf.Len() + len(p) - claudeCLIMaxStderrTail
		if excess >= b.buf.Len() {
			b.buf.Reset()
		} else {
			b.buf.Next(excess)
		}
		if len(p) > claudeCLIMaxStderrTail {
			p = p[len(p)-claudeCLIMaxStderrTail:]
		}
	}
	return b.buf.Write(p)
}

func (b *claudeCLITailBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

type claudeCLIProcess struct {
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	stdinMu      sync.Mutex
	lineCh       chan string
	done         chan struct{}
	stderr       *claudeCLITailBuf
	bridge       *claudeCLIMCPBridge
	cleanupPaths []string

	toolsKey        string
	systemHash      uint64
	model           string
	effort          string
	deliveredHashes []uint64
	streamedMsgIDs  map[string]struct{}

	// parkedTools tracks tool calls emitted at stop_reason=="tool_use" waiting
	// for host execution and resumption on the next turn (toolUseID -> bare toolName).
	parkedTools map[string]string

	permMu       sync.Mutex
	pendingPerms map[string]claudeCLIPermReq
	approved     map[string]bool

	lastUsed time.Time
	exited   atomic.Bool
	killOnce sync.Once
}

func (p *claudeCLIProcess) sendLine(line string) error {
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if p.stdin == nil {
		return errors.New("claude-cli stdin closed")
	}
	_, err := io.WriteString(p.stdin, line+"\n")
	if err != nil {
		return fmt.Errorf("write to claude-cli stdin: %w", err)
	}
	return nil
}

func (p *claudeCLIProcess) sendJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return p.sendLine(string(raw))
}

func (p *claudeCLIProcess) sendPermissionAllow(requestID string, input json.RawMessage) {
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}
	_ = p.sendJSON(map[string]any{
		"type": "control_response",
		"response": map[string]any{
			"subtype":    "success",
			"request_id": requestID,
			"response": map[string]any{
				"behavior":     "allow",
				"updatedInput": input,
			},
		},
	})
}

func (p *claudeCLIProcess) sendPermissionDeny(requestID, message string) {
	_ = p.sendJSON(map[string]any{
		"type": "control_response",
		"response": map[string]any{
			"subtype":    "success",
			"request_id": requestID,
			"response": map[string]any{
				"behavior": "deny",
				"message":  message,
			},
		},
	})
}

func (p *claudeCLIProcess) sendControlError(requestID, message string) {
	_ = p.sendJSON(map[string]any{
		"type": "control_response",
		"response": map[string]any{
			"subtype":    "error",
			"request_id": requestID,
			"error":      message,
		},
	})
}

// handleControlRequest runs in the stdout reader goroutine so `can_use_tool`
// requests arriving while the process is parked are immediately queued or denied
// without blocking stdout.
func (p *claudeCLIProcess) handleControlRequest(line string) bool {
	var env struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Request   struct {
			Subtype   string          `json:"subtype"`
			ToolName  string          `json:"tool_name"`
			ToolUseID string          `json:"tool_use_id"`
			Input     json.RawMessage `json:"input"`
		} `json:"request"`
	}
	if json.Unmarshal([]byte(line), &env) != nil || env.Type != "control_request" {
		return false
	}
	if env.RequestID == "" {
		return true
	}
	if env.Request.Subtype != "can_use_tool" {
		p.sendControlError(env.RequestID, "Unsupported control request")
		return true
	}
	if !strings.HasPrefix(env.Request.ToolName, claudeCLIToolPrefix) || env.Request.ToolUseID == "" {
		p.sendPermissionDeny(env.RequestID, "Built-in tools are disabled; use only the host-provided tools.")
		return true
	}
	input := append(json.RawMessage(nil), env.Request.Input...)
	if len(input) == 0 {
		input = json.RawMessage(`{}`)
	}

	p.permMu.Lock()
	alreadyApproved := p.approved[env.Request.ToolUseID]
	if !alreadyApproved {
		p.pendingPerms[env.Request.ToolUseID] = claudeCLIPermReq{
			requestID: env.RequestID,
			input:     input,
		}
	}
	p.permMu.Unlock()

	if alreadyApproved {
		p.sendPermissionAllow(env.RequestID, input)
	}
	return true
}

func (p *claudeCLIProcess) approveToolIDs(ids []string) {
	var toAllow []claudeCLIPermReq
	p.permMu.Lock()
	for _, id := range ids {
		p.approved[id] = true
		if req, ok := p.pendingPerms[id]; ok {
			delete(p.pendingPerms, id)
			toAllow = append(toAllow, req)
		}
	}
	p.permMu.Unlock()

	for _, req := range toAllow {
		p.sendPermissionAllow(req.requestID, req.input)
	}
}

func (p *claudeCLIProcess) isParked() bool {
	return len(p.parkedTools) > 0
}

func (p *claudeCLIProcess) Kill() {
	p.killOnce.Do(func() {
		if p.done != nil {
			close(p.done)
		}
		if p.bridge != nil {
			p.bridge.Close()
		}
		p.stdinMu.Lock()
		if p.stdin != nil {
			_ = p.stdin.Close()
			p.stdin = nil
		}
		p.stdinMu.Unlock()
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
			_ = p.cmd.Wait()
		}
		p.exited.Store(true)
		for _, path := range p.cleanupPaths {
			if path != "" {
				_ = os.RemoveAll(path)
			}
		}
	})
}

// ---------- Global concurrent process pool ----------

type claudeCLIPoolSlot struct {
	mu        sync.Mutex
	proc      *claudeCLIProcess
	lastUsed  time.Time
	evicted   bool
	abandoned bool

	cancelMu     sync.Mutex
	cancel       context.CancelFunc
	shuttingDown bool
}

func (s *claudeCLIPoolSlot) setCancel(fn context.CancelFunc) bool {
	s.cancelMu.Lock()
	if s.shuttingDown {
		s.cancelMu.Unlock()
		fn()
		return false
	}
	s.cancel = fn
	s.cancelMu.Unlock()
	return true
}

func (s *claudeCLIPoolSlot) clearCancel() {
	s.cancelMu.Lock()
	s.cancel = nil
	s.cancelMu.Unlock()
}

func (s *claudeCLIPoolSlot) beginShutdown() {
	s.cancelMu.Lock()
	s.shuttingDown = true
	fn := s.cancel
	s.cancelMu.Unlock()
	if fn != nil {
		fn()
	}
}

var (
	claudeCLIPoolMu        sync.Mutex
	claudeCLIPoolSlots     = map[string]*claudeCLIPoolSlot{}
	claudeCLISessionSeq    atomic.Uint64
	claudeCLIReaperRunning bool
	claudeCLIReaperStop    chan struct{}
)

func reapIdleClaudeCLILocked(now time.Time) []*claudeCLIProcess {
	var toKill []*claudeCLIProcess
	idleRetire := claudeCLIIdleRetire
	parkRetire := claudeCLIParkRetire
	for k, s := range claudeCLIPoolSlots {
		if s.mu.TryLock() {
			if s.proc != nil {
				limit := idleRetire
				if s.proc.isParked() && parkRetire > limit {
					limit = parkRetire
				}
				if s.proc.exited.Load() || now.Sub(s.proc.lastUsed) > limit {
					toKill = append(toKill, s.proc)
					s.proc = nil
					s.evicted = true
					delete(claudeCLIPoolSlots, k)
				}
			} else if s.abandoned || (!s.lastUsed.IsZero() && now.Sub(s.lastUsed) > idleRetire) {
				s.evicted = true
				delete(claudeCLIPoolSlots, k)
			}
			s.mu.Unlock()
		}
	}
	return toKill
}

func ensureClaudeCLIReaperLocked() {
	if claudeCLIReaperRunning || len(claudeCLIPoolSlots) == 0 {
		return
	}
	interval := claudeCLIReapInterval
	if claudeCLIIdleRetire > 0 && claudeCLIIdleRetire < interval {
		interval = claudeCLIIdleRetire
	}
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	stop := make(chan struct{})
	claudeCLIReaperRunning = true
	claudeCLIReaperStop = stop
	go claudeCLIIdleReaperLoop(stop, interval)
}

func claudeCLIIdleReaperLoop(stop chan struct{}, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			claudeCLIPoolMu.Lock()
			if claudeCLIReaperStop != stop {
				claudeCLIPoolMu.Unlock()
				return
			}
			toKill := reapIdleClaudeCLILocked(time.Now())
			empty := len(claudeCLIPoolSlots) == 0
			if empty {
				claudeCLIReaperRunning = false
				claudeCLIReaperStop = nil
			}
			claudeCLIPoolMu.Unlock()
			for _, proc := range toKill {
				proc.Kill()
			}
			if empty {
				return
			}
		}
	}
}

func getClaudeCLIPoolSlot(slotKey string) *claudeCLIPoolSlot {
	var toKill []*claudeCLIProcess
	maxProcs := claudeCLIMaxProcs()

	claudeCLIPoolMu.Lock()
	if slot, ok := claudeCLIPoolSlots[slotKey]; ok {
		claudeCLIPoolMu.Unlock()
		return slot
	}

	now := time.Now()
	toKill = append(toKill, reapIdleClaudeCLILocked(now)...)
	for len(claudeCLIPoolSlots) >= maxProcs {
		var oldestKey string
		var oldestTime time.Time
		var oldestSlot *claudeCLIPoolSlot
		var oldestParked bool
		for k, s := range claudeCLIPoolSlots {
			if s.mu.TryLock() {
				if s.proc != nil {
					t := s.proc.lastUsed
					if t.IsZero() {
						t = s.lastUsed
					}
					parked := s.proc.isParked()
					// Prefer evicting idle slots over parked slots waiting on active tools.
					if oldestSlot == nil || (oldestParked && !parked) || (oldestParked == parked && t.Before(oldestTime)) {
						oldestKey = k
						oldestTime = t
						oldestSlot = s
						oldestParked = parked
					}
				} else if s.abandoned || (!s.lastUsed.IsZero() && now.Sub(s.lastUsed) > claudeCLIIdleRetire) {
					if oldestSlot == nil || oldestParked || s.lastUsed.Before(oldestTime) {
						oldestKey = k
						oldestTime = s.lastUsed
						oldestSlot = s
						oldestParked = false
					}
				}
				s.mu.Unlock()
			}
		}
		if oldestSlot == nil {
			break
		}
		if oldestSlot.mu.TryLock() {
			if oldestSlot.proc != nil {
				toKill = append(toKill, oldestSlot.proc)
				oldestSlot.proc = nil
			}
			oldestSlot.evicted = true
			delete(claudeCLIPoolSlots, oldestKey)
			oldestSlot.mu.Unlock()
		} else {
			break
		}
	}

	slot := &claudeCLIPoolSlot{lastUsed: now}
	claudeCLIPoolSlots[slotKey] = slot
	ensureClaudeCLIReaperLocked()
	claudeCLIPoolMu.Unlock()

	for _, proc := range toKill {
		proc.Kill()
	}
	return slot
}

// ShutdownClaudeCLIPool terminates all pooled `claude` subprocesses and cleans
// up their scratch and temporary session files.
func ShutdownClaudeCLIPool() {
	claudeCLIPoolMu.Lock()
	slots := make([]*claudeCLIPoolSlot, 0, len(claudeCLIPoolSlots))
	for k, s := range claudeCLIPoolSlots {
		slots = append(slots, s)
		delete(claudeCLIPoolSlots, k)
	}
	if claudeCLIReaperRunning && claudeCLIReaperStop != nil {
		close(claudeCLIReaperStop)
		claudeCLIReaperStop = nil
		claudeCLIReaperRunning = false
	}
	claudeCLIPoolMu.Unlock()

	for _, s := range slots {
		s.beginShutdown()
	}
	for _, s := range slots {
		s.mu.Lock()
		s.evicted = true
		if s.proc != nil {
			s.proc.Kill()
			s.proc = nil
		}
		s.mu.Unlock()
	}
}

func claudeCLISlotKey(sessionKey, modelID string) string {
	return sessionKey + "\x00" + modelID
}

// ShutdownClaudeCLISession terminates any pooled `claude` subprocess bound to
// sessionID (used by one-shot callers such as TestConnection).
func ShutdownClaudeCLISession(sessionID string) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return
	}
	prefix := sid + "\x00"
	claudeCLIPoolMu.Lock()
	var slots []*claudeCLIPoolSlot
	for k, s := range claudeCLIPoolSlots {
		if k == sid || strings.HasPrefix(k, prefix) {
			slots = append(slots, s)
			delete(claudeCLIPoolSlots, k)
		}
	}
	if len(claudeCLIPoolSlots) == 0 && claudeCLIReaperRunning && claudeCLIReaperStop != nil {
		close(claudeCLIReaperStop)
		claudeCLIReaperStop = nil
		claudeCLIReaperRunning = false
	}
	claudeCLIPoolMu.Unlock()

	for _, s := range slots {
		s.beginShutdown()
	}
	for _, s := range slots {
		s.mu.Lock()
		s.evicted = true
		if s.proc != nil {
			s.proc.Kill()
			s.proc = nil
		}
		s.mu.Unlock()
	}
}

// ---------- Provider implementation ----------

type claudeCLIProvider struct {
	cfg               Config
	defaultSessionKey string
}

func newClaudeCLIProvider(cfg Config) *claudeCLIProvider {
	id := claudeCLISessionSeq.Add(1)
	return &claudeCLIProvider{
		cfg:               cfg,
		defaultSessionKey: fmt.Sprintf("claude-%d-%d", os.Getpid(), id),
	}
}

func (p *claudeCLIProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	return accumulateStream(p.Stream(ctx, req))
}

func (p *claudeCLIProvider) eventIdleTimeout() time.Duration {
	if p.cfg.StreamIdleTimeout > 0 {
		return p.cfg.StreamIdleTimeout
	}
	if p.cfg.StreamIdleTimeout < 0 {
		return 0
	}
	return claudeCLIDefaultEventIdle
}

func normalizeClaudeCLIEffort(thinking, effort string) string {
	if strings.EqualFold(strings.TrimSpace(thinking), "disabled") {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "low", "medium", "high", "xhigh", "max":
		return strings.ToLower(strings.TrimSpace(effort))
	default:
		return ""
	}
}

func (p *claudeCLIProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		if err := p.cfg.limiter.Wait(ctx); err != nil {
			yield(StreamEvent{}, err)
			return
		}

		systemPrompt := joinSystem(req.System)
		toolsKey := agyToolsFingerprint(req.Tools)
		systemHash := agyFNV1a([]byte(systemPrompt))

		modelID := strings.TrimSpace(p.cfg.Model)
		if modelID == "" {
			modelID = ClaudeCLIDefaultModel
		}
		thinking := req.Thinking
		if thinking == "" {
			thinking = p.cfg.ThinkingType
		}
		effort := req.ReasoningEffort
		if effort == "" {
			effort = p.cfg.ReasoningEffort
		}
		effort = normalizeClaudeCLIEffort(thinking, effort)

		cacheTTL := req.PromptCacheTTL
		if cacheTTL == "" {
			cacheTTL = p.cfg.PromptCacheTTL
		}

		sessionKey := strings.TrimSpace(req.SessionID)
		if sessionKey == "" {
			if pk := strings.TrimSpace(req.PromptCacheKey); pk != "" {
				sessionKey = fmt.Sprintf("%s:%x", pk, systemHash)
			} else {
				sessionKey = fmt.Sprintf("%s:%x", p.defaultSessionKey, systemHash)
			}
		}
		slotKey := claudeCLISlotKey(sessionKey, modelID)

		var slot *claudeCLIPoolSlot
		for {
			slot = getClaudeCLIPoolSlot(slotKey)
			slot.mu.Lock()
			if !slot.evicted {
				break
			}
			slot.mu.Unlock()
		}
		slot.lastUsed = time.Now()
		slot.abandoned = false
		turnCtx, cancelTurn := context.WithCancel(ctx)
		if !slot.setCancel(cancelTurn) {
			if slot.proc != nil {
				slot.proc.Kill()
				slot.proc = nil
			}
			slot.abandoned = true
			slot.mu.Unlock()
			yield(StreamEvent{}, turnCtx.Err())
			return
		}
		defer func() {
			slot.clearCancel()
			cancelTurn()
			now := time.Now()
			slot.lastUsed = now
			if slot.proc != nil {
				slot.proc.lastUsed = now
			}
			slot.abandoned = slot.proc == nil
			slot.mu.Unlock()
		}()

		sameSetup := func(proc *claudeCLIProcess) bool {
			return proc != nil &&
				!proc.exited.Load() &&
				proc.toolsKey == toolsKey &&
				proc.systemHash == systemHash &&
				proc.model == modelID &&
				proc.effort == effort
		}

		idleTimeout := p.eventIdleTimeout()

		// 1) Try resuming a parked process waiting for tool results.
		if sameSetup(slot.proc) && slot.proc.isParked() && claudeCLIHasMatchingParkedResults(slot.proc, req.Messages) {
			proc := slot.proc
			proc.lastUsed = time.Now()
			if err := claudeCLIDeliverParkedResults(proc, req.Messages); err != nil {
				proc.Kill()
				slot.proc = nil
				yield(StreamEvent{}, err)
				return
			}
			proc.deliveredHashes = agyHashMessages(req.Messages)
			aborted, _, _, err := claudeCLIDriveTurn(turnCtx, proc, idleTimeout, yield)
			if err != nil {
				proc.Kill()
				slot.proc = nil
				yield(StreamEvent{}, err)
			} else if aborted {
				proc.Kill()
				slot.proc = nil
			}
			return
		}

		// 2) Try reusing an idle process between consecutive turns (preserves warm prompt cache).
		if sameSetup(slot.proc) && !slot.proc.isParked() {
			if followUp, ok := agyFollowUpDelta(req.Messages, slot.proc.deliveredHashes); ok {
				proc := slot.proc
				proc.lastUsed = time.Now()
				promptText := strings.TrimSpace(claudeCLIFormatTranscript(followUp))
				if promptText == "" {
					promptText = "continue"
				}
				line, lerr := claudeCLIUserLine(promptText)
				if lerr == nil && proc.sendLine(line) == nil {
					proc.deliveredHashes = agyHashMessages(req.Messages)
					aborted, emittedAny, silentEOF, err := claudeCLIDriveTurn(turnCtx, proc, idleTimeout, yield)
					if err == nil {
						if aborted {
							proc.Kill()
							slot.proc = nil
						}
						return
					}
					// If the idle process died silently (EOF before emitting any event
					// or explicit CLI/API error), transparently respawn a fresh process
					// with JSONL history (Orb `.idleLost` recovery).
					if !emittedAny && silentEOF && turnCtx.Err() == nil {
						proc.Kill()
						slot.proc = nil
					} else {
						proc.Kill()
						slot.proc = nil
						yield(StreamEvent{}, err)
						return
					}
				} else {
					proc.Kill()
					slot.proc = nil
				}
			}
		}

		// 3) Fresh process start (with optional JSONL history replay).
		if slot.proc != nil {
			slot.proc.Kill()
			slot.proc = nil
		}
		proc, firstPrompt, serr := spawnClaudeCLIProcess(
			turnCtx,
			systemPrompt,
			req.Messages,
			req.Tools,
			toolsKey,
			systemHash,
			modelID,
			effort,
			cacheTTL,
			p.cfg.Proxy,
		)
		if serr != nil {
			yield(StreamEvent{}, serr)
			return
		}
		slot.proc = proc

		firstLine, err := claudeCLIUserLine(firstPrompt)
		if err != nil {
			proc.Kill()
			slot.proc = nil
			yield(StreamEvent{}, err)
			return
		}
		if err := proc.sendLine(firstLine); err != nil {
			proc.Kill()
			slot.proc = nil
			yield(StreamEvent{}, err)
			return
		}
		proc.deliveredHashes = agyHashMessages(req.Messages)

		aborted, _, _, err := claudeCLIDriveTurn(turnCtx, proc, idleTimeout, yield)
		if err != nil {
			proc.Kill()
			slot.proc = nil
			yield(StreamEvent{}, err)
		} else if aborted {
			proc.Kill()
			slot.proc = nil
		}
	}
}

func spawnClaudeCLIProcess(
	ctx context.Context,
	systemPrompt string,
	messages []Message,
	tools []ToolSchema,
	toolsKey string,
	systemHash uint64,
	modelID, effort, cacheTTL, proxy string,
) (*claudeCLIProcess, string, error) {
	bin, err := ResolveClaudeCLIBinary()
	if err != nil {
		return nil, "", &HTTPStatusError{
			Prefix:     "claude-cli",
			StatusCode: http.StatusUnauthorized,
			Body:       err.Error(),
		}
	}
	folders, err := resolveClaudeCLIFolders()
	if err != nil {
		return nil, "", err
	}
	scheduleClaudeCLIStaleSweep(folders.ScratchDir, folders.ProjectDir)

	if err := os.MkdirAll(folders.WorkingDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create claude-cli cwd: %w", err)
	}
	runID := claudeCLINewUUID()
	runDir := filepath.Join(folders.ScratchDir, runID)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create claude-cli run dir: %w", err)
	}
	cleanupPaths := []string{runDir}
	var bridge *claudeCLIMCPBridge
	cleanupOnErr := func() {
		if bridge != nil {
			bridge.Close()
		}
		for _, p := range cleanupPaths {
			_ = os.RemoveAll(p)
		}
	}

	systemPath := filepath.Join(runDir, "system.txt")
	if err := os.WriteFile(systemPath, []byte(systemPrompt), 0o600); err != nil {
		cleanupOnErr()
		return nil, "", fmt.Errorf("write claude-cli system prompt: %w", err)
	}

	args := []string{
		"-p",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--include-partial-messages",
		"--verbose",
		"--system-prompt-file", systemPath,
		"--tools", "",
		"--strict-mcp-config",
	}

	if len(tools) > 0 {
		bridge, err = startClaudeCLIMCPBridge(tools)
		if err != nil {
			cleanupOnErr()
			return nil, "", err
		}
		mcpCfgJSON, merr := bridge.MCPConfigJSON()
		if merr != nil {
			cleanupOnErr()
			return nil, "", merr
		}
		args = append(args, "--mcp-config", mcpCfgJSON)
	}

	args = append(args,
		"--setting-sources", "",
		"--disable-slash-commands",
		"--no-session-persistence",
		"--permission-prompt-tool", "stdio",
		"--permission-mode", "default",
	)
	if modelID != "" && modelID != "default" {
		args = append(args, "--model="+modelID)
	}
	if effort != "" {
		args = append(args, "--effort="+effort)
	}

	history, firstPrompt := claudeCLISplitMessages(messages)
	if len(history) > 0 {
		sessionID := claudeCLINewUUID()
		realCWD := claudeCLIRealPath(folders.WorkingDir)
		lines, lerr := claudeCLISessionLines(history, sessionID, realCWD, modelID, time.Now())
		if lerr != nil {
			cleanupOnErr()
			return nil, "", fmt.Errorf("build claude-cli session replay: %w", lerr)
		}
		if len(lines) > 0 {
			if err := os.MkdirAll(folders.ProjectDir, 0o700); err != nil {
				cleanupOnErr()
				return nil, "", fmt.Errorf("create claude-cli project dir: %w", err)
			}
			sessionFile := filepath.Join(folders.ProjectDir, sessionID+".jsonl")
			if err := os.WriteFile(sessionFile, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				cleanupOnErr()
				return nil, "", fmt.Errorf("write claude-cli session file: %w", err)
			}
			cleanupPaths = append(cleanupPaths, sessionFile)
			args = append(args, "--resume="+sessionID)
		}
	}

	cmd := exec.Command(bin, args...)
	cmd.Dir = folders.WorkingDir
	cmd.Env = SanitizeClaudeCLIEnv(os.Environ(), ClaudeCLIEnvOptions{
		PipeMode: true,
		CacheTTL: cacheTTL,
		Proxy:    proxy,
	})

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cleanupOnErr()
		return nil, "", fmt.Errorf("claude-cli stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		cleanupOnErr()
		return nil, "", fmt.Errorf("claude-cli stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		cleanupOnErr()
		return nil, "", fmt.Errorf("claude-cli stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		cleanupOnErr()
		return nil, "", fmt.Errorf("spawn claude-cli (%s): %w", bin, err)
	}

	stderrTail := &claudeCLITailBuf{}
	go func() { _, _ = io.Copy(stderrTail, stderr) }()

	proc := &claudeCLIProcess{
		cmd:            cmd,
		stdin:          stdin,
		lineCh:         make(chan string, 256),
		done:           make(chan struct{}),
		stderr:         stderrTail,
		bridge:         bridge,
		cleanupPaths:   cleanupPaths,
		toolsKey:       toolsKey,
		systemHash:     systemHash,
		model:          modelID,
		effort:         effort,
		streamedMsgIDs: map[string]struct{}{},
		parkedTools:    map[string]string{},
		pendingPerms:   map[string]claudeCLIPermReq{},
		approved:       map[string]bool{},
		lastUsed:       time.Now(),
	}

	go func() {
		defer func() {
			proc.exited.Store(true)
			close(proc.lineCh)
		}()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			if proc.handleControlRequest(line) {
				continue
			}
			select {
			case proc.lineCh <- line:
			case <-proc.done:
				return
			}
		}
	}()

	if err := claudeCLIInitialize(ctx, proc); err != nil {
		proc.Kill()
		return nil, "", err
	}
	return proc, firstPrompt, nil
}

func claudeCLIInitialize(ctx context.Context, proc *claudeCLIProcess) error {
	reqID := "req_init_" + claudeCLIRandomHex(4)
	if err := proc.sendJSON(map[string]any{
		"type":       "control_request",
		"request_id": reqID,
		"request": map[string]any{
			"subtype": "initialize",
			"hooks":   nil,
		},
	}); err != nil {
		return err
	}
	timer := time.NewTimer(claudeCLIStartupTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return &HTTPStatusError{
				Prefix:     "claude-cli",
				StatusCode: http.StatusGatewayTimeout,
				Body:       "Claude Code CLI did not respond to initialize in time",
			}
		case line, ok := <-proc.lineCh:
			if !ok {
				return claudeCLIDiedError(proc, "", "")
			}
			var env struct {
				Type     string `json:"type"`
				Response struct {
					Subtype   string `json:"subtype"`
					RequestID string `json:"request_id"`
					Error     string `json:"error"`
				} `json:"response"`
			}
			if json.Unmarshal([]byte(line), &env) != nil || env.Type != "control_response" || env.Response.RequestID != reqID {
				continue
			}
			if env.Response.Subtype == "error" {
				msg := env.Response.Error
				if msg == "" {
					msg = "Claude Code CLI rejected initialize"
				}
				return &HTTPStatusError{
					Prefix:     "claude-cli",
					StatusCode: http.StatusBadGateway,
					Body:       msg,
				}
			}
			return nil
		}
	}
}

func claudeCLIHasMatchingParkedResults(proc *claudeCLIProcess, messages []Message) bool {
	if len(proc.parkedTools) == 0 || len(messages) == 0 {
		return false
	}
	for _, msg := range agyTrailingUserMessages(messages) {
		for _, b := range msg.Content {
			if b.Type == BlockToolResult {
				if _, ok := proc.parkedTools[b.ToolUseID]; ok {
					return true
				}
			}
		}
	}
	return false
}

func claudeCLIDeliverParkedResults(proc *claudeCLIProcess, messages []Message) error {
	if proc.bridge == nil {
		return errors.New("claude-cli has no MCP bridge for parked tool results")
	}
	type parkedDelivery struct {
		id       string
		toolName string
		res      claudeCLIToolResult
	}
	var deliveries []parkedDelivery
	var approvedIDs []string
	var extraUserText []string
	delivered := map[string]bool{}

	for _, msg := range agyTrailingUserMessages(messages) {
		for _, b := range msg.Content {
			switch b.Type {
			case BlockToolResult:
				if toolName, ok := proc.parkedTools[b.ToolUseID]; ok {
					deliveries = append(deliveries, parkedDelivery{
						id:       b.ToolUseID,
						toolName: toolName,
						res: claudeCLIToolResult{
							Text:    claudeToolResultText(b),
							IsError: b.IsError,
						},
					})
					delivered[b.ToolUseID] = true
					approvedIDs = append(approvedIDs, b.ToolUseID)
				}
			case BlockText:
				if txt := strings.TrimSpace(b.Text); txt != "" {
					extraUserText = append(extraUserText, txt)
				}
			}
		}
	}
	// Fold any trailing RoleUser text (skill invocations, reminders, steering)
	// into the last delivered MCP tool result rather than writing a separate
	// {"type":"user"} line to stdin while the parked turn is still active, which
	// would trigger an unrequested second CLI turn and desynchronize stdout.
	if len(deliveries) > 0 && len(extraUserText) > 0 {
		last := &deliveries[len(deliveries)-1]
		suffix := strings.Join(extraUserText, "\n\n")
		if strings.TrimSpace(last.res.Text) != "" {
			last.res.Text = last.res.Text + "\n\n" + suffix
		} else {
			last.res.Text = suffix
		}
	}
	for _, d := range deliveries {
		proc.bridge.Deliver(d.id, d.toolName, d.res)
	}
	// Any parked tool skipped by the host still receives a synthetic error result
	// so the CLI never hangs waiting on a permission response or MCP call.
	for id, toolName := range proc.parkedTools {
		if !delivered[id] {
			proc.bridge.Deliver(id, toolName, claudeCLIToolResult{
				Text:    "Tool call skipped by host.",
				IsError: true,
			})
			approvedIDs = append(approvedIDs, id)
		}
	}
	proc.parkedTools = map[string]string{}
	proc.approveToolIDs(approvedIDs)
	return nil
}

type claudeActiveTool struct {
	id       string
	name     string
	hasInput bool
}

func claudeCLIDriveTurn(
	ctx context.Context,
	proc *claudeCLIProcess,
	idleTimeout time.Duration,
	yield func(StreamEvent, error) bool,
) (aborted bool, emittedAny bool, silentEOF bool, retErr error) {
	started := false
	emit := func(ev StreamEvent) bool {
		if !started {
			started = true
			if ev.Type != SEMessageStart {
				emittedAny = true
				if !yield(StreamEvent{Type: SEMessageStart}, nil) {
					return false
				}
			}
		}
		emittedAny = true
		return yield(ev, nil)
	}

	var idleTimer *time.Timer
	var idleCh <-chan time.Time
	resetIdle := func() {
		if idleTimeout <= 0 {
			return
		}
		if idleTimer == nil {
			idleTimer = time.NewTimer(idleTimeout)
			idleCh = idleTimer.C
		} else {
			if !idleTimer.Stop() {
				select {
				case <-idleTimer.C:
				default:
				}
			}
			idleTimer.Reset(idleTimeout)
		}
	}
	resetIdle()
	defer func() {
		if idleTimer != nil {
			idleTimer.Stop()
		}
	}()

	activeTools := map[int]*claudeActiveTool{}
	turnTools := map[string]string{} // toolUseID -> bare toolName
	var stopReason string
	var turnUsage Usage
	var assistantErrCode string
	var assistantErrText string

	recordStreamedMsg := func(id string) {
		if id == "" {
			return
		}
		if len(proc.streamedMsgIDs) >= claudeCLIMaxStreamedMsgIDs {
			clear(proc.streamedMsgIDs)
		}
		proc.streamedMsgIDs[id] = struct{}{}
	}

	for {
		select {
		case <-ctx.Done():
			return false, emittedAny, false, ctx.Err()

		case <-idleCh:
			return false, emittedAny, false, &HTTPStatusError{
				Prefix:     "claude-cli",
				StatusCode: http.StatusGatewayTimeout,
				Body:       fmt.Sprintf("Claude Code CLI timed out waiting for output after %s", idleTimeout),
			}

		case line, ok := <-proc.lineCh:
			resetIdle()
			if !ok {
				if stopReason != "" && stopReason != "tool_use" {
					if !emit(StreamEvent{Type: SEMessageDelta, StopReason: stopReason, Usage: turnUsage}) {
						return true, emittedAny, false, nil
					}
					yield(StreamEvent{Type: SEMessageStop}, nil)
					return false, emittedAny, false, nil
				}
				return false, emittedAny, assistantErrCode == "" && assistantErrText == "", claudeCLIDiedError(proc, assistantErrCode, assistantErrText)
			}

			var env struct {
				Type            string          `json:"type"`
				ParentToolUseID json.RawMessage `json:"parent_tool_use_id"`
				Event           json.RawMessage `json:"event"`
				Message         json.RawMessage `json:"message"`
				Error           string          `json:"error"`
				IsError         bool            `json:"is_error"`
				Subtype         string          `json:"subtype"`
				Result          string          `json:"result"`
				Errors          []string        `json:"errors"`
				APIErrorStatus  *int            `json:"api_error_status"`
			}
			if json.Unmarshal([]byte(line), &env) != nil || env.Type == "" {
				continue
			}
			// Ignore any subagent-tagged frames if the CLI ever emits them.
			if len(env.ParentToolUseID) > 0 && string(env.ParentToolUseID) != "null" {
				continue
			}

			switch env.Type {
			case "stream_event":
				var ev struct {
					Type         string `json:"type"`
					Index        int    `json:"index"`
					Message      *struct {
						ID    string        `json:"id"`
						Usage *claudeUsageW `json:"usage"`
					} `json:"message"`
					ContentBlock *struct {
						Type string `json:"type"`
						ID   string `json:"id"`
						Name string `json:"name"`
						Data string `json:"data"`
					} `json:"content_block"`
					Delta *struct {
						Type        string `json:"type"`
						Text        string `json:"text"`
						Thinking    string `json:"thinking"`
						Signature   string `json:"signature"`
						PartialJSON string `json:"partial_json"`
						StopReason  string `json:"stop_reason"`
					} `json:"delta"`
					Usage *claudeUsageW `json:"usage"`
				}
				if json.Unmarshal(env.Event, &ev) != nil {
					continue
				}
				switch ev.Type {
				case "message_start":
					var startUsage Usage
					if ev.Message != nil {
						recordStreamedMsg(ev.Message.ID)
						if ev.Message.Usage != nil {
							startUsage = ev.Message.Usage.toUsage()
							// Drop Anthropic's placeholder initial output_tokens (~1) so
							// Accumulator.MergeEcho does not inflate the final output count.
							startUsage.OutputTokens = 0
							turnUsage.MergeEcho(startUsage)
						}
					}
					if !started {
						if !emit(StreamEvent{Type: SEMessageStart, Usage: startUsage}) {
							return true, emittedAny, false, nil
						}
					}
				case "content_block_start":
					if ev.ContentBlock == nil {
						continue
					}
					switch ev.ContentBlock.Type {
					case "tool_use":
						bareName := strings.TrimPrefix(ev.ContentBlock.Name, claudeCLIToolPrefix)
						id := ev.ContentBlock.ID
						if id == "" {
							id = fmt.Sprintf("toolu_%d_%s", ev.Index, claudeCLIRandomHex(4))
						}
						activeTools[ev.Index] = &claudeActiveTool{id: id, name: bareName}
						if !emit(StreamEvent{
							Type:      SEToolUseStart,
							ToolID:    id,
							ToolName:  bareName,
							ToolIndex: ev.Index,
						}) {
							return true, emittedAny, false, nil
						}
					case "redacted_thinking":
						if !emit(StreamEvent{Type: SERedactedThinking, Text: ev.ContentBlock.Data}) {
							return true, emittedAny, false, nil
						}
					}
				case "content_block_delta":
					if ev.Delta == nil {
						continue
					}
					switch ev.Delta.Type {
					case "text_delta":
						if ev.Delta.Text != "" {
							if !emit(StreamEvent{Type: SETextDelta, Text: ev.Delta.Text}) {
								return true, emittedAny, false, nil
							}
						}
					case "thinking_delta":
						if ev.Delta.Thinking != "" {
							if !emit(StreamEvent{Type: SEThinkingDelta, Text: ev.Delta.Thinking}) {
								return true, emittedAny, false, nil
							}
						}
					case "signature_delta":
						if ev.Delta.Signature != "" {
							if !emit(StreamEvent{Type: SEThinkingSignature, Text: ev.Delta.Signature}) {
								return true, emittedAny, false, nil
							}
						}
					case "input_json_delta":
						if at := activeTools[ev.Index]; at != nil {
							at.hasInput = true
						}
						if !emit(StreamEvent{Type: SEToolInputJSON, Text: ev.Delta.PartialJSON, ToolIndex: ev.Index}) {
							return true, emittedAny, false, nil
						}
					}
				case "content_block_stop":
					if at := activeTools[ev.Index]; at != nil {
						if !at.hasInput {
							if !emit(StreamEvent{Type: SEToolInputJSON, Text: "{}", ToolIndex: ev.Index}) {
								return true, emittedAny, false, nil
							}
						}
						if !emit(StreamEvent{Type: SEToolUseStop, ToolIndex: ev.Index}) {
							return true, emittedAny, false, nil
						}
						turnTools[at.id] = at.name
						delete(activeTools, ev.Index)
					}
				case "message_delta":
					if ev.Usage != nil {
						turnUsage.MergeEcho(ev.Usage.toUsage())
					}
					if ev.Delta != nil && ev.Delta.StopReason != "" {
						stopReason = ev.Delta.StopReason
					}
					if stopReason == "tool_use" && (len(turnTools) > 0 || len(activeTools) > 0) {
						// Flush any active tool block that didn't emit content_block_stop yet
						// in deterministic ascending block-index order.
						if len(activeTools) > 0 {
							indices := make([]int, 0, len(activeTools))
							for idx := range activeTools {
								indices = append(indices, idx)
							}
							slices.Sort(indices)
							for _, idx := range indices {
								at := activeTools[idx]
								if !at.hasInput {
									if !emit(StreamEvent{Type: SEToolInputJSON, Text: "{}", ToolIndex: idx}) {
										return true, emittedAny, false, nil
									}
								}
								if !emit(StreamEvent{Type: SEToolUseStop, ToolIndex: idx}) {
									return true, emittedAny, false, nil
								}
								turnTools[at.id] = at.name
								delete(activeTools, idx)
							}
						}
						proc.parkedTools = turnTools
						if !emit(StreamEvent{Type: SEMessageDelta, StopReason: "tool_use", Usage: turnUsage}) {
							return true, emittedAny, false, nil
						}
						yield(StreamEvent{Type: SEMessageStop}, nil)
						return false, emittedAny, false, nil
					}
				}

			case "assistant":
				var msg struct {
					ID         string `json:"id"`
					StopReason string `json:"stop_reason"`
					Content    []struct {
						Type      string          `json:"type"`
						Text      string          `json:"text"`
						Thinking  string          `json:"thinking"`
						Signature string          `json:"signature"`
						Data      string          `json:"data"`
						ID        string          `json:"id"`
						Name      string          `json:"name"`
						Input     json.RawMessage `json:"input"`
					} `json:"content"`
					Usage *claudeUsageW `json:"usage"`
				}
				_ = json.Unmarshal(env.Message, &msg)
				if env.Error != "" {
					assistantErrCode = env.Error
					var parts []string
					for _, b := range msg.Content {
						if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
							parts = append(parts, b.Text)
						}
					}
					assistantErrText = strings.Join(parts, "\n")
					continue
				}
				if msg.ID != "" {
					if _, alreadyStreamed := proc.streamedMsgIDs[msg.ID]; alreadyStreamed {
						continue
					}
					recordStreamedMsg(msg.ID)
				}
				if msg.Usage != nil {
					turnUsage.MergeEcho(msg.Usage.toUsage())
				}
				toolIdx := 0
				for _, b := range msg.Content {
					switch b.Type {
					case "thinking":
						if b.Thinking != "" && !emit(StreamEvent{Type: SEThinkingDelta, Text: b.Thinking}) {
							return true, emittedAny, false, nil
						}
						if b.Signature != "" && !emit(StreamEvent{Type: SEThinkingSignature, Text: b.Signature}) {
							return true, emittedAny, false, nil
						}
					case "redacted_thinking":
						if !emit(StreamEvent{Type: SERedactedThinking, Text: b.Data}) {
							return true, emittedAny, false, nil
						}
					case "text":
						if b.Text != "" && !emit(StreamEvent{Type: SETextDelta, Text: b.Text}) {
							return true, emittedAny, false, nil
						}
					case "tool_use":
						bareName := strings.TrimPrefix(b.Name, claudeCLIToolPrefix)
						id := b.ID
						if id == "" {
							id = fmt.Sprintf("toolu_%d_%s", toolIdx, claudeCLIRandomHex(4))
						}
						args := strings.TrimSpace(string(b.Input))
						if args == "" {
							args = "{}"
						}
						if !emit(StreamEvent{Type: SEToolUseStart, ToolID: id, ToolName: bareName, ToolIndex: toolIdx}) {
							return true, emittedAny, false, nil
						}
						if !emit(StreamEvent{Type: SEToolInputJSON, Text: args, ToolIndex: toolIdx}) {
							return true, emittedAny, false, nil
						}
						if !emit(StreamEvent{Type: SEToolUseStop, ToolIndex: toolIdx}) {
							return true, emittedAny, false, nil
						}
						turnTools[id] = bareName
						toolIdx++
					}
				}
				if msg.StopReason != "" {
					stopReason = msg.StopReason
				}
				if stopReason == "tool_use" && len(turnTools) > 0 {
					proc.parkedTools = turnTools
					if !emit(StreamEvent{Type: SEMessageDelta, StopReason: "tool_use", Usage: turnUsage}) {
						return true, emittedAny, false, nil
					}
					yield(StreamEvent{Type: SEMessageStop}, nil)
					return false, emittedAny, false, nil
				}

			case "result":
				if env.IsError || env.APIErrorStatus != nil {
					msg := claudeCLIResultErrorText(env.Errors, env.Result, env.Subtype)
					if msg == "" {
						msg = assistantErrText
					}
					return false, emittedAny, false, mapClaudeCLIError(assistantErrCode, msg, env.APIErrorStatus)
				}
				effectiveStop := stopReason
				if effectiveStop == "" {
					if len(turnTools) > 0 {
						effectiveStop = "tool_use"
					} else {
						effectiveStop = "end_turn"
					}
				}
				if !emit(StreamEvent{Type: SEMessageDelta, StopReason: effectiveStop, Usage: turnUsage}) {
					return true, emittedAny, false, nil
				}
				yield(StreamEvent{Type: SEMessageStop}, nil)
				return false, emittedAny, false, nil
			}
		}
	}
}

type claudeUsageW struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
}

func (u claudeUsageW) toUsage() Usage {
	return Usage{
		InputTokens:      u.InputTokens + u.CacheReadInputTokens + u.CacheCreationInputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadInputTokens,
		CacheWriteTokens: u.CacheCreationInputTokens,
	}
}

func claudeCLIResultErrorText(errs []string, result, subtype string) string {
	var clean []string
	for _, e := range errs {
		if s := strings.TrimSpace(e); s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) > 0 {
		return strings.Join(clean, "; ")
	}
	if s := strings.TrimSpace(result); s != "" {
		return s
	}
	if s := strings.TrimSpace(subtype); s != "" && s != "success" {
		return s
	}
	return ""
}

func claudeCLIDiedError(proc *claudeCLIProcess, assistantCode, assistantText string) error {
	if assistantCode != "" || assistantText != "" {
		return mapClaudeCLIError(assistantCode, assistantText, nil)
	}
	detail := ""
	if proc != nil && proc.stderr != nil {
		detail = proc.stderr.String()
	}
	msg := "Claude Code CLI exited before completing the response"
	if detail != "" {
		msg += ": " + detail
	}
	return &HTTPStatusError{
		Prefix:     "claude-cli",
		StatusCode: http.StatusBadGateway,
		Body:       msg,
	}
}

var claudeCLIErrorStatusByCode = map[string]int{
	"authentication_failed": http.StatusUnauthorized,
	"billing_error":         http.StatusPaymentRequired,
	"invalid_request":       http.StatusBadRequest,
	"rate_limit":            http.StatusTooManyRequests,
	"server_error":          http.StatusInternalServerError,
}

func mapClaudeCLIError(code, rawText string, apiStatus *int) error {
	msg := extractClaudeCLIProviderMessage(rawText)
	if msg == "" {
		msg = "Claude Code CLI returned an unspecified error"
	}
	if IsContextOverflow(errors.New(msg)) || IsContextOverflow(errors.New(rawText)) {
		return &HTTPStatusError{
			Prefix:     "claude-cli",
			StatusCode: http.StatusRequestEntityTooLarge,
			Body:       msg,
		}
	}
	status := 0
	if apiStatus != nil && *apiStatus > 0 {
		status = *apiStatus
	}
	if status == 0 {
		status = extractClaudeCLIStatusInText(rawText)
	}
	if status == 0 && code != "" {
		status = claudeCLIErrorStatusByCode[strings.ToLower(strings.TrimSpace(code))]
	}
	if status == 0 {
		if IsQuotaExhaustedMessage(msg) {
			status = http.StatusPaymentRequired
		} else {
			status = http.StatusBadGateway
		}
	}
	return &HTTPStatusError{
		Prefix:     "claude-cli",
		StatusCode: status,
		Body:       msg,
	}
}

// extractClaudeCLIProviderMessage unwraps embedded JSON from CLI messages such as
// `API Error: 429 {"type":"error","error":{"message":"..."}}`.
func extractClaudeCLIProviderMessage(raw string) string {
	trimmed := strings.TrimSpace(raw)
	brace := strings.IndexByte(trimmed, '{')
	if brace < 0 {
		return trimmed
	}
	var doc struct {
		Message string `json:"message"`
		Error   *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(trimmed[brace:]), &doc); err != nil {
		return trimmed
	}
	if doc.Error != nil && strings.TrimSpace(doc.Error.Message) != "" {
		return strings.TrimSpace(doc.Error.Message)
	}
	if strings.TrimSpace(doc.Message) != "" {
		return strings.TrimSpace(doc.Message)
	}
	return trimmed
}

func extractClaudeCLIStatusInText(raw string) int {
	const prefix = "API Error: "
	idx := strings.Index(raw, prefix)
	if idx < 0 {
		return 0
	}
	rest := raw[idx+len(prefix):]
	if len(rest) < 3 {
		return 0
	}
	n, err := strconv.Atoi(rest[:3])
	if err != nil || n < 100 || n > 599 {
		return 0
	}
	return n
}
