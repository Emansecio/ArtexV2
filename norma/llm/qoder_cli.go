package llm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	qoderCLIStartupTimeout       = 60 * time.Second
	qoderCLIParallelToolDebounce = 25 * time.Millisecond
	qoderCLIEventIdleTimeout     = 300 * time.Second
	qoderCLIDefaultMaxProcs      = 6
	qoderCLIMaxSystemFlagBytes   = 64 * 1024
)

var (
	qoderCLIIdleRetire   = 5 * time.Minute
	qoderCLIReapInterval = time.Minute
)

func qoderCLIMaxProcs() int {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_QODER_CLI_MAX_PROCS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return qoderCLIDefaultMaxProcs
}

type qoderACPMessageKind int

const (
	qoderMsgResponse qoderACPMessageKind = iota
	qoderMsgNotification
	qoderMsgServerRequest
	qoderMsgEOF
)

type qoderACPMessage struct {
	kind   qoderACPMessageKind
	id     uint64
	rawID  json.RawMessage
	method string
	params json.RawMessage
	result json.RawMessage
	errObj json.RawMessage
}

type qoderProcess struct {
	cmd              *exec.Cmd
	stdin            io.WriteCloser
	stdinMu          sync.Mutex
	msgCh            chan qoderACPMessage
	stopCh           chan struct{}
	done             chan struct{}
	bridge           *qoderMCPBridge
	nextID           uint64
	toolsKey         string
	systemHash       uint64
	sessionID        string
	configuredModel  string
	configuredEffort string
	configOptions    []qoderACPConfigOption
	pendingSystem    string
	activePromptID   uint64
	parked           map[string]chan qoderMCPToolOutput
	deliveredHashes  []uint64
	deliveredCount   int
	lastUsed         time.Time
	killOnce         sync.Once
}

func (p *qoderProcess) sendRaw(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	p.stdinMu.Lock()
	defer p.stdinMu.Unlock()
	if p.stdin == nil {
		return errors.New("qoder-cli stdin closed")
	}
	if _, err := p.stdin.Write(raw); err != nil {
		return fmt.Errorf("write to qoder-cli acp stdin: %w", err)
	}
	return nil
}

func (p *qoderProcess) replyServerRequest(rawID json.RawMessage, method string, params json.RawMessage) {
	if method == "session/request_permission" {
		// Deny any built-in/external tool permission request; only allow calls scoped to our `artex` MCP bridge.
		var req struct {
			ToolCall struct {
				Title    string         `json:"title"`
				RawInput map[string]any `json:"rawInput"`
			} `json:"toolCall"`
			Options []struct {
				OptionID string `json:"optionId"`
				Kind     string `json:"kind"`
			} `json:"options"`
		}
		_ = json.Unmarshal(params, &req)
		tn, _ := req.ToolCall.RawInput["toolName"].(string)
		isArtexMCP := strings.HasPrefix(tn, qoderMCPToolPrefix) || strings.HasPrefix(req.ToolCall.Title, qoderMCPToolPrefix)
		if isArtexMCP && len(req.Options) > 0 {
			optID := req.Options[0].OptionID
			for _, o := range req.Options {
				if o.Kind == "allow_once" || o.OptionID == "allow_once" {
					optID = o.OptionID
					break
				}
			}
			_ = p.sendRaw(map[string]any{
				"jsonrpc": "2.0",
				"id":      rawID,
				"result":  map[string]any{"outcome": map[string]any{"outcome": "selected", "optionId": optID}},
			})
			return
		}
		_ = p.sendRaw(map[string]any{
			"jsonrpc": "2.0",
			"id":      rawID,
			"result":  map[string]any{"outcome": map[string]any{"outcome": "cancelled"}},
		})
		return
	}
	_ = p.sendRaw(map[string]any{
		"jsonrpc": "2.0",
		"id":      rawID,
		"error":   map[string]any{"code": -32601, "message": "Method not supported by host"},
	})
}

func (p *qoderProcess) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	p.nextID++
	id := p.nextID
	if err := p.sendRaw(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	}); err != nil {
		return nil, err
	}
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case msg, ok := <-p.msgCh:
			if !ok || msg.kind == qoderMsgEOF {
				return nil, fmt.Errorf("qoder-cli acp exited before `%s` response", method)
			}
			switch msg.kind {
			case qoderMsgServerRequest:
				p.replyServerRequest(msg.rawID, msg.method, msg.params)
			case qoderMsgResponse:
				if msg.id != id {
					continue
				}
				if len(msg.errObj) > 0 && string(msg.errObj) != "null" {
					var e struct {
						Message string `json:"message"`
					}
					_ = json.Unmarshal(msg.errObj, &e)
					if e.Message == "" {
						e.Message = string(msg.errObj)
					}
					return nil, fmt.Errorf("qoder-cli acp `%s`: %s", method, e.Message)
				}
				return msg.result, nil
			}
		}
	}
}

func (p *qoderProcess) cancelActivePrompt() {
	if p.sessionID == "" || p.activePromptID == 0 {
		return
	}
	_ = p.sendRaw(map[string]any{
		"jsonrpc": "2.0",
		"method":  "session/cancel",
		"params":  map[string]any{"sessionId": p.sessionID},
	})
}

func (p *qoderProcess) Alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *qoderProcess) Kill() {
	p.killOnce.Do(func() {
		p.cancelActivePrompt()
		if p.stopCh != nil {
			close(p.stopCh)
		}
		if p.bridge != nil {
			p.bridge.Close()
		}
		for k, ch := range p.parked {
			close(ch)
			delete(p.parked, k)
		}
		p.stdinMu.Lock()
		if p.stdin != nil {
			_ = p.stdin.Close()
			p.stdin = nil
		}
		p.stdinMu.Unlock()
		if p.cmd != nil && p.cmd.Process != nil {
			_ = p.cmd.Process.Kill()
		}
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
		}
	})
}

// ---------- Process pool ----------

type qoderPoolSlot struct {
	key          string
	mu           sync.Mutex
	proc         *qoderProcess
	evicted      bool
	activeMu     sync.Mutex
	activeCancel context.CancelFunc
	shuttingDown bool
}

func (s *qoderPoolSlot) beginTurn(parent context.Context) (context.Context, func(), bool) {
	s.activeMu.Lock()
	if s.shuttingDown {
		s.activeMu.Unlock()
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	s.activeCancel = cancel
	s.activeMu.Unlock()
	return ctx, func() {
		s.activeMu.Lock()
		s.activeCancel = nil
		s.activeMu.Unlock()
		cancel()
	}, true
}

func (s *qoderPoolSlot) beginShutdown() {
	s.activeMu.Lock()
	s.shuttingDown = true
	cancel := s.activeCancel
	s.activeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type qoderPool struct {
	mu       sync.Mutex
	slots    map[string]*qoderPoolSlot
	reapOnce sync.Once
}

var (
	globalQoderPool = &qoderPool{slots: map[string]*qoderPoolSlot{}}
	qoderSessionSeq atomic.Uint64
)

func (pool *qoderPool) startReaper() {
	pool.reapOnce.Do(func() {
		go func() {
			t := time.NewTicker(qoderCLIReapInterval)
			defer t.Stop()
			for range t.C {
				pool.reapIdle()
			}
		}()
	})
}

func (pool *qoderPool) acquire(sessionKey string) *qoderPoolSlot {
	pool.startReaper()
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if s, ok := pool.slots[sessionKey]; ok {
		return s
	}
	if maxP := qoderCLIMaxProcs(); len(pool.slots) >= maxP {
		pool.evictOldestLocked(sessionKey)
	}
	s := &qoderPoolSlot{key: sessionKey}
	pool.slots[sessionKey] = s
	return s
}

func (pool *qoderPool) evictOldestLocked(excludeKey string) {
	var oldestKey string
	var oldestSlot *qoderPoolSlot
	var oldestTime time.Time
	for k, s := range pool.slots {
		if k == excludeKey {
			continue
		}
		if !s.mu.TryLock() {
			continue
		}
		if s.proc == nil {
			s.mu.Unlock()
			delete(pool.slots, k)
			return
		}
		t := s.proc.lastUsed
		s.mu.Unlock()
		if oldestSlot == nil || t.Before(oldestTime) {
			oldestKey, oldestSlot, oldestTime = k, s, t
		}
	}
	if oldestSlot != nil && oldestSlot.mu.TryLock() {
		if oldestSlot.proc != nil {
			oldestSlot.proc.Kill()
			oldestSlot.proc = nil
		}
		oldestSlot.mu.Unlock()
		delete(pool.slots, oldestKey)
	}
}

func (pool *qoderPool) reapIdle() {
	cutoff := time.Now().Add(-qoderCLIIdleRetire)
	pool.mu.Lock()
	snapshot := make([]*qoderPoolSlot, 0, len(pool.slots))
	for _, s := range pool.slots {
		snapshot = append(snapshot, s)
	}
	pool.mu.Unlock()
	for _, s := range snapshot {
		if !s.mu.TryLock() {
			continue
		}
		if s.proc != nil && s.proc.activePromptID == 0 && s.proc.lastUsed.Before(cutoff) {
			s.proc.Kill()
			s.proc = nil
			pool.mu.Lock()
			if pool.slots[s.key] == s {
				delete(pool.slots, s.key)
			}
			pool.mu.Unlock()
		}
		s.mu.Unlock()
	}
}

// ShutdownQoderCLIPool terminates all pooled `qodercli --acp` subprocesses,
// cancelling any in-flight turns promptly so callers do not block on idle timeouts.
func ShutdownQoderCLIPool() {
	globalQoderPool.mu.Lock()
	snapshot := make([]*qoderPoolSlot, 0, len(globalQoderPool.slots))
	for _, s := range globalQoderPool.slots {
		snapshot = append(snapshot, s)
	}
	globalQoderPool.slots = map[string]*qoderPoolSlot{}
	globalQoderPool.mu.Unlock()
	for _, s := range snapshot {
		s.beginShutdown()
	}
	for _, s := range snapshot {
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

type qoderCLIProvider struct {
	cfg               Config
	defaultSessionKey string
}

func newQoderCLIProvider(cfg Config) *qoderCLIProvider {
	id := qoderSessionSeq.Add(1)
	return &qoderCLIProvider{
		cfg:               cfg,
		defaultSessionKey: fmt.Sprintf("artex-qoder-%d-%d", os.Getpid(), id),
	}
}

func (p *qoderCLIProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	return accumulateStream(p.Stream(ctx, req))
}

func (p *qoderCLIProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		if err := p.cfg.limiter.Wait(ctx); err != nil {
			yield(StreamEvent{}, err)
			return
		}
		binary, err := ResolveQoderCLIBinary()
		if err != nil {
			yield(StreamEvent{}, &HTTPStatusError{
				Prefix:     "qoder-cli",
				StatusCode: http.StatusUnauthorized,
				Body:       err.Error(),
			})
			return
		}

		systemPrompt := joinSystem(req.System)
		toolsKey := agyToolsFingerprint(req.Tools)
		systemHash := agyFNV1a([]byte(systemPrompt))
		sessionKey := strings.TrimSpace(req.SessionID)
		if sessionKey == "" {
			if pk := strings.TrimSpace(req.PromptCacheKey); pk != "" {
				sessionKey = fmt.Sprintf("%s#%016x", pk, systemHash)
			} else {
				sessionKey = p.defaultSessionKey
			}
		}

		slot := globalQoderPool.acquire(sessionKey)
		slot.mu.Lock()
		defer slot.mu.Unlock()

		parentCtx := ctx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		if slot.evicted {
			yield(StreamEvent{}, context.Canceled)
			return
		}
		turnCtx, endTurn, ok := slot.beginTurn(parentCtx)
		if !ok {
			yield(StreamEvent{}, context.Canceled)
			return
		}
		defer endTurn()

		var followUpMsgs []Message
		needsRespawn := slot.proc == nil || !slot.proc.Alive() ||
			slot.proc.toolsKey != toolsKey ||
			slot.proc.systemHash != systemHash
		if !needsRespawn {
			if slot.proc.activePromptID != 0 {
				if !qoderHasParkedToolResult(slot.proc, req.Messages) {
					needsRespawn = true
				}
			} else if slot.proc.deliveredCount > 0 {
				var ok bool
				followUpMsgs, ok = agyFollowUpDelta(req.Messages, slot.proc.deliveredHashes)
				if !ok {
					needsRespawn = true
				}
			}
		}

		if needsRespawn {
			if slot.proc != nil {
				slot.proc.Kill()
				slot.proc = nil
			}
			proc, serr := spawnQoderProcess(turnCtx, binary, os.TempDir(), systemPrompt, req.Tools, toolsKey, systemHash, p.cfg.Proxy)
			if serr != nil {
				yield(StreamEvent{}, serr)
				return
			}
			slot.proc = proc
		}

		proc := slot.proc
		proc.lastUsed = time.Now()

		modelID := strings.TrimSpace(p.cfg.Model)
		if modelID == "" {
			modelID = QoderCLIDefaultModel
		}
		effort := strings.TrimSpace(req.ReasoningEffort)
		if effort == "" {
			effort = strings.TrimSpace(p.cfg.ReasoningEffort)
		}
		thinking := strings.TrimSpace(req.Thinking)
		if thinking == "" {
			thinking = strings.TrimSpace(p.cfg.ThinkingType)
		}
		if thinking == "disabled" {
			effort = ""
		}

		if proc.activePromptID == 0 {
			if cerr := configureQoderSession(turnCtx, proc, modelID, effort); cerr != nil {
				proc.Kill()
				slot.proc = nil
				yield(StreamEvent{}, cerr)
				return
			}
		}

		if proc.activePromptID != 0 {
			qoderDeliverParkedToolResults(proc, req.Messages)
			proc.deliveredCount = len(req.Messages)
			proc.deliveredHashes = agyHashMessages(req.Messages)
		} else {
			var promptText string
			if proc.deliveredCount == 0 {
				promptText = agyFormatTranscript(req.Messages)
			} else {
				promptText = agyFormatTranscript(followUpMsgs)
			}
			promptBlocks := agyBuildPromptBlocks(proc.pendingSystem, promptText)
			proc.pendingSystem = ""
			proc.nextID++
			promptID := proc.nextID
			if err := proc.sendRaw(map[string]any{
				"jsonrpc": "2.0",
				"id":      promptID,
				"method":  "session/prompt",
				"params": map[string]any{
					"sessionId": proc.sessionID,
					"prompt":    promptBlocks,
				},
			}); err != nil {
				proc.Kill()
				slot.proc = nil
				yield(StreamEvent{}, err)
				return
			}
			proc.activePromptID = promptID
			proc.deliveredCount = len(req.Messages)
			proc.deliveredHashes = agyHashMessages(req.Messages)
		}

		if aborted, err := qoderDriveTurnWithTimeout(turnCtx, proc, p.cfg.streamIdleTimeout(), yield); err != nil {
			proc.Kill()
			slot.proc = nil
			yield(StreamEvent{}, err)
		} else if aborted {
			proc.Kill()
			slot.proc = nil
		}
	}
}

func spawnQoderProcess(
	ctx context.Context,
	binary, cwd, systemPrompt string,
	tools []ToolSchema,
	toolsKey string,
	systemHash uint64,
	proxy string,
) (*qoderProcess, error) {
	bridge, err := startQoderMCPBridge(tools)
	if err != nil {
		return nil, err
	}
	args := []string{"--acp", "--tools", "", "--setting-sources", ""}
	pendingSystem := ""
	if systemPrompt != "" {
		if len(systemPrompt) <= qoderCLIMaxSystemFlagBytes {
			args = append(args, "--system-prompt", systemPrompt)
		} else {
			pendingSystem = systemPrompt
		}
	}
	cmd := exec.Command(binary, args...)
	cmd.Dir = cwd
	cmd.Env = SanitizeQoderCLIEnv(os.Environ(), proxy)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		bridge.Close()
		return nil, fmt.Errorf("qoder-cli stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		bridge.Close()
		return nil, fmt.Errorf("qoder-cli stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		bridge.Close()
		return nil, fmt.Errorf("qoder-cli stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		bridge.Close()
		return nil, fmt.Errorf("spawn qoder-cli (%s): %w", binary, err)
	}

	stderrBuf := &claudeCLITailBuf{}
	go func() { _, _ = io.Copy(stderrBuf, stderr) }()

	msgCh := make(chan qoderACPMessage, 128)
	stopCh := make(chan struct{})
	done := make(chan struct{})
	sendMsg := func(m qoderACPMessage) bool {
		select {
		case msgCh <- m:
			return true
		case <-stopCh:
			return false
		}
	}
	go func() {
		defer close(done)
		defer func() {
			sendMsg(qoderACPMessage{kind: qoderMsgEOF})
			close(msgCh)
		}()
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || !strings.HasPrefix(line, "{") {
				continue
			}
			var raw struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
				Params json.RawMessage `json:"params"`
				Result json.RawMessage `json:"result"`
				Error  json.RawMessage `json:"error"`
			}
			if json.Unmarshal([]byte(line), &raw) != nil {
				continue
			}
			hasID := len(raw.ID) > 0 && string(raw.ID) != "null"
			switch {
			case raw.Method != "" && hasID:
				if !sendMsg(qoderACPMessage{kind: qoderMsgServerRequest, rawID: raw.ID, method: raw.Method, params: raw.Params}) {
					_ = cmd.Wait()
					return
				}
			case raw.Method != "":
				if !sendMsg(qoderACPMessage{kind: qoderMsgNotification, method: raw.Method, params: raw.Params}) {
					_ = cmd.Wait()
					return
				}
			case hasID:
				var numID uint64
				_ = json.Unmarshal(raw.ID, &numID)
				if !sendMsg(qoderACPMessage{kind: qoderMsgResponse, id: numID, rawID: raw.ID, result: raw.Result, errObj: raw.Error}) {
					_ = cmd.Wait()
					return
				}
			}
		}
		_ = cmd.Wait()
	}()

	proc := &qoderProcess{
		cmd:           cmd,
		stdin:         stdin,
		msgCh:         msgCh,
		stopCh:        stopCh,
		done:          done,
		bridge:        bridge,
		toolsKey:      toolsKey,
		systemHash:    systemHash,
		pendingSystem: pendingSystem,
		parked:        map[string]chan qoderMCPToolOutput{},
		lastUsed:      time.Now(),
	}

	initCtx, cancel := context.WithTimeout(ctx, qoderCLIStartupTimeout)
	defer cancel()

	if _, err := proc.call(initCtx, "initialize", map[string]any{
		"protocolVersion":    1,
		"clientCapabilities": map[string]any{},
		"clientInfo":         map[string]any{"name": "artex", "version": "1.0"},
	}); err != nil {
		proc.Kill()
		if tail := stderrBuf.String(); tail != "" {
			return nil, fmt.Errorf("%w (%s)", err, tail)
		}
		return nil, err
	}

	var mcpServers []any
	if len(tools) > 0 {
		mcpServers = []any{bridge.ACPMCPServerConfig()}
	} else {
		mcpServers = []any{}
	}
	rawSess, err := proc.call(initCtx, "session/new", map[string]any{
		"cwd":        cwd,
		"mcpServers": mcpServers,
	})
	if err != nil {
		proc.Kill()
		if tail := stderrBuf.String(); tail != "" {
			return nil, fmt.Errorf("%w (%s)", err, tail)
		}
		return nil, err
	}
	var sess struct {
		SessionID string `json:"sessionId"`
		Models    struct {
			CurrentModelID string `json:"currentModelId"`
		} `json:"models"`
		ConfigOptions []qoderACPConfigOption `json:"configOptions"`
	}
	if err := json.Unmarshal(rawSess, &sess); err != nil || strings.TrimSpace(sess.SessionID) == "" {
		proc.Kill()
		return nil, errors.New("qoder-cli session/new returned empty sessionId")
	}
	proc.sessionID = sess.SessionID
	proc.configuredModel = strings.TrimSpace(sess.Models.CurrentModelID)
	proc.configOptions = sess.ConfigOptions

	// Built-in tools are disabled via `--tools ""`; yolo mode lets our loopback `artex`
	// MCP bridge receive `tools/call` immediately while ArtexV2 enforces its own guard/sandbox.
	if rawMode, err := proc.call(initCtx, "session/set_config_option", map[string]any{
		"sessionId": proc.sessionID,
		"configId":  "mode",
		"value":     "yolo",
	}); err != nil {
		proc.Kill()
		return nil, err
	} else {
		var modeRes struct {
			ConfigOptions []qoderACPConfigOption `json:"configOptions"`
		}
		if json.Unmarshal(rawMode, &modeRes) == nil && len(modeRes.ConfigOptions) > 0 {
			proc.configOptions = modeRes.ConfigOptions
		}
	}
	return proc, nil
}

func configureQoderSession(ctx context.Context, proc *qoderProcess, modelID, effort string) error {
	cfgCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	if modelID != "" && !strings.EqualFold(proc.configuredModel, modelID) {
		raw, err := proc.call(cfgCtx, "session/set_config_option", map[string]any{
			"sessionId": proc.sessionID,
			"configId":  "model",
			"value":     modelID,
		})
		if err != nil {
			return err
		}
		proc.configuredModel = modelID
		proc.configuredEffort = ""
		var res struct {
			ConfigOptions []qoderACPConfigOption `json:"configOptions"`
		}
		if json.Unmarshal(raw, &res) == nil && len(res.ConfigOptions) > 0 {
			proc.configOptions = res.ConfigOptions
		}
	}
	if effort != "" && !strings.EqualFold(proc.configuredEffort, effort) {
		// Only apply reasoning_effort when the selected model advertises it.
		canSet := len(proc.configOptions) == 0
		if len(proc.configOptions) > 0 {
			for _, lv := range extractQoderReasoningLevels(proc.configOptions) {
				if strings.EqualFold(lv, effort) {
					canSet = true
					break
				}
			}
		}
		if canSet {
			if _, err := proc.call(cfgCtx, "session/set_config_option", map[string]any{
				"sessionId": proc.sessionID,
				"configId":  "reasoning_effort",
				"value":     strings.ToLower(effort),
			}); err == nil {
				proc.configuredEffort = strings.ToLower(effort)
			}
		}
	}
	return nil
}

func qoderDriveTurnWithTimeout(ctx context.Context, proc *qoderProcess, idleTimeout time.Duration, yield func(StreamEvent, error) bool) (bool, error) {
	promptID := proc.activePromptID
	started := false
	var toolIndex int

	emit := func(ev StreamEvent) bool {
		if !started {
			started = true
			if !yield(StreamEvent{Type: SEMessageStart}, nil) {
				return false
			}
		}
		return yield(ev, nil)
	}

	if idleTimeout <= 0 {
		idleTimeout = qoderCLIEventIdleTimeout
	}
	idleTimer := time.NewTimer(idleTimeout)
	defer idleTimer.Stop()
	resetIdle := func() {
		if !idleTimer.Stop() {
			select {
			case <-idleTimer.C:
			default:
			}
		}
		idleTimer.Reset(idleTimeout)
	}

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	stopDebounce := func() {
		if debounceTimer != nil {
			debounceTimer.Stop()
			debounceTimer = nil
			debounceCh = nil
		}
	}
	defer stopDebounce()

	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-idleTimer.C:
			return false, fmt.Errorf("qoder-cli stream idle timeout (%s)", idleTimeout)
		case <-debounceCh:
			stopDebounce()
			if !emit(StreamEvent{Type: SEMessageDelta, StopReason: "tool_use"}) {
				return true, nil
			}
			yield(StreamEvent{Type: SEMessageStop}, nil)
			return false, nil
		case parked := <-proc.bridge.callCh:
			resetIdle()
			args := strings.TrimSpace(string(parked.Arguments))
			if args == "" {
				args = "{}"
			}
			if !emit(StreamEvent{
				Type:      SEToolUseStart,
				ToolID:    parked.CallID,
				ToolName:  parked.Name,
				ToolIndex: toolIndex,
			}) {
				return true, nil
			}
			if !emit(StreamEvent{Type: SEToolInputJSON, Text: args, ToolIndex: toolIndex}) {
				return true, nil
			}
			if !emit(StreamEvent{Type: SEToolUseStop, ToolIndex: toolIndex}) {
				return true, nil
			}
			toolIndex++
			proc.parked[parked.CallID] = parked.Reply
			if debounceTimer == nil {
				debounceTimer = time.NewTimer(qoderCLIParallelToolDebounce)
				debounceCh = debounceTimer.C
			} else {
				debounceTimer.Reset(qoderCLIParallelToolDebounce)
			}
		case msg, ok := <-proc.msgCh:
			resetIdle()
			if !ok || msg.kind == qoderMsgEOF {
				proc.activePromptID = 0
				return false, errors.New("Qoder CLI subprocess exited unexpectedly")
			}
			switch msg.kind {
			case qoderMsgServerRequest:
				proc.replyServerRequest(msg.rawID, msg.method, msg.params)
			case qoderMsgNotification:
				if msg.method != "session/update" {
					continue
				}
				kind, text := agyExtractSessionUpdate(msg.params)
				if text == "" {
					continue
				}
				switch kind {
				case "agent_thought_chunk":
					if !emit(StreamEvent{Type: SEThinkingDelta, Text: text}) {
						return true, nil
					}
				case "agent_message_chunk":
					if !emit(StreamEvent{Type: SETextDelta, Text: text}) {
						return true, nil
					}
				}
			case qoderMsgResponse:
				if msg.id != promptID {
					continue
				}
				proc.activePromptID = 0
				stopDebounce()
				for k, ch := range proc.parked {
					close(ch)
					delete(proc.parked, k)
				}
				if len(msg.errObj) > 0 && string(msg.errObj) != "null" {
					var e struct {
						Message string `json:"message"`
					}
					_ = json.Unmarshal(msg.errObj, &e)
					if e.Message == "" {
						e.Message = "Qoder CLI prompt failed"
					}
					status := http.StatusBadGateway
					low := strings.ToLower(e.Message)
					if strings.Contains(low, "not logged in") || strings.Contains(low, "unauthorized") || strings.Contains(low, "auth") {
						status = http.StatusUnauthorized
					} else if strings.Contains(low, "credit") || strings.Contains(low, "quota") {
						status = http.StatusPaymentRequired
					} else if strings.Contains(low, "rate limit") || strings.Contains(low, "429") {
						status = http.StatusTooManyRequests
					}
					return false, &HTTPStatusError{
						Prefix:     "qoder-cli",
						StatusCode: status,
						Body:       e.Message,
					}
				}
				stopReason, usage := qoderParsePromptResult(msg.result)
				if !emit(StreamEvent{Type: SEMessageDelta, StopReason: stopReason, Usage: usage}) {
					return true, nil
				}
				yield(StreamEvent{Type: SEMessageStop}, nil)
				return false, nil
			}
		}
	}
}

func qoderParsePromptResult(raw json.RawMessage) (string, Usage) {
	var res struct {
		StopReason string `json:"stopReason"`
		Usage      struct {
			InputTokens       int `json:"inputTokens"`
			OutputTokens      int `json:"outputTokens"`
			CachedReadTokens  int `json:"cachedReadTokens"`
			CachedWriteTokens int `json:"cachedWriteTokens"`
		} `json:"usage"`
		Meta struct {
			Quota struct {
				TokenCount struct {
					InputTokens              int `json:"input_tokens"`
					OutputTokens             int `json:"output_tokens"`
					CacheReadInputTokens     int `json:"cache_read_input_tokens"`
					CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
				} `json:"token_count"`
			} `json:"quota"`
		} `json:"_meta"`
	}
	_ = json.Unmarshal(raw, &res)
	stopReason := strings.TrimSpace(res.StopReason)
	if stopReason == "" {
		stopReason = "end_turn"
	}
	u := Usage{
		InputTokens:      res.Usage.InputTokens,
		OutputTokens:     res.Usage.OutputTokens,
		CacheReadTokens:  res.Usage.CachedReadTokens,
		CacheWriteTokens: res.Usage.CachedWriteTokens,
	}
	if u.InputTokens == 0 && u.OutputTokens == 0 {
		tc := res.Meta.Quota.TokenCount
		u.InputTokens = tc.InputTokens
		u.OutputTokens = tc.OutputTokens
		u.CacheReadTokens = tc.CacheReadInputTokens
		u.CacheWriteTokens = tc.CacheCreationInputTokens
	}
	return stopReason, u
}

func qoderHasParkedToolResult(proc *qoderProcess, messages []Message) bool {
	if len(proc.parked) == 0 || len(messages) == 0 {
		return false
	}
	last := messages[len(messages)-1]
	for _, b := range last.Content {
		if b.Type == BlockToolResult {
			if _, ok := proc.parked[b.ToolUseID]; ok {
				return true
			}
		}
	}
	return false
}

func qoderDeliverParkedToolResults(proc *qoderProcess, messages []Message) {
	if len(proc.parked) == 0 || len(messages) == 0 {
		return
	}
	last := messages[len(messages)-1]
	for _, b := range last.Content {
		if b.Type != BlockToolResult {
			continue
		}
		if ch, ok := proc.parked[b.ToolUseID]; ok {
			delete(proc.parked, b.ToolUseID)
			ch <- qoderMCPToolOutput{Text: claudeToolResultText(b), IsError: b.IsError}
			close(ch)
		}
	}
	for k, ch := range proc.parked {
		delete(proc.parked, k)
		ch <- qoderMCPToolOutput{Text: "tool call skipped", IsError: true}
		close(ch)
	}
}
