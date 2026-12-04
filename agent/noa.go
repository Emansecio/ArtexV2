package agent

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"sync/atomic"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noa"
	"github.com/Autumn-27/norma/noaadapter"
	actool "github.com/Autumn-27/norma/tool"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa is the "model-driven context compression" mechanism introduced in norma v0.4.0,
// exposed as an experimental platform feature toggled by the user in system settings.
// It is mutually exclusive with the built-in compaction: noaadapter.Enable is the only
// entry point, and one call attaches the context take-over (Compactor), the Compress
// tool, and three resident prompt segments; not calling Enable means off (the built-in
// compaction works as usual). The toggle is resolved per run by the noaEnabledFn each
// agent injects, so switching only affects runs started afterwards — no need to rebuild
// the agent.

// enableNoa wires noa into opts when the resolver reports enabled. archiveRoot is the
// persistent base directory for compression originals (the global workDir; all agents
// uniformly land under <workDir>/noa, not scattered across task/intent directories),
// and sessionID names the archive subdirectory under it (globally unique, so no
// conflict within the same base directory).
//
// noa is experimental: an integration failure must not interrupt real tasks. On error
// it reports via onWarn and falls back to the built-in compaction. On success it clears
// opts.Compaction, avoiding agentcore's "two context managers set at once" warning.
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	// noa sizes its thresholds to the window this agent is configured for, read
	// before Compaction is cleared below; without it noa assumes its own default.
	window := defaultWindowK * 1000
	if opts.Compaction != nil && opts.Compaction.ContextWindow > 0 {
		window = opts.Compaction.ContextWindow
	}
	var onCompact func(string)
	if opts.Compaction != nil {
		onCompact = opts.Compaction.OnCompact
	}
	if err := noaEnable(opts, noaadapter.Options{
		ArchiveBaseDir:    filepath.Join(archiveRoot, "noa"),
		SessionID:         sessionID,
		OnWarn:            onWarn,
		ModelContextLimit: window,
	}); err != nil {
		if onWarn != nil {
			onWarn("failed to enable noa compression, falling back to built-in compaction: " + err.Error())
		}
		return
	}
	if opts.Compactor != nil {
		base := &noaCompactor{Compactor: opts.Compactor, onCompact: onCompact}
		if cv, ok := opts.Compactor.(harness.ContextView); ok {
			opts.Compactor = &noaContextViewCompactor{noaCompactor: base, view: cv}
		} else {
			opts.Compactor = base
		}
	}
	if onCompact != nil {
		for i := len(opts.Tools) - 1; i >= 0; i-- {
			if opts.Tools[i] != nil && opts.Tools[i].Name() == noa.CompressToolName {
				opts.Tools[i] = &noaCompressResetTool{CoreTool: opts.Tools[i], onCompact: onCompact}
				break
			}
		}
	}
	// Compactor overrides Compaction, but agentcore warns on every run when both are
	// set; clear it explicitly.
	opts.Compaction = nil
	// noa can only trim what it may drop; a request whose protected part alone
	// exceeds the window is refused here instead of by the provider.
	opts.Provider = &noaBudgetProvider{Provider: opts.Provider, window: window}
}

type noaCompactor struct {
	harness.Compactor
	onCompact          func(string)
	compressibleTurns  atomic.Bool
}

func (c *noaCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	c.compressibleTurns.Store(len(msgs) > 2)
	return c.Compactor.Pre(ctx, msgs, lastInputTokens)
}

func (c *noaCompactor) IsOverflow(err error) bool {
	if c.Compactor.IsOverflow(err) {
		return true
	}
	// When noaBudgetProvider refuses a multi-turn history whose older turns can
	// still be trimmed, surface it as overflow so harness invokes NOA's Reactive
	// emergency valve once before giving up. Single-turn irreducible requests
	// keep returning false so ReasonModelError wrapping ErrNoaBudget is preserved.
	return errors.Is(err, ErrNoaBudget) && c.compressibleTurns.Load()
}

func (c *noaCompactor) Reactive(ctx context.Context, msgs []llm.Message) ([]llm.Message, bool) {
	out, ok := c.Compactor.Reactive(ctx, msgs)
	if ok && c.onCompact != nil {
		c.onCompact("noa_reactive")
	}
	return out, ok
}

type noaContextViewCompactor struct {
	*noaCompactor
	view harness.ContextView
}

func (c *noaContextViewCompactor) View(ctx context.Context, msgs []llm.Message) []llm.Message {
	return c.view.View(ctx, msgs)
}

type noaCompressResetTool struct {
	actool.CoreTool
	onCompact func(string)
}

func (t *noaCompressResetTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := t.CoreTool.Call(ctx, input, tc)
	if err == nil && !res.IsError && t.onCompact != nil {
		t.onCompact("noa_compress")
	}
	return res, err
}

func (t *noaCompressResetTool) AcceptsRawInput() bool {
	if r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

// noaEnable is noaadapter.Enable; tests replace it to observe the options.
var noaEnable = noaadapter.Enable
