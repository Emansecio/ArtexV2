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

func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// enableNoa wires experimental NOA context compression into opts, falling back to built-in compaction on error.
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	window := defaultWindowK * 1000
	var onCompact func(string)
	if opts.Compaction != nil {
		if opts.Compaction.ContextWindow > 0 {
			window = opts.Compaction.ContextWindow
		}
		onCompact = opts.Compaction.OnCompact
	}
	if err := noaEnable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"), SessionID: sessionID, OnWarn: onWarn, ModelContextLimit: window,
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
	opts.Compaction = nil
	opts.Provider = &noaBudgetProvider{Provider: opts.Provider, window: window}
}

type noaCompactor struct {
	harness.Compactor
	onCompact         func(string)
	compressibleTurns atomic.Bool
}

func (c *noaCompactor) Pre(ctx context.Context, msgs []llm.Message, lastInputTokens int) []llm.Message {
	c.compressibleTurns.Store(len(msgs) > 2)
	return c.Compactor.Pre(ctx, msgs, lastInputTokens)
}

func (c *noaCompactor) IsOverflow(err error) bool {
	return c.Compactor.IsOverflow(err) || (errors.Is(err, ErrNoaBudget) && c.compressibleTurns.Load())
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
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

var noaEnable = noaadapter.Enable
