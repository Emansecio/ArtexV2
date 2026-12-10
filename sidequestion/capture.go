// Package sidequestion captures immutable main-agent checkpoints. It never owns
// an agent session or a tool executor.
package sidequestion

import (
	"bytes"
	"context"
	"fmt"
	"iter"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

type Parent struct {
	ConversationID int64  `json:"conversation_id,omitempty"`
	TaskID         int64  `json:"task_id,omitempty"`
	ExplorationID  int64  `json:"exploration_id,omitempty"`
	IntentID       int64  `json:"intent_id,omitempty"`
	Role           string `json:"role,omitempty"`
}

func (p Parent) Key() string {
	if p.ConversationID > 0 {
		return fmt.Sprintf("conv-%d", p.ConversationID)
	}
	if p.IntentID > 0 {
		return fmt.Sprintf("task-%d-exp-%d-worker-i%d", p.TaskID, p.ExplorationID, p.IntentID)
	}
	if p.Role == "planner" {
		return fmt.Sprintf("task-%d-exp-%d-planner", p.TaskID, p.ExplorationID)
	}
	return fmt.Sprintf("task-%d-exp-%d-main", p.TaskID, p.ExplorationID)
}

// Model contains only configuration identity, never credentials or proxy URLs.
type Model struct {
	ProfileID    int64  `json:"profile_id"`
	Name         string `json:"name"`
	Format       string `json:"format"`
	Model        string `json:"model"`
	Identity     string `json:"identity"`
	Streaming    bool   `json:"streaming"`
	WindowTokens int    `json:"window_tokens"`
}

type Snapshot struct {
	Parent     Parent                `json:"parent"`
	RunID      int64                 `json:"run_id"`
	Version    int64                 `json:"version"`
	CapturedAt time.Time             `json:"captured_at"`
	Model      Model                 `json:"model"`
	Request    llm.CompletionRequest `json:"request"`
}

// CloneRequest performs a structural deep copy of req without JSON marshaling.
// System, Tools (including nested InputSchema maps), Stop and Messages are
// isolated from caller mutations.
func CloneRequest(req llm.CompletionRequest) (llm.CompletionRequest, error) {
	out := req
	out.System = slices.Clone(req.System)
	out.Stop = slices.Clone(req.Stop)
	if req.Temperature != nil {
		t := *req.Temperature
		out.Temperature = &t
	}
	if req.Tools != nil {
		out.Tools = make([]llm.ToolSchema, len(req.Tools))
		for i, ts := range req.Tools {
			ts.InputSchema = cloneMap(ts.InputSchema)
			out.Tools[i] = ts
		}
	}
	if req.Messages != nil {
		out.Messages = make([]llm.Message, len(req.Messages))
		for i, m := range req.Messages {
			out.Messages[i] = llm.Message{
				Role:    m.Role,
				Content: cloneBlocks(m.Content),
			}
		}
	}
	return out, nil
}

func cloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneAny(v)
	}
	return dst
}

func cloneAny(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		if x == nil {
			return nil
		}
		cp := make([]any, len(x))
		for i, elem := range x {
			cp[i] = cloneAny(elem)
		}
		return cp
	case []string:
		return slices.Clone(x)
	default:
		return v
	}
}

func cloneBlocks(blocks []llm.ContentBlock) []llm.ContentBlock {
	if blocks == nil {
		return nil
	}
	out := make([]llm.ContentBlock, len(blocks))
	for i, b := range blocks {
		b.Input = bytes.Clone(b.Input)
		b.Content = cloneBlocks(b.Content)
		out[i] = b
	}
	return out
}

type Publisher func(Snapshot)
type publisherKey struct{}
type captureKey struct{}
type attemptKey struct{}

func WithPublisher(ctx context.Context, publish Publisher) context.Context {
	return context.WithValue(ctx, publisherKey{}, publish)
}

type Capture struct {
	mu           sync.Mutex
	parent       Parent
	runID        int64
	version      int64
	publish      Publisher
	requireTools bool
	last         *Snapshot
}

// WithContextCapture attaches a Capture directly to ctx so runs that do not
// wrap harness.QueryDeps (such as planner rounds) still capture checkpoints
// when executing through a bound provider. When requireTools is true, tool-less
// auxiliary completions (such as compaction summaries) are ignored so they
// cannot clobber the main checkpoint.
func WithContextCapture(ctx context.Context, parent Parent, requireTools bool) context.Context {
	publish, _ := ctx.Value(publisherKey{}).(Publisher)
	if publish == nil {
		return ctx
	}
	c := &Capture{parent: parent, runID: time.Now().UnixNano(), publish: publish, requireTools: requireTools}
	ctx = context.WithValue(ctx, attemptKey{}, c)
	return context.WithValue(ctx, captureKey{}, c)
}

// Attach uses QueryDeps rather than a global provider hook so compaction and
// other auxiliary completions cannot replace the main conversation checkpoint.
func Attach(ctx context.Context, parent Parent, deps harness.QueryDeps, provider llm.Provider) (context.Context, harness.QueryDeps) {
	publish, _ := ctx.Value(publisherKey{}).(Publisher)
	if publish == nil {
		return ctx, deps
	}
	c := &Capture{parent: parent, runID: time.Now().UnixNano(), publish: publish}
	stream, complete := deps.CallModel, deps.CallModelSync
	if stream == nil {
		stream = provider.Stream
	}
	if complete == nil {
		complete = provider.Complete
	}
	deps.CallModel = func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		return stream(context.WithValue(ctx, attemptKey{}, c), req)
	}
	deps.CallModelSync = func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return complete(context.WithValue(ctx, attemptKey{}, c), req)
	}
	return context.WithValue(ctx, captureKey{}, c), deps
}

func (c *Capture) save(req llm.CompletionRequest, model Model) {
	copy, err := CloneRequest(req)
	if err != nil {
		return
	} // Observability must not break the main run.
	c.mu.Lock()
	c.version++
	s := Snapshot{Parent: c.parent, RunID: c.runID, Version: c.version, CapturedAt: time.Now().UTC(), Model: model, Request: copy}
	c.last = &s
	c.mu.Unlock()
	c.publish(s)
}

// Finish adds tool results that landed after the final model request. Norma's
// first API message is its host reminder, absent from Terminal.Messages.
func Finish(ctx context.Context, messages []llm.Message) {
	c, _ := ctx.Value(captureKey{}).(*Capture)
	if c == nil {
		return
	}
	c.mu.Lock()
	s := c.last
	c.mu.Unlock()
	if s == nil {
		return
	}
	req := s.Request
	sent := len(req.Messages)
	if len(req.Messages) > 0 && strings.HasPrefix(req.Messages[0].Text(), "<system-reminder>") {
		sent-- // the reminder is a host prefix, absent from Terminal.Messages
	}
	// Append only post-response tool results, keeping the sent (possibly
	// ContextView-projected) prefix: rewriting it with the raw expanded history
	// would bust prompt caches and re-inflate compressed content. When nothing
	// new landed, the stored snapshot is already exact.
	api := llm.MessagesForAPI(messages)
	if len(api) > sent {
		req.Messages = append(append([]llm.Message(nil), req.Messages...), api[sent:]...)
	}
	c.save(req, s.Model)
}

type boundProvider struct {
	inner llm.Provider
	model Model
}

// Bind belongs immediately around a concrete provider, inside any routing pool.
func Bind(inner llm.Provider, model Model) llm.Provider { return &boundProvider{inner, model} }

func (p *boundProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		c, _ := ctx.Value(attemptKey{}).(*Capture)
		if c != nil && c.requireTools && len(req.Tools) == 0 {
			c = nil
		}
		if c == nil {
			for ev, err := range p.inner.Stream(ctx, req) {
				if !yield(ev, err) {
					return
				}
			}
			return
		}
		c.save(req, p.model)
		acc := llm.NewAccumulator()
		failed := false
		complete := false
		for ev, err := range p.inner.Stream(ctx, req) {
			if err != nil {
				failed = true
			} else {
				acc.Add(ev)
				if ev.Type == llm.SEMessageStop {
					complete = true
				}
			}
			if !yield(ev, err) {
				return
			}
		}
		if !failed && complete && ctx.Err() == nil {
			msg := acc.Message()
			req.Messages = llm.MessagesForAPI(append(append([]llm.Message{}, req.Messages...), msg))
			c.save(req, p.model)
		}
	}
}

func (p *boundProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	c, _ := ctx.Value(attemptKey{}).(*Capture)
	if c != nil && c.requireTools && len(req.Tools) == 0 {
		c = nil
	}
	if c != nil {
		c.save(req, p.model)
	}
	msg, stop, usage, err := p.inner.Complete(ctx, req)
	if c != nil && err == nil && ctx.Err() == nil {
		req.Messages = llm.MessagesForAPI(append(append([]llm.Message{}, req.Messages...), msg))
		c.save(req, p.model)
	}
	return msg, stop, usage, err
}
