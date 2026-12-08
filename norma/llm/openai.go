package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strings"
)

type openaiProvider struct{ cfg Config }

type oaMessage struct {
	Role             string       `json:"role"`
	Content          string       `json:"content,omitempty"`
	ReasoningContent string       `json:"reasoning_content,omitempty"`
	ToolCalls        []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string       `json:"tool_call_id,omitempty"`
}

type oaToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Index    int    `json:"index,omitempty"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
	// ExtraContent carries vendor extensions Gemini attaches to a tool_calls
	// entry when reached through its OpenAI-compatible endpoint. Every other
	// OpenAI-compatible gateway simply omits this field on the way in and never
	// reads it on the way out, so round-tripping it is a no-op for them. See
	// ContentBlock.ThoughtSignature.
	ExtraContent *oaExtraContent `json:"extra_content,omitempty"`
}

// oaExtraContent is Gemini's vendor-extension wrapper on a tool_calls entry.
type oaExtraContent struct {
	Google *oaGoogleExtra `json:"google,omitempty"`
}

type oaGoogleExtra struct {
	// ThoughtSignature must be echoed back verbatim on the same tool call when
	// the turn is replayed in multi-turn history, or a Gemini thinking model
	// rejects the request with "Function call is missing a thought_signature
	// in functionCall parts." See
	// https://ai.google.dev/gemini-api/docs/thinking#signatures.
	ThoughtSignature string `json:"thought_signature,omitempty"`
}

type oaTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Parameters  map[string]any `json:"parameters"`
	} `json:"function"`
	CacheControl map[string]any `json:"cache_control,omitempty"`
}

type oaThinking struct {
	Type string `json:"type"`
}

type oaReq struct {
	Model    string   `json:"model"`
	Messages any      `json:"messages"`
	Tools    []oaTool `json:"tools,omitempty"`
	// MaxTokens and MaxCompletionTokens are mutually exclusive: buildBody fills
	// exactly one of them per Config.MaxTokensField, and omitempty drops the
	// other. Sending both would make OpenAI reject the request.
	MaxTokens            int           `json:"max_tokens,omitempty"`
	MaxCompletionTokens  int           `json:"max_completion_tokens,omitempty"`
	Temperature          *float64      `json:"temperature,omitempty"`
	Stop                 []string      `json:"stop,omitempty"`
	Thinking             *oaThinking   `json:"thinking,omitempty"`
	ReasoningEffort      string        `json:"reasoning_effort,omitempty"`
	Stream               bool          `json:"stream"`
	StreamOptions        *oaStreamOpts `json:"stream_options,omitempty"`
	PromptCacheKey       string        `json:"prompt_cache_key,omitempty"`
	PromptCacheRetention string        `json:"prompt_cache_retention,omitempty"`
}

type oaContentPart struct {
	Type         string         `json:"type"`
	Text         string         `json:"text"`
	CacheControl map[string]any `json:"cache_control,omitempty"`
}

type oaWireMessage struct {
	Role             string       `json:"role"`
	Content          any          `json:"content,omitempty"`
	ReasoningContent string       `json:"reasoning_content,omitempty"`
	ToolCalls        []oaToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string       `json:"tool_call_id,omitempty"`
}

type oaStreamOpts struct {
	IncludeUsage bool `json:"include_usage"`
}

// toOpenAIMessages flattens the unified model into OpenAI's role-based format:
// assistant tool_use → tool_calls; user-embedded tool_result → standalone
// role:tool messages; system prompt → leading system message (FR-03.6).
func toOpenAIMessages(system string, msgs []Message) []oaMessage {
	out := make([]oaMessage, 0, len(msgs)+1)
	if system != "" {
		out = append(out, oaMessage{Role: "system", Content: system})
	}
	for _, m := range msgs {
		switch m.Role {
		case RoleAssistant:
			om := oaMessage{Role: "assistant"}
			var text strings.Builder
			var reasoning strings.Builder
			for _, b := range m.Content {
				switch b.Type {
				case BlockText:
					text.WriteString(b.Text)
				case BlockThinking:
					// DeepSeek-style thinking mode requires the previous turn's
					// reasoning_content to be passed back verbatim; dropping it
					// makes the API reject the request with a 400. Thinking text
					// lives in b.Thinking (not b.Text) — see ContentBlock.
					reasoning.WriteString(b.Thinking)
				case BlockToolUse:
					tc := oaToolCall{ID: b.ID, Type: "function"}
					tc.Function.Name = b.Name
					tc.Function.Arguments = string(b.Input)
					if tc.Function.Arguments == "" {
						tc.Function.Arguments = "{}"
					}
					// Replay Gemini's thought_signature verbatim, or a thinking
					// model 400s on this tool call when the turn is replayed.
					// Unconditional on purpose, including against non-Google
					// gateways — see ContentBlock.ThoughtSignature for why
					// sniffing the base URL would be the worse failure.
					if b.ThoughtSignature != "" {
						tc.ExtraContent = &oaExtraContent{Google: &oaGoogleExtra{ThoughtSignature: b.ThoughtSignature}}
					}
					om.ToolCalls = append(om.ToolCalls, tc)
				}
			}
			om.Content = text.String()
			if s := reasoning.String(); s != "" {
				om.ReasoningContent = s
			}
			// OpenAI requires every assistant message to carry content or
			// tool_calls; Content's omitempty would otherwise serialize a
			// content-less turn to a bare {"role":"assistant"} and the API 400s
			// with "content or tool_calls must be set". Rather than drop such a
			// turn, keep it with a minimal placeholder: a thinking-only turn must
			// stay so its reasoning_content is passed back (DeepSeek-style
			// thinking mode requires it), and keeping the assistant turn also
			// preserves user/assistant alternation for gateways that enforce it
			// (dropping it would leave two adjacent user messages).
			if om.Content == "" && len(om.ToolCalls) == 0 {
				om.Content = "…"
			}
			out = append(out, om)
		case RoleUser:
			var text strings.Builder
			var toolMsgs []oaMessage
			for _, b := range m.Content {
				switch b.Type {
				case BlockText:
					text.WriteString(b.Text)
				case BlockToolResult:
					c := flattenText(b.Content)
					if c == "" {
						c = "(no output)"
					}
					toolMsgs = append(toolMsgs, oaMessage{Role: "tool", ToolCallID: b.ToolUseID, Content: c})
				}
			}
			out = append(out, toolMsgs...)
			if s := text.String(); s != "" {
				out = append(out, oaMessage{Role: "user", Content: s})
			}
		}
	}
	return out
}

// reasoningElidedPlaceholder stands in for a thinking turn's reasoning_content
// when it was lost upstream (context compaction) yet the turn still replays
// tool_calls. Sending a minimal non-empty value keeps the request valid for
// providers that only require the field to be present; the real content is
// preserved by the compaction layer, so this path is a last resort.
const reasoningElidedPlaceholder = "(reasoning elided by context compaction)"

// sanitizeOpenAIMessages enforces, at the provider boundary, the two structural
// invariants OpenAI-compatible endpoints validate — regardless of what produced
// req.Messages (noa compaction, the built-in compactor, or a host that assembled
// them directly):
//
//   - Every assistant tool_call is answered by a following role:tool message,
//     and every role:tool answers a tool_call still present. A half-pair in
//     either direction is a 400 ("tool_calls must be followed by tool messages"
//     / an unexpected tool message).
//   - In thinking mode, an assistant message replaying tool_calls carries
//     reasoning_content. If a gap slips through despite the upstream repair, a
//     minimal placeholder is sent rather than letting a strict provider reject
//     the bare tool_calls turn.
//
// It is a defensive backstop, not the primary repair: the fixes that keep the
// real content whole upstream should mean the placeholder path never runs. The
// input slice is mutated in place and also returned.
func sanitizeOpenAIMessages(msgs []oaMessage, thinking bool) []oaMessage {
	// Which tool_call ids actually have a role:tool response.
	responded := map[string]bool{}
	for _, m := range msgs {
		if m.Role == "tool" && m.ToolCallID != "" {
			responded[m.ToolCallID] = true
		}
	}
	// Pass 1: drop unanswered tool_calls from each assistant message.
	for i := range msgs {
		if msgs[i].Role != "assistant" || len(msgs[i].ToolCalls) == 0 {
			continue
		}
		kept := make([]oaToolCall, 0, len(msgs[i].ToolCalls))
		for _, tc := range msgs[i].ToolCalls {
			if responded[tc.ID] {
				kept = append(kept, tc)
			}
		}
		msgs[i].ToolCalls = kept
		if thinking && len(kept) > 0 && msgs[i].ReasoningContent == "" {
			msgs[i].ReasoningContent = reasoningElidedPlaceholder
		}
		// An assistant message must carry content or tool_calls; a turn emptied by
		// the drop above would serialize to a bare {"role":"assistant"} and 400.
		if msgs[i].Content == "" && len(msgs[i].ToolCalls) == 0 {
			msgs[i].Content = "…"
		}
	}
	// Pass 2: drop role:tool messages whose call no longer survives.
	surviving := map[string]bool{}
	for _, m := range msgs {
		if m.Role == "assistant" {
			for _, tc := range m.ToolCalls {
				surviving[tc.ID] = true
			}
		}
	}
	out := make([]oaMessage, 0, len(msgs))
	for _, m := range msgs {
		if m.Role == "tool" && m.ToolCallID != "" && !surviving[m.ToolCallID] {
			continue
		}
		out = append(out, m)
	}
	return out
}

func flattenText(blocks []ContentBlock) string {
	var s strings.Builder
	for _, b := range blocks {
		if b.Type == BlockText {
			s.WriteString(b.Text)
		}
	}
	return s.String()
}

func (p *openaiProvider) buildBody(req CompletionRequest, stream bool) ([]byte, error) {
	// A non-empty per-request override (req.Thinking) wins over Config.ThinkingType.
	thinkingType := p.cfg.ThinkingType
	if req.Thinking != "" {
		thinkingType = req.Thinking
	}
	effort := p.cfg.ReasoningEffort
	reasoningActive := (p.cfg.ReasoningEffort != "" && p.cfg.ReasoningEffort != "none") ||
		(thinkingType != "" && thinkingType != "disabled")
	if req.ReasoningEffort != "" && reasoningActive {
		effort = req.ReasoningEffort
	}
	if thinkingType == "disabled" {
		effort = ""
	}
	// The request is in thinking mode when either a thinking type is set (a
	// `thinking` body field goes out) or a reasoning effort is configured — the
	// same providers that then demand reasoning_content be echoed back.
	thinking := (thinkingType != "" && thinkingType != "disabled") || (effort != "" && effort != "none")

	msgs := toOpenAIMessages(joinSystem(req.System), req.Messages)
	msgs = sanitizeOpenAIMessages(msgs, thinking)
	useCache := p.cfg.promptCacheEnabled()
	if p.cfg.StripOldReasoning && !(p.cfg.PreserveCachedReasoning && useCache && req.PromptCacheKey != "") {
		stripOldOAReasoning(msgs, thinking, useCache || p.cfg.OpenAICacheControl)
	}
	var wireMsgs any = msgs
	var sysParts []oaContentPart
	var ccStable, ccTail map[string]any
	if useCache && p.cfg.OpenAICacheControl {
		ccStable, ccTail = resolveAnthropicCacheControls(p.cfg.PromptCacheTTL, req.PromptCacheTTL, req.PromptCacheTailTTL)
		// Honor DynamicBoundary like the Anthropic path: the static system
		// prefix gets its own cached part so per-run dynamic tail content does
		// not poison the cross-worker shared prefix.
		if b := req.DynamicBoundary; b > 0 && b < len(req.System) {
			if static := joinSystem(req.System[:b]); static != "" {
				sysParts = append(sysParts, oaContentPart{Type: "text", Text: static, CacheControl: ccStable})
			}
			if dyn := joinSystem(req.System[b:]); dyn != "" {
				sysParts = append(sysParts, oaContentPart{Type: "text", Text: dyn})
			}
		}
		wireMsgs = toOAWireMessages(msgs, ccStable, ccTail, sysParts)
	}

	body := oaReq{
		Model:       p.cfg.Model,
		Messages:    wireMsgs,
		Temperature: req.Temperature,
		Stop:        req.Stop,
		Stream:      stream,
	}
	if useCache {
		body.PromptCacheKey = req.PromptCacheKey
		body.PromptCacheRetention = p.cfg.PromptCacheRetention
	}
	// The output cap goes into exactly one key. Reasoning models accept only
	// "max_completion_tokens"; everything else still takes "max_tokens", which
	// stays the default so existing configs are untouched.
	if p.cfg.MaxTokensField == MaxTokensFieldCompletion {
		body.MaxCompletionTokens = req.MaxTokens
	} else {
		body.MaxTokens = req.MaxTokens
	}
	// stream_options.include_usage is a streaming-only field; some gateways reject
	// it on a non-streaming request, so send it only when streaming.
	if stream {
		body.StreamOptions = &oaStreamOpts{IncludeUsage: true}
	}
	if thinkingType != "" {
		body.Thinking = &oaThinking{Type: thinkingType}
	}
	body.ReasoningEffort = effort // omitempty drops it when unset
	for _, t := range req.Tools {
		var ot oaTool
		ot.Type = "function"
		ot.Function.Name = t.Name
		ot.Function.Description = t.Description
		ot.Function.Parameters = t.InputSchema
		body.Tools = append(body.Tools, ot)
	}
	// Cache the tool-schema block too (multi-KB, shared across sibling runs) —
	// same breakpoint placement as the Anthropic path's last tool.
	if ccStable != nil && len(body.Tools) > 0 {
		body.Tools[len(body.Tools)-1].CacheControl = ccStable
	}
	return json.Marshal(body)
}

// stripOldOAReasoning elides reasoning_content only on assistant turns before
// the last user message — i.e. from completed user turns. Inside an active
// tool-call loop (the assistant/tool alternation after lastUser) the history
// stays append-only, so automatic prefix caches (DeepSeek/OpenAI/vLLM) and
// explicit cache_control breakpoints keep hitting across turns.
func stripOldOAReasoning(msgs []oaMessage, thinking, preserveToolLoop bool) {
	cutoff := -1
	for i, m := range msgs {
		if m.Role == "user" {
			cutoff = i
		} else if !preserveToolLoop && m.Role == "assistant" {
			cutoff = i
		}
	}
	if cutoff <= 0 {
		return
	}
	for i := 0; i < cutoff; i++ {
		if msgs[i].Role == "assistant" && msgs[i].ReasoningContent != "" {
			if thinking && len(msgs[i].ToolCalls) > 0 {
				msgs[i].ReasoningContent = reasoningElidedPlaceholder
			} else {
				msgs[i].ReasoningContent = ""
			}
		}
	}
}

// toOAWireMessages renders the wire messages with cache_control breakpoints:
// on the system message (sysParts, when DynamicBoundary split it into
// static+dynamic parts, or ccStable on the whole system message) and up to two
// sliding breakpoints on the latest and penultimate user/tool content blocks
// (ccTail).
func toOAWireMessages(msgs []oaMessage, ccStable, ccTail map[string]any, sysParts []oaContentPart) []oaWireMessage {
	lastCacheIdx := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		if (msgs[i].Role == "user" || msgs[i].Role == "tool") && msgs[i].Content != "" {
			lastCacheIdx = i
			break
		}
	}
	prevCacheIdx := -1
	if lastCacheIdx >= 2 {
		for i := lastCacheIdx - 2; i >= 0; i-- {
			if (msgs[i].Role == "user" || msgs[i].Role == "tool") && msgs[i].Content != "" {
				prevCacheIdx = i
				break
			}
		}
	}
	out := make([]oaWireMessage, len(msgs))
	for i, m := range msgs {
		var content any
		switch {
		case i == 0 && m.Role == "system" && len(sysParts) > 0:
			content = sysParts
		case m.Content != "" && m.Role == "system" && ccStable != nil:
			content = []oaContentPart{{Type: "text", Text: m.Content, CacheControl: ccStable}}
		case m.Content != "" && (i == lastCacheIdx || i == prevCacheIdx) && ccTail != nil:
			content = []oaContentPart{{Type: "text", Text: m.Content, CacheControl: ccTail}}
		case m.Content != "":
			content = m.Content
		}
		out[i] = oaWireMessage{
			Role:             m.Role,
			Content:          content,
			ReasoningContent: m.ReasoningContent,
			ToolCalls:        m.ToolCalls,
			ToolCallID:       m.ToolCallID,
		}
	}
	return out
}

// emptyResponseRetries is the DEFAULT bound on how many times a completed-but-
// empty response is re-requested before it is surfaced as-is (override per
// Config with EmptyResponseRetries). Kept low and separate from the
// network-level retries() knob: an empty-response retry re-sends the whole
// prompt (expensive on large contexts), and the failure is effectively binary —
// a transient parser/sampling glitch clears on the next attempt, a deterministic
// stall never does — so a third+ attempt mostly burns tokens.
const emptyResponseRetries = 2

// isEmptyResponseRetryable reports whether a completed response that produced no
// content blocks should be retried. Only a normal stop qualifies: a max_tokens
// truncation is the harness's to escalate (retrying would fight that), and any
// stop that actually carried content never reaches this check.
func isEmptyResponseRetryable(stopReason string) bool {
	return stopReason == "end_turn" || stopReason == ""
}

func (p *openaiProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		body, err := p.buildBody(req, true)
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		for attempt := 0; ; attempt++ {
			resp, err := doStream(ctx, p.cfg, p.cfg.BaseURL+"/chat/completions", body, func(r *http.Request) {
				r.Header.Set("content-type", "application/json")
				r.Header.Set("authorization", "Bearer "+p.cfg.APIKey)
				r.Header.Set("accept", "text/event-stream")
				r.Header.Set("accept-encoding", "identity")
			}, "openai")
			if err != nil {
				yield(StreamEvent{}, err)
				return
			}

			// Consume one attempt's stream. State is fresh per attempt (a retry
			// re-reads from a new response). emitted tracks whether any content
			// event was yielded — a retry only happens when nothing was, so the
			// consumer never sees duplicated content across attempts.
			scan := newSSEScannerWithIdleTimeout(resp.Body, p.cfg.streamIdleTimeout())
			toolState := newOpenAIToolStreamState()
			stopped := map[int]bool{}
			var startedOrder []int
			var stopReason string
			var usage Usage
			emitted := false
			sawDone := false
			consumerStopped := false
			var streamErr error
			emitToolStops := func() bool {
				for _, idx := range startedOrder {
					if stopped[idx] {
						continue
					}
					stopped[idx] = true
					emitted = true
					if !yield(StreamEvent{Type: SEToolUseStop, ToolIndex: idx}, nil) {
						consumerStopped = true
						return false
					}
				}
				return true
			}
			for {
				_, data, serr := scan.nextBytes()
				if serr == io.EOF {
					break
				}
				if serr != nil {
					streamErr = serr
					break
				}
				data = bytes.TrimSpace(data)
				if len(data) == 0 {
					continue
				}
				if bytes.Equal(data, []byte("[DONE]")) {
					sawDone = true
					break
				}
				evs, sr, u, ok, ferr := parseOpenAIFrameBytes(data, toolState)
				if ferr != nil {
					streamErr = ferr
					break
				}
				if sr != "" {
					stopReason = sr
				}
				if ok {
					usage = u
				}
				for _, ev := range evs {
					if ev.Type == SEToolUseStart {
						startedOrder = append(startedOrder, ev.ToolIndex)
					}
					emitted = true
					if !yield(ev, nil) {
						consumerStopped = true
						break
					}
				}
				if consumerStopped {
					break
				}
				if sr != "" && !emitToolStops() {
					break
				}
			}
			scan.Close()
			resp.Body.Close()

			if consumerStopped {
				return
			}
			if streamErr != nil {
				yield(StreamEvent{}, streamErr)
				return
			}
			// Stream hit clean EOF before [DONE] and without any finish_reason:
			// surface ErrUnexpectedEOF instead of fabricating a clean completion.
			if !sawDone && stopReason == "" {
				yield(StreamEvent{}, fmt.Errorf("openai: stream ended unexpectedly before [DONE]: %w", io.ErrUnexpectedEOF))
				return
			}
			// Empty completion: re-request a few times before surfacing it. Safe
			// to retry because nothing was yielded downstream this attempt.
			if !emitted && isEmptyResponseRetryable(stopReason) && attempt < p.cfg.emptyRetries() {
				if !backoffSleep(ctx, p.cfg.emptyRetryDelay(attempt)) {
					yield(StreamEvent{}, ctx.Err())
					return
				}
				continue
			}
			if !emitToolStops() {
				return
			}
			if !yield(StreamEvent{Type: SEMessageDelta, StopReason: stopReason, Usage: usage}, nil) {
				return
			}
			yield(StreamEvent{Type: SEMessageStop}, nil)
			return
		}
	}
}

// Complete performs a real non-streaming completion: it sends stream:false and
// parses the single JSON response body into a full assistant Message. It returns
// the assembled message, the normalized stop reason, and token usage. A 200
// response whose body is an error object (some gateways do this instead of a 4xx)
// is surfaced as an error rather than an empty completion.
func (p *openaiProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	body, err := p.buildBody(req, false)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	for attempt := 0; ; attempt++ {
		resp, err := doStream(ctx, p.cfg, p.cfg.BaseURL+"/chat/completions", body, func(r *http.Request) {
			r.Header.Set("content-type", "application/json")
			r.Header.Set("authorization", "Bearer "+p.cfg.APIKey)
			r.Header.Set("accept", "application/json")
		}, "openai")
		if err != nil {
			return Message{}, "", Usage{}, err
		}
		raw, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			return Message{}, "", Usage{}, rerr
		}
		msg, stop, usage, perr := parseOpenAIResponse(raw)
		if perr != nil {
			return Message{}, "", Usage{}, perr
		}
		// Empty completion (no content blocks): re-request a few times before
		// returning it, mirroring the streaming path.
		if len(msg.Content) == 0 && isEmptyResponseRetryable(stop) && attempt < p.cfg.emptyRetries() {
			if !backoffSleep(ctx, p.cfg.emptyRetryDelay(attempt)) {
				return Message{}, "", Usage{}, ctx.Err()
			}
			continue
		}
		return msg, stop, usage, nil
	}
}

// parseOpenAIResponse decodes a non-streaming Chat Completions response body into
// the neutral Message model. reasoning_content/reasoning (a reasoning model's
// thinking) is mapped to a thinking block; content to a text block; tool_calls to
// tool_use blocks — the same shape the streaming path accumulates.
func parseOpenAIResponse(raw []byte) (Message, string, Usage, error) {
	var r struct {
		Choices []struct {
			Message struct {
				Content          string       `json:"content"`
				ReasoningContent string       `json:"reasoning_content"`
				Reasoning        string       `json:"reasoning"`
				ReasoningText    string       `json:"reasoning_text"`
				Refusal          string       `json:"refusal"`
				ToolCalls        []oaToolCall `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens        int `json:"prompt_tokens"`
			CompletionTokens    int `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens     int `json:"cached_tokens"`
				CacheWriteTokens int `json:"cache_write_tokens"`
			} `json:"prompt_tokens_details"`
			PromptCacheHitTokens int `json:"prompt_cache_hit_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string        `json:"message"`
			Type    string        `json:"type"`
			Code    wireErrorCode `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Message{}, "", Usage{}, fmt.Errorf("openai: decode response: %w (body: %s)", err, truncate(string(raw), 500))
	}
	if r.Error != nil {
		errCode := string(r.Error.Code)
		status := openAIErrorStatus(r.Error.Type, errCode)
		return Message{}, "", Usage{}, providerPayloadError("openai", status, r.Error.Type, errCode, r.Error.Message, truncate(string(raw), 500))
	}
	var usage Usage
	if r.Usage != nil {
		cached := r.Usage.PromptTokensDetails.CachedTokens
		if cached == 0 {
			cached = r.Usage.PromptCacheHitTokens
		}
		usage = Usage{
			InputTokens:      r.Usage.PromptTokens,
			OutputTokens:     r.Usage.CompletionTokens,
			CacheReadTokens:  cached,
			CacheWriteTokens: r.Usage.PromptTokensDetails.CacheWriteTokens,
		}
	}
	if len(r.Choices) == 0 {
		return Message{}, "", usage, fmt.Errorf("openai: empty response (no choices; body: %s)", truncate(string(raw), 500))
	}
	ch := r.Choices[0]
	var blocks []ContentBlock
	if think := pickReasoning(ch.Message.ReasoningContent, ch.Message.Reasoning, ch.Message.ReasoningText); think != "" {
		blocks = append(blocks, ContentBlock{Type: BlockThinking, Thinking: think})
	}
	if ch.Message.Content != "" {
		blocks = append(blocks, TextBlock(ch.Message.Content))
	} else if ch.Message.Refusal != "" {
		// A refused turn carries content:null and the reason in `refusal`. Reading
		// only content would hand the caller an empty assistant turn — the model
		// did answer, it just declined.
		blocks = append(blocks, TextBlock(ch.Message.Refusal))
	}
	for _, tc := range ch.Message.ToolCalls {
		in := strings.TrimSpace(tc.Function.Arguments)
		if in == "" || !json.Valid([]byte(in)) {
			in = "{}"
		}
		blocks = append(blocks, ContentBlock{
			Type:             BlockToolUse,
			ID:               tc.ID,
			Name:             tc.Function.Name,
			Input:            []byte(in),
			ThoughtSignature: thoughtSignature(tc),
		})
	}
	return Message{Role: RoleAssistant, Content: blocks}, mapOpenAIFinish(ch.FinishReason), usage, nil
}

// thoughtSignature extracts Gemini's thought_signature from a tool_calls
// entry, if its OpenAI-compatible endpoint attached one. Every other gateway
// leaves ExtraContent nil.
func thoughtSignature(tc oaToolCall) string {
	if tc.ExtraContent == nil || tc.ExtraContent.Google == nil {
		return ""
	}
	return tc.ExtraContent.Google.ThoughtSignature
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// pickReasoning returns the thinking text a Chat Completions payload carries,
// taking the first non-empty field in priority order. Gateways disagree on the
// name: reasoning_content is the DeepSeek style; `reasoning` is what OpenRouter
// and vLLM's reasoning parsers emit; `reasoning_text` shows up on some others.
// Reading only one silently drops a whole turn of thinking — and when the model
// puts everything there (an unclosed </think>), the turn decodes to an empty
// message that looks like the model just said nothing. Trying them in order also
// deduplicates: a gateway that echoes the same text in two fields (e.g. chutes.ai
// sends reasoning_content AND reasoning) contributes it once, not twice.
func pickReasoning(fields ...string) string {
	for _, f := range fields {
		if f != "" {
			return f
		}
	}
	return ""
}

type openAIWireTool struct {
	id     string
	outIdx int
}

// openAIToolStreamState tracks active streaming tool calls and resolves wire
// indices to unique, collision-free ToolIndex values. Gateways such as Gemini's
// OpenAI-compatible endpoint and Ollama may omit "index" or reuse index 0 across
// parallel tool calls with distinct IDs.
type openAIToolStreamState struct {
	byWire map[int]openAIWireTool
	byID   map[string]int
	used   map[int]bool
	next   int
}

func newOpenAIToolStreamState() *openAIToolStreamState {
	return &openAIToolStreamState{
		byWire: map[int]openAIWireTool{},
		byID:   map[string]int{},
		used:   map[int]bool{},
	}
}

func (s *openAIToolStreamState) alloc(preferred int) int {
	if preferred >= 0 && !s.used[preferred] {
		s.used[preferred] = true
		return preferred
	}
	for s.used[s.next] {
		s.next++
	}
	idx := s.next
	s.used[idx] = true
	s.next++
	return idx
}

func (s *openAIToolStreamState) resolve(tc oaToolCall) (outIdx int, isNew bool) {
	if tc.ID != "" {
		if existing, ok := s.byID[tc.ID]; ok {
			s.byWire[tc.Index] = openAIWireTool{id: tc.ID, outIdx: existing}
			return existing, false
		}
		outIdx = s.alloc(tc.Index)
		s.byID[tc.ID] = outIdx
		s.byWire[tc.Index] = openAIWireTool{id: tc.ID, outIdx: outIdx}
		return outIdx, true
	}
	if cur, ok := s.byWire[tc.Index]; ok {
		return cur.outIdx, false
	}
	if tc.Function.Name != "" {
		outIdx = s.alloc(tc.Index)
		s.byWire[tc.Index] = openAIWireTool{id: "", outIdx: outIdx}
		return outIdx, true
	}
	return tc.Index, false
}

func parseOpenAIFrame(data string, toolState *openAIToolStreamState) (evs []StreamEvent, stopReason string, usage Usage, hasUsage bool, frameErr error) {
	return parseOpenAIFrameBytes([]byte(data), toolState)
}

func parseOpenAIFrameBytes(data []byte, toolState *openAIToolStreamState) (evs []StreamEvent, stopReason string, usage Usage, hasUsage bool, frameErr error) {
	if toolState == nil {
		toolState = newOpenAIToolStreamState()
	}
	var f struct {
		Choices []struct {
			Delta struct {
				Content          string       `json:"content"`
				ReasoningContent string       `json:"reasoning_content"`
				Reasoning        string       `json:"reasoning"`
				ReasoningText    string       `json:"reasoning_text"`
				Refusal          string       `json:"refusal"`
				ToolCalls        []oaToolCall `json:"tool_calls"`
			} `json:"delta"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens        int `json:"prompt_tokens"`
			CompletionTokens    int `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens     int `json:"cached_tokens"`
				CacheWriteTokens int `json:"cache_write_tokens"`
			} `json:"prompt_tokens_details"`
			PromptCacheHitTokens int `json:"prompt_cache_hit_tokens"`
		} `json:"usage"`
		Error *struct {
			Message string        `json:"message"`
			Type    string        `json:"type"`
			Code    wireErrorCode `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, "", Usage{}, false, nil
	}
	if f.Error != nil {
		errCode := string(f.Error.Code)
		status := openAIErrorStatus(f.Error.Type, errCode)
		return nil, "", Usage{}, false, providerPayloadError("openai", status, f.Error.Type, errCode, f.Error.Message, truncate(string(data), 500))
	}
	if f.Usage != nil {
		cached := f.Usage.PromptTokensDetails.CachedTokens
		if cached == 0 {
			cached = f.Usage.PromptCacheHitTokens
		}
		usage = Usage{
			InputTokens:      f.Usage.PromptTokens,
			OutputTokens:     f.Usage.CompletionTokens,
			CacheReadTokens:  cached,
			CacheWriteTokens: f.Usage.PromptTokensDetails.CacheWriteTokens,
		}
		hasUsage = true
	}
	if len(f.Choices) == 0 {
		return nil, "", usage, hasUsage, nil
	}
	ch := f.Choices[0]
	if think := pickReasoning(ch.Delta.ReasoningContent, ch.Delta.Reasoning, ch.Delta.ReasoningText); think != "" {
		evs = append(evs, StreamEvent{Type: SEThinkingDelta, Text: think})
	}
	if ch.Delta.Content != "" {
		evs = append(evs, StreamEvent{Type: SETextDelta, Text: ch.Delta.Content})
	}
	if ch.Delta.Refusal != "" {
		// See parseOpenAIResponse: a refusal streams in `refusal`, not `content`.
		evs = append(evs, StreamEvent{Type: SETextDelta, Text: ch.Delta.Refusal})
	}
	for _, tc := range ch.Delta.ToolCalls {
		outIdx, isNew := toolState.resolve(tc)
		if isNew {
			evs = append(evs, StreamEvent{Type: SEToolUseStart, ToolID: tc.ID, ToolName: tc.Function.Name, ToolIndex: outIdx})
		}
		if tc.Function.Arguments != "" {
			evs = append(evs, StreamEvent{Type: SEToolInputJSON, Text: tc.Function.Arguments, ToolIndex: outIdx})
		}
		// Gemini attaches thought_signature to the delta that completes this
		// tool call, after its arguments — mirrors how SEThinkingSignature
		// trails a thinking block's deltas. Carry outIdx: with parallel calls
		// a frame for index 0 can arrive after call 1 has started, and routing
		// the signature to "whichever started last" would put it on the wrong
		// call — producing exactly the missing-thought_signature rejection this
		// plumbing exists to prevent.
		if sig := thoughtSignature(tc); sig != "" {
			evs = append(evs, StreamEvent{Type: SEToolUseSignature, Text: sig, ToolIndex: outIdx})
		}
	}
	if ch.FinishReason != "" {
		stopReason = mapOpenAIFinish(ch.FinishReason)
	}
	return evs, stopReason, usage, hasUsage, nil
}

func mapOpenAIFinish(r string) string {
	switch r {
	case "tool_calls":
		return "tool_use"
	case "stop":
		return "end_turn"
	case "length":
		return "max_tokens"
	default:
		return r
	}
}
