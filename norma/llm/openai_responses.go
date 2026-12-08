package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"strings"
)

// openaiResponsesProvider speaks the OpenAI Responses API (POST /v1/responses),
// a different wire protocol from Chat Completions: the system prompt is a
// top-level `instructions`, history is a flat `input` array of items
// (message / function_call / function_call_output), tools are flattened, the
// output cap is `max_output_tokens`, reasoning strength is `reasoning.effort`,
// and streaming uses many named SSE events (response.output_text.delta, …)
// instead of choices[].delta. It translates all of that to and from the neutral
// content-block model so the harness is unchanged.
//
// It is stateless: store is false and the full history is sent every call, so it
// composes with the host's own transcript/compaction (no previous_response_id).
type openaiResponsesProvider struct{ cfg Config }

// ---- request ----

type orReq struct {
	Model                string        `json:"model"`
	Instructions         string        `json:"instructions,omitempty"`
	Input                []orInputItem `json:"input"`
	Tools                []orTool      `json:"tools,omitempty"`
	MaxOutputTokens      int           `json:"max_output_tokens,omitempty"`
	Reasoning            *orReasoning  `json:"reasoning,omitempty"`
	Temperature          *float64      `json:"temperature,omitempty"`
	Stream               bool          `json:"stream"`
	Store                bool          `json:"store"`
	PromptCacheKey       string        `json:"prompt_cache_key,omitempty"`
	PromptCacheRetention string        `json:"prompt_cache_retention,omitempty"`
}

type orReasoning struct {
	Effort  string `json:"effort"`
	Summary string `json:"summary,omitempty"`
}

// orInputItem is a union: a message (Role+Content string, no Type) or a typed
// function_call / function_call_output item. omitempty keeps each shape minimal
// so the API sees exactly one well-formed variant per item.
type orInputItem struct {
	Type      string   `json:"type,omitempty"`
	Role      string   `json:"role,omitempty"`
	Content   string   `json:"content,omitempty"`
	CallID    string   `json:"call_id,omitempty"`
	Name      string   `json:"name,omitempty"`
	Arguments string   `json:"arguments,omitempty"`
	Output    string   `json:"output,omitempty"`
	Tools     []orTool `json:"tools,omitempty"`
}

type orTool struct {
	Type        string         `json:"type"` // "function"
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

func (p *openaiResponsesProvider) buildBody(req CompletionRequest, stream bool) ([]byte, error) {
	body := orReq{
		Model:           p.cfg.Model,
		Instructions:    joinSystem(req.System),
		Input:           toResponsesInput(PairToolBlocks(req.Messages)),
		MaxOutputTokens: req.MaxTokens,
		Temperature:     req.Temperature,
		Stream:          stream,
		Store:           false, // stateless: full history sent each call
	}
	if p.cfg.promptCacheEnabled() {
		body.PromptCacheKey = req.PromptCacheKey
		body.PromptCacheRetention = p.cfg.PromptCacheRetention
	}
	// Effective thinking mode: a non-empty per-request override (req.Thinking)
	// wins over Config.ThinkingType. reasoning.effort is the Responses equivalent
	// of reasoning_effort; thinkingType == "disabled" suppresses it, and a
	// per-request req.ReasoningEffort override only applies when reasoning or
	// thinking is active for the profile.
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
	if thinkingType != "disabled" && effort != "" && effort != "none" {
		r := &orReasoning{Effort: effort}
		if p.cfg.ThinkingDisplay != "omitted" {
			r.Summary = "auto"
		}
		body.Reasoning = r
	}
	var tools []orTool
	for _, t := range req.Tools {
		tools = append(tools, orTool{Type: "function", Name: t.Name, Description: t.Description, Parameters: t.InputSchema})
	}
	if len(tools) > 0 {
		if p.cfg.ToolsAsInputItem {
			// Place static tool schemas at the prefix of Input (before mutable turn
			// history) so OpenAI's automatic prefix cache reuses them across turns.
			body.Input = append([]orInputItem{{Type: "additional_tools", Tools: tools}}, body.Input...)
		} else {
			body.Tools = tools
		}
	}
	return json.Marshal(body)
}

// toResponsesInput flattens neutral messages into Responses input items: text
// becomes a role message (string content), tool_use becomes a function_call, and
// tool_result becomes a function_call_output. Thinking blocks are dropped on
// replay (mirrors the Chat Completions adapter's default and avoids echoing
// provider-specific reasoning state the Responses API manages itself).
func toResponsesInput(msgs []Message) []orInputItem {
	var out []orInputItem
	for _, m := range msgs {
		role := string(m.Role)
		var text strings.Builder
		// flushText emits accumulated text as a role message, preserving block
		// order: a text block that precedes a tool_use/tool_result must appear
		// before that item in the input array, not after it.
		flushText := func() {
			if s := text.String(); s != "" {
				out = append(out, orInputItem{Role: role, Content: s})
				text.Reset()
			}
		}
		for _, b := range m.Content {
			switch b.Type {
			case BlockText:
				text.WriteString(b.Text)
			case BlockToolUse:
				flushText()
				args := string(b.Input)
				if strings.TrimSpace(args) == "" {
					args = "{}"
				}
				out = append(out, orInputItem{Type: "function_call", CallID: b.ID, Name: b.Name, Arguments: args})
			case BlockToolResult:
				flushText()
				output := flattenText(b.Content)
				if output == "" {
					output = "(no output)"
				}
				out = append(out, orInputItem{Type: "function_call_output", CallID: b.ToolUseID, Output: output})
			}
		}
		flushText()
	}
	return out
}

func (p *openaiResponsesProvider) setHeaders(r *http.Request) {
	r.Header.Set("content-type", "application/json")
	r.Header.Set("authorization", "Bearer "+p.cfg.APIKey)
}

// ---- streaming ----

func (p *openaiResponsesProvider) Stream(ctx context.Context, req CompletionRequest) iter.Seq2[StreamEvent, error] {
	return func(yield func(StreamEvent, error) bool) {
		body, err := p.buildBody(req, true)
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		resp, err := doStream(ctx, p.cfg, p.cfg.BaseURL+"/responses", body, func(r *http.Request) {
			p.setHeaders(r)
			r.Header.Set("accept", "text/event-stream")
			r.Header.Set("accept-encoding", "identity")
		}, "openai-responses")
		if err != nil {
			yield(StreamEvent{}, err)
			return
		}
		defer resp.Body.Close()
		scan := newSSEScannerWithIdleTimeout(resp.Body, p.cfg.streamIdleTimeout())
		defer scan.Close()
		sawTerminal := false
		for {
			event, data, serr := scan.nextBytes()
			if serr == io.EOF {
				if !sawTerminal {
					yield(StreamEvent{}, fmt.Errorf("openai-responses: stream ended unexpectedly before response.completed: %w", io.ErrUnexpectedEOF))
				}
				return
			}
			if serr != nil {
				yield(StreamEvent{}, serr)
				return
			}
			if len(data) == 0 {
				continue
			}
			ev, ok, perr := parseResponsesFrameBytes(event, data)
			if perr != nil {
				yield(StreamEvent{}, perr)
				return
			}
			if !ok {
				continue
			}
			if ev.Type == SEMessageDelta {
				sawTerminal = true
			}
			if !yield(ev, nil) {
				return
			}
			if ev.Type == SEMessageDelta {
				if !yield(StreamEvent{Type: SEMessageStop}, nil) {
					return
				}
			}
		}
	}
}

// parseResponsesFrame maps one named Responses SSE event to a neutral
// StreamEvent. Unrecognized events (response.created, *.in_progress, item.done,
// content_part.*, etc.) return ok=false and are skipped.
func parseResponsesFrame(event, data string) (StreamEvent, bool, error) {
	return parseResponsesFrameBytes(event, []byte(data))
}

func parseResponsesFrameBytes(event string, data []byte) (StreamEvent, bool, error) {
	// The event name is authoritative; some gateways omit the SSE `event:` line
	// and put the discriminator only in the JSON `type` field, so fall back to it.
	var f struct {
		Type        string `json:"type"`
		OutputIndex int    `json:"output_index"`
		// output_item.added: item carries the function_call id/name.
		Item struct {
			Type      string `json:"type"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"item"`
		Delta    string `json:"delta"` // *_text.delta / function_call_arguments.delta
		Response struct {
			Status            string `json:"status"`
			IncompleteDetails *struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
			Output []struct {
				Type string `json:"type"`
			} `json:"output"`
			Error *struct {
				Type    string        `json:"type"`
				Code    wireErrorCode `json:"code"`
				Message string        `json:"message"`
			} `json:"error"`
			Usage *orUsage `json:"usage"`
		} `json:"response"`
		Error *struct {
			Type    string        `json:"type"`
			Code    wireErrorCode `json:"code"`
			Message string        `json:"message"`
		} `json:"error"`
		Code    wireErrorCode `json:"code"`
		Message string        `json:"message"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return StreamEvent{}, false, nil // tolerate keepalives / non-JSON
	}
	kind := event
	if kind == "" {
		kind = f.Type
	}
	switch kind {
	case "response.output_item.added":
		if f.Item.Type == "function_call" {
			return StreamEvent{Type: SEToolUseStart, ToolID: f.Item.CallID, ToolName: f.Item.Name, ToolIndex: f.OutputIndex}, true, nil
		}
	case "response.output_text.delta", "response.refusal.delta":
		if f.Delta != "" {
			return StreamEvent{Type: SETextDelta, Text: f.Delta}, true, nil
		}
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		if f.Delta != "" {
			return StreamEvent{Type: SEThinkingDelta, Text: f.Delta}, true, nil
		}
	case "response.function_call_arguments.delta":
		if f.Delta != "" {
			return StreamEvent{Type: SEToolInputJSON, Text: f.Delta, ToolIndex: f.OutputIndex}, true, nil
		}
	case "response.function_call_arguments.done":
		return StreamEvent{Type: SEToolUseStop, ToolIndex: f.OutputIndex}, true, nil
	case "response.completed", "response.incomplete":
		ev := StreamEvent{Type: SEMessageDelta, StopReason: "end_turn"}
		for _, item := range f.Response.Output {
			if item.Type == "function_call" {
				ev.StopReason = "tool_use"
				break
			}
		}
		if f.Response.IncompleteDetails != nil {
			switch f.Response.IncompleteDetails.Reason {
			case "max_output_tokens":
				ev.StopReason = "max_tokens"
			case "content_filter":
				ev.StopReason = "content_filter"
			}
		}
		if f.Response.Usage != nil {
			ev.Usage = f.Response.Usage.norm()
		}
		return ev, true, nil
	case "response.failed", "error":
		var errType, errCode, msg string
		switch {
		case f.Error != nil:
			errType = f.Error.Type
			errCode = string(f.Error.Code)
			msg = f.Error.Message
		case f.Response.Error != nil:
			errType = f.Response.Error.Type
			errCode = string(f.Response.Error.Code)
			msg = f.Response.Error.Message
		default:
			errCode = string(f.Code)
			msg = f.Message
		}
		status := openAIErrorStatus(errType, errCode)
		return StreamEvent{}, false, providerPayloadError("openai-responses", status, errType, errCode, msg, "stream error")
	}
	return StreamEvent{}, false, nil
}

// ---- non-streaming ----

func (p *openaiResponsesProvider) Complete(ctx context.Context, req CompletionRequest) (Message, string, Usage, error) {
	body, err := p.buildBody(req, false)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	resp, err := doStream(ctx, p.cfg, p.cfg.BaseURL+"/responses", body, func(r *http.Request) {
		p.setHeaders(r)
		r.Header.Set("accept", "application/json")
	}, "openai-responses")
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return Message{}, "", Usage{}, err
	}
	return parseResponsesResponse(raw)
}

type orUsage struct {
	InputTokens        int `json:"input_tokens"`
	OutputTokens       int `json:"output_tokens"`
	InputTokensDetails struct {
		CachedTokens     int `json:"cached_tokens"`
		CacheWriteTokens int `json:"cache_write_tokens"`
	} `json:"input_tokens_details"`
}

// norm maps Responses usage to the canonical Usage. InputTokens already counts
// the full input including cached tokens (OpenAI semantics); CacheReadTokens is
// the cached subset.
func (u orUsage) norm() Usage {
	return Usage{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.InputTokensDetails.CachedTokens,
		CacheWriteTokens: u.InputTokensDetails.CacheWriteTokens,
	}
}

// parseResponsesResponse decodes a non-streaming /v1/responses body into the
// neutral Message: output message text → text block, reasoning summary →
// thinking block, function_call → tool_use block (ID = call_id).
func parseResponsesResponse(raw []byte) (Message, string, Usage, error) {
	var r struct {
		Output []struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content []struct {
				Type    string `json:"type"`
				Text    string `json:"text"`
				Refusal string `json:"refusal"`
			} `json:"content"`
			Summary []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"summary"`
			CallID    string `json:"call_id"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
		} `json:"output"`
		Status            string `json:"status"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Usage *orUsage `json:"usage"`
		Error *struct {
			Type    string        `json:"type"`
			Code    wireErrorCode `json:"code"`
			Message string        `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return Message{}, "", Usage{}, fmt.Errorf("openai-responses: decode response: %w (body: %s)", err, truncate(string(raw), 500))
	}
	if r.Error != nil {
		errCode := string(r.Error.Code)
		status := openAIErrorStatus(r.Error.Type, errCode)
		return Message{}, "", Usage{}, providerPayloadError("openai-responses", status, r.Error.Type, errCode, r.Error.Message, "error response")
	}
	var usage Usage
	if r.Usage != nil {
		usage = r.Usage.norm()
	}
	var blocks []ContentBlock
	hasToolCall := false
	for _, item := range r.Output {
		switch item.Type {
		case "message":
			for _, c := range item.Content {
				switch c.Type {
				case "output_text":
					if c.Text != "" {
						blocks = append(blocks, TextBlock(c.Text))
					}
				case "refusal":
					if c.Refusal != "" {
						blocks = append(blocks, TextBlock(c.Refusal))
					}
				}
			}
		case "reasoning":
			// A reasoning item carries its thinking in `summary` (summary_text parts)
			// and/or in `content` (reasoning_text parts). The streaming path already
			// accepts both — response.reasoning_summary_text.delta and
			// response.reasoning_text.delta — so read both here too; taking only
			// `summary` drops the whole turn's thinking on models that fill `content`.
			var think strings.Builder
			for _, s := range item.Summary {
				think.WriteString(s.Text)
			}
			for _, c := range item.Content {
				if c.Type == "reasoning_text" {
					think.WriteString(c.Text)
				}
			}
			if think.Len() > 0 {
				blocks = append(blocks, ContentBlock{Type: BlockThinking, Thinking: think.String()})
			}
		case "function_call":
			args := strings.TrimSpace(item.Arguments)
			if args == "" || !json.Valid([]byte(args)) {
				args = "{}"
			}
			blocks = append(blocks, ContentBlock{Type: BlockToolUse, ID: item.CallID, Name: item.Name, Input: []byte(args)})
			hasToolCall = true
		}
	}
	stop := "end_turn"
	if hasToolCall {
		stop = "tool_use"
	}
	if r.IncompleteDetails != nil {
		switch r.IncompleteDetails.Reason {
		case "max_output_tokens":
			stop = "max_tokens"
		case "content_filter":
			stop = "content_filter"
		}
	}
	return Message{Role: RoleAssistant, Content: blocks}, stop, usage, nil
}
