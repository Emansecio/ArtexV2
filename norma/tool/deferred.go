package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/permission"
)

// Deferred tools: a mechanism to keep a tool callable while withholding its schema
// from the model's tool list (saving context tokens). Only the tool NAME surfaces
// (via RenderDeferredToolsBlock, placed by the host in the cached system prompt).
// The model discovers a deferred tool's schema with SearchExtraTools, then invokes
// it with ExecuteExtraTool. Both access tools stay in the model's list (never
// deferred). See docs/mcp-deferred-tools-方案设计.md.

// Fixed names of the two always-loaded access tools.
const (
	SearchExtraToolsName = "SearchExtraTools"
	ExecuteExtraToolName = "ExecuteExtraTool"
)

// UnlockSet is a session-scoped, concurrency-safe set of deferred-tool names that
// are currently callable via ExecuteExtraTool. Globally-available deferred tools
// are seeded at construction; skill-gated ones are added at runtime when their
// skill loads. Withholding the schema (deferred) is separate from gating the call
// (unlock): a name may be listed yet locked until its skill is invoked.
type UnlockSet struct {
	mu    sync.RWMutex
	names map[string]bool
}

// NewUnlockSet builds an unlock set seeded with the given tool names.
func NewUnlockSet(initial ...string) *UnlockSet {
	s := &UnlockSet{names: make(map[string]bool, len(initial))}
	for _, n := range initial {
		s.names[n] = true
	}
	return s
}

// Add unlocks the given tool names (idempotent).
func (s *UnlockSet) Add(names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		s.names[n] = true
	}
}

// Has reports whether name is currently unlocked (callable).
func (s *UnlockSet) Has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.names[name]
}

// List returns the unlocked names, sorted.
func (s *UnlockSet) List() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.names))
	for n := range s.names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// RenderDeferredToolsBlock renders the <available-deferred-tools> block: the given
// tool names (one per line, sorted) plus the usage instruction. Returns "" if
// names is empty. Hosts place this in the CACHED system-prompt prefix (a SystemPrompt
// segment before DynamicBoundary) — see design doc §2.1 / C1.
func RenderDeferredToolsBlock(names []string) string {
	return RenderDeferredToolsBlockWithMeta(names, nil)
}

// RenderDeferredToolsBlockWithMeta extends RenderDeferredToolsBlock with compact
// per-server notes (from MCP initialize.instructions) for servers represented in names.
func RenderDeferredToolsBlockWithMeta(names []string, serverNotes map[string]string) string {
	if len(names) == 0 {
		return ""
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	var b strings.Builder
	b.WriteString("<available-deferred-tools>\n")
	if len(serverNotes) > 0 {
		presentServers := make(map[string]bool)
		for _, n := range sorted {
			if strings.HasPrefix(n, "mcp__") {
				rest := strings.TrimPrefix(n, "mcp__")
				if srv, _, ok := strings.Cut(rest, "__"); ok && srv != "" {
					presentServers[srv] = true
				}
			}
		}
		var srvKeys []string
		for srv := range presentServers {
			if note := sanitizeDeferredNote(serverNotes[srv], 450); note != "" {
				srvKeys = append(srvKeys, srv)
			}
		}
		sort.Strings(srvKeys)
		for _, srv := range srvKeys {
			b.WriteString("# ")
			b.WriteString(srv)
			b.WriteString(": ")
			b.WriteString(sanitizeDeferredNote(serverNotes[srv], 450))
			b.WriteByte('\n')
		}
	}
	for _, n := range sorted {
		b.WriteString(n)
		b.WriteByte('\n')
	}
	b.WriteString("</available-deferred-tools>\n")
	b.WriteString("IMPORTANT: The tools listed above are deferred — they are NOT in your tool list. ")
	b.WriteString("To use one you MUST first discover it via " + SearchExtraToolsName +
		" (returns its schema), then invoke it via " + ExecuteExtraToolName + ".\n")
	b.WriteString("Use core tools for routine shell/HTTP work, and reach for a deferred tool whenever its capability fits the task (e.g. browser rendering, specialized MCP servers, or KB diagnostics).")
	return b.String()
}

func sanitizeDeferredNote(raw string, maxChars int) string {
	clean := strings.Join(strings.Fields(raw), " ")
	clean = strings.NewReplacer("<", "(", ">", ")").Replace(clean)
	if clean == "" || maxChars <= 0 {
		return clean
	}
	n := 0
	for i := range clean {
		if n == maxChars {
			return clean[:i] + "..."
		}
		n++
	}
	return clean
}

// NewSearchExtraTools builds the always-loaded discovery tool. deferred is the set
// of tool names whose schemas are withheld; the tool searches those names in reg
// and returns each match's name + description + params schema.
func NewSearchExtraTools(reg *Registry, deferred []string) CoreTool {
	return NewSearchExtraToolsWithUnlock(reg, deferred, nil, nil)
}

// NewSearchExtraToolsWithUnlock extends NewSearchExtraTools with unlock awareness
// (preventing locked skill-gated tools from surfacing as directly callable),
// inputSchema parameter indexing, and token-coverage ranking with partial fallback.
func NewSearchExtraToolsWithUnlock(reg *Registry, deferred []string, unlock *UnlockSet, lockHints map[string]string) CoreTool {
	deferredSet := make(map[string]bool, len(deferred))
	for _, n := range deferred {
		deferredSet[n] = true
	}
	ordered := append([]string(nil), deferred...)
	sort.Strings(ordered)
	return Build(Spec{
		Name: SearchExtraToolsName,
		Description: "Discover deferred tools (not in your tool list) and get their schemas, then invoke via " +
			ExecuteExtraToolName + ". Query forms: \"select:Name\" exact, \"select:A,B\" multiple, or free keywords to match name/description/params.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "\"select:<name>\" exact (comma-separated for multiple), or keywords.",
				},
			},
			"required": []any{"query"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			var args struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(in, &args)
			q := strings.TrimSpace(args.Query)
			if q == "" {
				return Errorf("Error: query is required"), nil
			}
			var matches []CoreTool
			var lockedMatches []string
			seen := map[string]bool{}
			seenLocked := map[string]bool{}
			isUnlocked := func(name string) bool {
				return unlock == nil || unlock.Has(name)
			}
			addByFullName := func(name string, allowLocked bool) {
				if !deferredSet[name] {
					return
				}
				t, ok := reg.Get(name)
				if !ok {
					return
				}
				if !isUnlocked(name) {
					if !allowLocked {
						if !seenLocked[name] {
							seenLocked[name] = true
							lockedMatches = append(lockedMatches, name)
						}
						return
					}
				}
				if seen[name] {
					return
				}
				seen[name] = true
				matches = append(matches, t)
			}
			addByQuery := func(token string) {
				token = strings.TrimSpace(token)
				if token == "" {
					return
				}
				addByFullName(token, true)
				if seen[token] {
					return
				}
				lower := strings.ToLower(token)
				for _, name := range ordered {
					lname := strings.ToLower(name)
					if lname == lower ||
						strings.HasSuffix(lname, "__"+lower) ||
						strings.Contains(lname, lower) {
						addByFullName(name, true)
					}
				}
			}
			var overflowNames []string
			if strings.HasPrefix(q, "select:") {
				for _, part := range strings.Split(strings.TrimPrefix(q, "select:"), ",") {
					addByQuery(part)
				}
			} else {
				const maxSearchResults = 8
				rawParts := strings.FieldsFunc(strings.ToLower(q), func(r rune) bool {
					return r == ' ' || r == '\t' || r == '\n' || r == '_' || r == '-' || r == '/' || r == ','
				})
				var tokens []string
				for _, rawTok := range rawParts {
					if len(rawTok) > 1 {
						tokens = append(tokens, rawTok)
					}
				}
				if len(tokens) == 0 {
					tokens = strings.Fields(strings.ToLower(q))
				}
				type scoredTool struct {
					name  string
					hits  int
					score int
				}
				var fullMatches, partialMatches []scoredTool
				minPartial := (len(tokens) + 1) / 2
				if minPartial < 1 {
					minPartial = 1
				}
				for _, name := range ordered {
					t, ok := reg.Get(name)
					if !ok {
						continue
					}
					nameHay, descHay, schemaHay := deferredSearchParts(t)
					hits, score := 0, 0
					for _, tok := range tokens {
						matched := false
						if strings.Contains(nameHay, tok) {
							score += 3
							matched = true
						}
						if strings.Contains(descHay, tok) {
							score += 2
							matched = true
						}
						if strings.Contains(schemaHay, tok) {
							score += 1
							matched = true
						}
						if matched {
							hits++
						}
					}
					if hits == 0 {
						continue
					}
					if !isUnlocked(name) {
						if hits == len(tokens) && !seenLocked[name] {
							seenLocked[name] = true
							lockedMatches = append(lockedMatches, name)
						}
						continue
					}
					if hits == len(tokens) {
						fullMatches = append(fullMatches, scoredTool{name: name, hits: hits, score: score})
					} else if len(tokens) >= 2 && hits >= minPartial {
						partialMatches = append(partialMatches, scoredTool{name: name, hits: hits, score: score})
					}
				}
				sort.Slice(fullMatches, func(i, j int) bool {
					if fullMatches[i].score != fullMatches[j].score {
						return fullMatches[i].score > fullMatches[j].score
					}
					return fullMatches[i].name < fullMatches[j].name
				})
				chosen := fullMatches
				if len(chosen) > maxSearchResults {
					for _, extra := range chosen[maxSearchResults:] {
						overflowNames = append(overflowNames, extra.name)
					}
					chosen = chosen[:maxSearchResults]
				}
				if len(chosen) == 0 && len(partialMatches) > 0 {
					sort.Slice(partialMatches, func(i, j int) bool {
						if partialMatches[i].hits != partialMatches[j].hits {
							return partialMatches[i].hits > partialMatches[j].hits
						}
						if partialMatches[i].score != partialMatches[j].score {
							return partialMatches[i].score > partialMatches[j].score
						}
						return partialMatches[i].name < partialMatches[j].name
					})
					if len(partialMatches) > maxSearchResults {
						for _, extra := range partialMatches[maxSearchResults:] {
							overflowNames = append(overflowNames, extra.name)
						}
						partialMatches = partialMatches[:maxSearchResults]
					}
					chosen = partialMatches
				}
				for _, c := range chosen {
					addByFullName(c.name, false)
				}
			}
			if len(matches) == 0 {
				if len(lockedMatches) > 0 {
					return Text("Matching deferred tools are locked in this session: " + formatLockedToolList(lockedMatches, lockHints)), nil
				}
				unlockedNames := make([]string, 0, len(ordered))
				for _, n := range ordered {
					if isUnlocked(n) {
						unlockedNames = append(unlockedNames, n)
					}
				}
				msg := "No matching deferred tools for query: " + q
				if sug := SuggestToolNames(q, unlockedNames, 3); len(sug) > 0 {
					msg += ". Did you mean: " + strings.Join(sug, ", ") + "?"
				} else if prefixes := deferredServerPrefixes(unlockedNames); len(prefixes) > 0 {
					msg += ". Available MCP server prefixes: " + strings.Join(prefixes, ", ")
				}
				return Text(msg), nil
			}
			var b strings.Builder
			fmt.Fprintf(&b, "Found %d deferred tool(s). Invoke with %s({\"tool_name\":\"<name>\",\"params\":{...}}):\n",
				len(matches), ExecuteExtraToolName)
			for _, t := range matches {
				schemaJSON, _ := json.Marshal(t.InputSchema())
				if !isUnlocked(t.Name()) {
					lockMsg := "load the skill that provides it first"
					if skill := lockHints[t.Name()]; skill != "" {
						lockMsg = fmt.Sprintf("call Skill(%q) first to unlock", skill)
					}
					fmt.Fprintf(&b, "\n## %s [locked: %s]\n%s\nparams schema: %s\n", t.Name(), lockMsg, t.Description(), string(schemaJSON))
					continue
				}
				fmt.Fprintf(&b, "\n## %s\n%s\nparams schema: %s\n", t.Name(), t.Description(), string(schemaJSON))
			}
			if len(overflowNames) > 0 {
				fmt.Fprintf(&b, "\n... and %d more matching tool(s) omitted for brevity (%s). Use select:<name> to inspect a specific tool.\n",
					len(overflowNames), strings.Join(overflowNames, ", "))
			}
			if len(lockedMatches) > 0 {
				fmt.Fprintf(&b, "\nLocked matching tools: %s\n", formatLockedToolList(lockedMatches, lockHints))
			}
			return Text(b.String()), nil
		},
	})
}

func deferredServerPrefixes(names []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, "mcp__") {
			rest := strings.TrimPrefix(n, "mcp__")
			if srv, _, ok := strings.Cut(rest, "__"); ok && srv != "" && !seen[srv] {
				seen[srv] = true
				out = append(out, "mcp__"+srv+"__*")
			}
		}
	}
	sort.Strings(out)
	return out
}

func deferredSearchParts(t CoreTool) (nameHay, descHay, schemaHay string) {
	nameHay = strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(t.Name()), "__", " "), "_", " ")
	descHay = strings.ToLower(t.Description())
	schema := t.InputSchema()
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nameHay, descHay, ""
	}
	var sb strings.Builder
	for k, v := range props {
		sb.WriteByte(' ')
		sb.WriteString(strings.ReplaceAll(strings.ToLower(k), "_", " "))
		if pm, ok := v.(map[string]any); ok {
			if d, ok := pm["description"].(string); ok && d != "" {
				sb.WriteByte(' ')
				sb.WriteString(strings.ToLower(d))
			}
		}
	}
	return nameHay, descHay, sb.String()
}

func formatLockedToolList(names []string, lockHints map[string]string) string {
	parts := make([]string, 0, len(names))
	for _, n := range names {
		if skill := lockHints[n]; skill != "" {
			parts = append(parts, fmt.Sprintf("%s (unlock via Skill(%q))", n, skill))
		} else {
			parts = append(parts, n+" (unlock via Skill first)")
		}
	}
	return strings.Join(parts, ", ")
}

// NewExecuteExtraTool builds the always-loaded invoker for deferred tools. It runs
// the named tool from reg, but only if it is currently in the unlock set. Schema is
// validated before the call. unlock may be nil (then every registry tool is
// callable — no gating).
func NewExecuteExtraTool(reg *Registry, unlock *UnlockSet) CoreTool {
	return NewExecuteExtraToolWithHints(reg, unlock, nil)
}

// NewExecuteExtraToolWithHints extends NewExecuteExtraTool with skill unlock hints on locked-tool errors.
func NewExecuteExtraToolWithHints(reg *Registry, unlock *UnlockSet, lockHints map[string]string) CoreTool {
	return Build(Spec{
		Name: ExecuteExtraToolName,
		Description: "Invoke a deferred tool discovered via " + SearchExtraToolsName +
			". tool_name is the deferred tool's exact name; params must match its schema.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tool_name": map[string]any{
					"type":        "string",
					"description": "Exact name of the deferred tool (from " + SearchExtraToolsName + " / <available-deferred-tools>).",
				},
				"params": map[string]any{
					"type":        "object",
					"description": "Parameters for the tool, matching its schema.",
				},
			},
			"required": []any{"tool_name"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Concurrent: func(in json.RawMessage) bool {
			var args struct {
				ToolName string          `json:"tool_name"`
				Params   json.RawMessage `json:"params"`
			}
			if json.Unmarshal(in, &args) != nil || reg == nil {
				return false
			}
			if t, ok := reg.Get(args.ToolName); ok {
				return t.IsConcurrencySafe(args.Params)
			}
			return false
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
			var args struct {
				ToolName string          `json:"tool_name"`
				Params   json.RawMessage `json:"params"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return Errorf("Error: " + err.Error()), nil
			}
			if args.ToolName == "" {
				return Errorf("Error: tool_name is required"), nil
			}
			t, ok := reg.Get(args.ToolName)
			if !ok {
				msg := "Error: unknown tool " + args.ToolName
				if sug := SuggestToolNames(args.ToolName, reg.Names(), 3); len(sug) > 0 {
					msg += ". Did you mean: " + strings.Join(sug, ", ") + "?"
				}
				return Errorf(msg), nil
			}
			if unlock != nil && !unlock.Has(args.ToolName) {
				if skill := lockHints[args.ToolName]; skill != "" {
					return Errorf(fmt.Sprintf("Error: tool %s is not unlocked in this session — call Skill(%q) first.", args.ToolName, skill)), nil
				}
				return Errorf("Error: tool " + args.ToolName +
					" is not unlocked in this session — load the skill that provides it first."), nil
			}
			params := args.Params
			if len(params) == 0 || string(params) == "null" {
				params = json.RawMessage("{}")
			}
			rawInput, ok := t.(interface{ AcceptsRawInput() bool })
			if !(ok && rawInput.AcceptsRawInput()) {
				if err := ValidateInput(t.InputSchema(), params); err != nil {
					return Errorf("Error: invalid params for " + args.ToolName + ": " + err.Error()), nil
				}
			}
			return t.Call(ctx, params, tc)
		},
	})
}
