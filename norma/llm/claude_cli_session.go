package llm

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

type claudeCLIFolders struct {
	WorkingDir string
	ScratchDir string
	ProjectDir string
}

func resolveClaudeCLIFolders() (claudeCLIFolders, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = os.TempDir()
	}
	base := strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_CLI_DIR"))
	if base == "" {
		base = filepath.Join(home, ".artex", "claude-cli")
	}
	working := filepath.Join(base, "cwd")
	scratch := filepath.Join(base, "runs")
	realWorking := claudeCLIRealPath(working)
	escaped := claudeCLIEscapeProjectPath(realWorking)
	project := filepath.Join(home, ".claude", "projects", escaped)
	return claudeCLIFolders{
		WorkingDir: working,
		ScratchDir: scratch,
		ProjectDir: project,
	}, nil
}

// claudeCLIRealPath resolves symlinks on the deepest existing ancestor of path
// (e.g. /var -> /private/var on macOS) and reattaches any not-yet-created suffix.
func claudeCLIRealPath(path string) string {
	clean := filepath.Clean(path)
	var rest []string
	cur := clean
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, rest...)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		rest = append([]string{filepath.Base(cur)}, rest...)
		cur = parent
	}
}

// claudeCLIEscapeProjectPath mirrors Claude Code's JS escaping for
// ~/.claude/projects/<dir>: every UTF-16 code unit outside [0-9A-Za-z] becomes '-'.
func claudeCLIEscapeProjectPath(realPath string) string {
	units := utf16.Encode([]rune(realPath))
	var sb strings.Builder
	sb.Grow(len(units))
	for _, u := range units {
		if (u >= '0' && u <= '9') || (u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z') {
			sb.WriteByte(byte(u))
		} else {
			sb.WriteByte('-')
		}
	}
	return sb.String()
}

func claudeCLINewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func claudeCLIRandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func claudeMsgHasToolResult(m Message) bool {
	for _, b := range m.Content {
		if b.Type == BlockToolResult {
			return true
		}
	}
	return false
}

func claudeMsgEndsCleanly(m Message) bool {
	if m.Role != RoleAssistant {
		return false
	}
	for _, b := range m.Content {
		if b.Type == BlockToolUse {
			return false
		}
	}
	return strings.TrimSpace(m.Text()) != ""
}

// claudeCLISplitMessages splits messages for a fresh `claude` process:
//   - history goes into the temporary `--resume=<sessionID>` JSONL file and is
//     guaranteed to be empty or end cleanly on a text-only assistant message;
//   - promptText is sent on stdin as the opening user turn, carrying any trimmed
//     history or unfinished tool-call/result tail in text so nothing is lost.
func claudeCLISplitMessages(msgs []Message) (history []Message, promptText string) {
	k := -1
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == RoleUser && !claudeMsgHasToolResult(msgs[i]) && strings.TrimSpace(msgs[i].Text()) != "" {
			k = i
			break
		}
	}
	if k < 0 {
		txt := strings.TrimSpace(claudeCLIFormatTranscript(msgs))
		if txt == "" {
			return nil, "continue"
		}
		return nil, "[Conversation so far]\n" + txt
	}

	end := k
	for end > 0 && !claudeMsgEndsCleanly(msgs[end-1]) {
		end--
	}

	var sections []string
	if before := strings.TrimSpace(claudeCLIFormatTranscript(msgs[end:k])); before != "" {
		sections = append(sections, "[Prior conversation]\n"+before)
	}
	if main := strings.TrimSpace(msgs[k].Text()); main != "" {
		sections = append(sections, main)
	}
	if after := strings.TrimSpace(claudeCLIFormatTranscript(msgs[k+1:])); after != "" {
		sections = append(sections, "[Continuation of this turn]\n"+after)
	}
	prompt := strings.Join(sections, "\n\n")
	if strings.TrimSpace(prompt) == "" {
		prompt = "continue"
	}
	return msgs[:end], prompt
}

type claudeSessionEntry struct {
	role   string
	blocks []map[string]any
}

// claudeCLISessionLines renders history into Claude Code's `--resume` JSONL format.
// Paired tool_use blocks carry the `mcp__artex__` prefix; orphan tool_use or
// tool_result blocks are downgraded to text so Anthropic's Messages API never
// rejects the resumed session.
func claudeCLISessionLines(history []Message, sessionID, cwd, model string, now time.Time) ([]string, error) {
	entries := claudeBuildSessionEntries(history)
	if len(entries) == 0 {
		return nil, nil
	}
	if entries[0].role == "assistant" {
		entries = append([]claudeSessionEntry{{
			role:   "user",
			blocks: []map[string]any{{"type": "text", "text": "(Conversation resumed.)"}},
		}}, entries...)
	}

	lines := make([]string, 0, len(entries))
	var parent any
	for i, entry := range entries {
		uid := claudeCLINewUUID()
		msg := map[string]any{
			"role": entry.role,
		}
		if entry.role == "assistant" {
			if model != "" && model != "default" {
				msg["model"] = model
			}
			msg["content"] = entry.blocks
		} else {
			if len(entry.blocks) == 1 && entry.blocks[0]["type"] == "text" {
				msg["content"] = entry.blocks[0]["text"]
			} else {
				msg["content"] = entry.blocks
			}
		}
		record := map[string]any{
			"type":        entry.role,
			"uuid":        uid,
			"parentUuid":  parent,
			"sessionId":   sessionID,
			"cwd":         cwd,
			"isSidechain": false,
			"userType":    "external",
			"timestamp":   now.Add(time.Duration(i) * time.Millisecond).UTC().Format("2006-01-02T15:04:05.000Z"),
			"message":     msg,
		}
		raw, err := json.Marshal(record)
		if err != nil {
			return nil, err
		}
		lines = append(lines, string(raw))
		parent = uid
	}
	return lines, nil
}

func claudeBuildSessionEntries(history []Message) []claudeSessionEntry {
	var out []claudeSessionEntry
	idRemap := map[string]string{}
	add := func(role string, blocks []map[string]any) {
		if len(blocks) == 0 {
			return
		}
		if len(out) > 0 && out[len(out)-1].role == role {
			out[len(out)-1].blocks = append(out[len(out)-1].blocks, blocks...)
			return
		}
		out = append(out, claudeSessionEntry{role: role, blocks: blocks})
	}

	for i := 0; i < len(history); {
		m := history[i]
		if m.Role == RoleUser {
			var blocks []map[string]any
			for _, b := range m.Content {
				switch b.Type {
				case BlockText:
					if strings.TrimSpace(b.Text) != "" {
						blocks = append(blocks, map[string]any{"type": "text", "text": b.Text})
					}
				case BlockToolResult:
					// Orphan tool_result (no preceding assistant tool_use paired with it).
					if txt := strings.TrimSpace(claudeToolResultText(b)); txt != "" {
						blocks = append(blocks, map[string]any{"type": "text", "text": "[tool result]\n" + txt})
					}
				}
			}
			add("user", blocks)
			i++
			continue
		}

		// RoleAssistant: collect immediately following RoleUser messages containing
		// matching tool_result blocks so tool_use/tool_result pairs stay intact.
		callIDs := map[string]struct{}{}
		for _, b := range m.Content {
			if b.Type == BlockToolUse && b.ID != "" {
				callIDs[b.ID] = struct{}{}
			}
		}

		j := i + 1
		var answered []ContentBlock
		var strayUserText []string
		matchedIDs := map[string]struct{}{}
		if len(callIDs) > 0 {
			for j < len(history) && history[j].Role == RoleUser && claudeMsgHasToolResult(history[j]) {
				for _, b := range history[j].Content {
					switch b.Type {
					case BlockToolResult:
						if _, ok := callIDs[b.ToolUseID]; ok {
							if _, dup := matchedIDs[b.ToolUseID]; !dup {
								matchedIDs[b.ToolUseID] = struct{}{}
								answered = append(answered, b)
								continue
							}
						}
						if txt := strings.TrimSpace(claudeToolResultText(b)); txt != "" {
							strayUserText = append(strayUserText, "[tool result]\n"+txt)
						}
					case BlockText:
						if txt := strings.TrimSpace(b.Text); txt != "" {
							strayUserText = append(strayUserText, txt)
						}
					}
				}
				j++
			}
		}

		var asstBlocks []map[string]any
		var extraAsstText []string
		for _, b := range m.Content {
			switch b.Type {
			case BlockText:
				if strings.TrimSpace(b.Text) != "" {
					asstBlocks = append(asstBlocks, map[string]any{"type": "text", "text": b.Text})
				}
			case BlockToolUse:
				if _, ok := matchedIDs[b.ID]; ok {
					asstBlocks = append(asstBlocks, map[string]any{
						"type":  "tool_use",
						"id":    sanitizeAnthropicToolID(b.ID, idRemap),
						"name":  claudeCLIToolPrefix + b.Name,
						"input": claudeParseJSONObject(b.Input),
					})
				} else {
					args := strings.TrimSpace(string(b.Input))
					if args == "" {
						args = "{}"
					}
					extraAsstText = append(extraAsstText, fmt.Sprintf("[tool call: %s] %s", b.Name, args))
				}
			}
		}
		if len(extraAsstText) > 0 {
			asstBlocks = append(asstBlocks, map[string]any{"type": "text", "text": strings.Join(extraAsstText, "\n")})
		}
		add("assistant", asstBlocks)

		var userBlocks []map[string]any
		for _, res := range answered {
			blk := map[string]any{
				"type":        "tool_result",
				"tool_use_id": sanitizeAnthropicToolID(res.ToolUseID, idRemap),
				"content":     claudeToolResultText(res),
			}
			if res.IsError {
				blk["is_error"] = true
			}
			userBlocks = append(userBlocks, blk)
		}
		for _, t := range strayUserText {
			userBlocks = append(userBlocks, map[string]any{"type": "text", "text": t})
		}
		add("user", userBlocks)
		i = j
	}
	return out
}

func claudeParseJSONObject(raw json.RawMessage) map[string]any {
	if len(raw) > 0 {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err == nil && obj != nil {
			return obj
		}
	}
	return map[string]any{}
}

func claudeToolResultText(b ContentBlock) string {
	var sb strings.Builder
	for _, sub := range b.Content {
		if sub.Type == BlockText {
			sb.WriteString(sub.Text)
		}
	}
	return sb.String()
}

func claudeCLIUserLine(text string) (string, error) {
	raw, err := json.Marshal(map[string]any{
		"type": "user",
		"message": map[string]any{
			"role":    "user",
			"content": text,
		},
	})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func claudeCLIFormatTranscript(messages []Message) string {
	return agyFormatTranscript(messages)
}

var (
	claudeSweepMu   sync.Mutex
	claudeLastSweep = map[string]time.Time{}
)

// scheduleClaudeCLIStaleSweep cleans leftover run folders and session JSONL files
// older than 24h off the critical TTFT path at most once per hour per scratch root.
func scheduleClaudeCLIStaleSweep(scratchDir, projectDir string) {
	claudeSweepMu.Lock()
	if last, ok := claudeLastSweep[scratchDir]; ok && time.Since(last) < time.Hour {
		claudeSweepMu.Unlock()
		return
	}
	claudeLastSweep[scratchDir] = time.Now()
	claudeSweepMu.Unlock()

	go func() {
		sweepClaudeCLIStaleDir(scratchDir, false)
		sweepClaudeCLIStaleDir(projectDir, true)
	}()
}

func sweepClaudeCLIStaleDir(dir string, onlyJSONL bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	for _, entry := range entries {
		if onlyJSONL && filepath.Ext(entry.Name()) != ".jsonl" {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(dir, entry.Name()))
		}
	}
}
