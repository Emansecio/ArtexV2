package harness

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/tool"
)

func TestToolOutputCapsPerToolOverride(t *testing.T) {
	big := strings.Repeat("x", 3000)
	mkTool := func(name string) tool.CoreTool {
		return tool.Build(tool.Spec{
			Name: name,
			Run: func(_ context.Context, _ json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
				return tool.Text(big), nil
			},
		})
	}
	reg := tool.NewRegistry(mkTool("Read"), mkTool("Bash"))
	l := &loop{
		in: QueryInput{
			Tools:              reg,
			PermissionMode:     permission.ModeBypass,
			MaxToolOutputChars: 500,
			ToolOutputCaps:     map[string]int{"Read": 4000},
		},
	}

	readRes, _ := l.execOneWithCtx(context.Background(), llm.ContentBlock{ID: "1", Name: "Read", Input: json.RawMessage(`{}`)}, false, nil)
	readText := ""
	if len(readRes.Content) > 0 {
		readText = readRes.Content[0].Text
	}
	if len(readText) < 2500 {
		t.Fatalf("Read should use ToolOutputCaps=4000, got truncated len=%d", len(readText))
	}

	bashRes, _ := l.execOneWithCtx(context.Background(), llm.ContentBlock{ID: "2", Name: "Bash", Input: json.RawMessage(`{}`)}, false, nil)
	bashText := ""
	if len(bashRes.Content) > 0 {
		bashText = bashRes.Content[0].Text
	}
	if len(bashText) > 900 {
		t.Fatalf("Bash should use default MaxToolOutputChars=500, got len=%d", len(bashText))
	}
}
