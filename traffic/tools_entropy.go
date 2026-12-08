package traffic

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const TrafficTokenEntropyDescription = "Analyze statistical randomness of session IDs, reset tokens, or nonces using positional Shannon entropy, sequential/timestamp pattern detection, and the FIPS 140-2 bit-level test suite (monobit, poker, runs, long-run, chi-square, zlib compression). Either pass pre-collected samples or harvest 20..500 tokens by replaying from_id."

func (t *Traffic) buildEntropyTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return false }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_token_entropy",
		Description: TrafficTokenEntropyDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from_id":      prop("string", "Captured exchange id to replay repeatedly to harvest tokens"),
				"profile":      prop("string", "Optional session profile name"),
				"extract_from": map[string]any{"type": "string", "enum": []any{"cookie", "header", "body_regex", "json_path"}, "description": "Where to extract each token from the response"},
				"extract_key":  prop("string", "Cookie name, header name, regex with capture group 1, or dot JSON path"),
				"sample_count": prop("integer", "Samples to harvest (20..500, default 64)"),
				"samples":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional pre-collected tokens (skips HTTP requests)"},
				"task_id":      prop("string", "Optional task_id fallback"),
			},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			a, err := decodeToolArgs[EntropySpec](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			report, err := t.HarvestAndAnalyzeTokens(ctx, a, opts)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(report)
			return actool.Text(string(b)), nil
		},
	})
}
