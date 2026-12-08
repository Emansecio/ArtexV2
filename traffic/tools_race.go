package traffic

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const TrafficRaceDescription = "Execute a synchronized burst of 2..30 HTTP requests (HTTP/2 single-packet END_STREAM flush, HTTP/1.1 last-byte barrier, or parallel dispatch) to test concurrency and race conditions. Groups responses into clusters with timing spread and recorded sample_traffic_id references."

func (t *Traffic) buildRaceTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return false }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_race",
		Description: TrafficRaceDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"requests": map[string]any{
					"type":        "array",
					"minItems":    1,
					"maxItems":    raceHardMaxRequests,
					"description": "1..30 baseline request specs (if 1 item, cloned repeat_single times)",
					"items": map[string]any{
						"type":     "object",
						"required": []any{"from_id"},
						"properties": map[string]any{
							"from_id":     prop("string", "Captured exchange id"),
							"profile":     prop("string", "Optional session profile name"),
							"method":      prop("string", "Optional HTTP method override"),
							"url":         prop("string", "Optional URL override"),
							"json_patch":  map[string]any{"type": "object", "description": "JSON dot-path overrides"},
							"set_headers": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
							"raw_body":    prop("string", "Optional body override"),
						},
					},
				},
				"repeat_single": prop("integer", "When requests has 1 item, clone it N times (2..30, default 15)"),
				"strategy":      map[string]any{"type": "string", "enum": []any{"auto", "single_packet_h2", "last_byte_h1", "parallel"}, "description": "Synchronization strategy (default 'auto')"},
				"timeout_sec":   prop("integer", "Burst timeout in seconds (5..30, default 15)"),
				"force_unsafe":  prop("boolean", "Override the replay safety classifier when racing a potentially state-changing or sensitive endpoint (default false)"),
				"task_id":       prop("string", "Optional task_id fallback"),
			},
			"required": []any{"requests"},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			a, err := decodeToolArgs[RaceSpec](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			report, err := t.RunRace(ctx, a, opts)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(report)
			return actool.Text(string(b)), nil
		},
	})
}
