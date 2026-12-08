package traffic

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const TrafficWSSendDescription = "Open a WebSocket connection based on a captured WebSocket handshake (from_id), optionally inject a session profile, send up to 20 text/binary frames, capture server replies within read_timeout_ms (200..5000ms), record the new stream in SQLite, and return the received frames with baseline comparison."

func (t *Traffic) buildWSSendTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return false }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_ws_send",
		Description: TrafficWSSendDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from_id": prop("string", "Captured WebSocket handshake exchange id (status 101)"),
				"profile": prop("string", "Optional session profile name for handshake auth headers/cookies"),
				"frames": map[string]any{
					"type":     "array",
					"minItems": 1,
					"maxItems": wsMaxFrames,
					"items": map[string]any{
						"type":     "object",
						"required": []any{"payload"},
						"properties": map[string]any{
							"type":    map[string]any{"type": "string", "enum": []any{"text", "binary"}, "description": "Frame type (default 'text')"},
							"payload": prop("string", "Text payload or base64-encoded binary payload"),
						},
					},
				},
				"read_timeout_ms": prop("integer", "Wait window for server replies in ms (200..5000, default 1500)"),
				"task_id":         prop("string", "Optional task_id fallback"),
			},
			"required": []any{"from_id", "frames"},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			a, err := decodeToolArgs[WSSendSpec](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			res, err := t.SendWebSocketFrames(ctx, a, opts)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		},
	})
}
