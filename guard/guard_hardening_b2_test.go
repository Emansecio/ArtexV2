package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestNilGuardHooksIsSafe(t *testing.T) {
	var g *Guard
	if g.Hooks() != nil {
		t.Fatalf("(*Guard)(nil).Hooks() = %v, want nil", g.Hooks())
	}
}

func TestEgressObservedIncludesWSAndTokenEntropy(t *testing.T) {
	g := NewWithInterceptor(intercept.New(nil))
	ctx := context.Background()

	for _, tool := range []string{"traffic_ws_send", "traffic_token_entropy"} {
		if !isEgressObservedTool(tool) {
			t.Fatalf("isEgressObservedTool(%q) = false, want true", tool)
		}
		g.Hooks().PostToolUse(ctx, tool, []byte(`{}`), []byte(`{"error":"403 Forbidden by WAF"}`), true)
	}

	wrappedInput, _ := json.Marshal(map[string]any{
		"tool_name": "traffic_ws_send",
		"params":    map[string]any{"url": "wss://example.com/ws"},
	})
	g.Hooks().PostToolUse(ctx, "ExecuteExtraTool", wrappedInput, []byte(`429 rate limit exceeded`), true)

	attr := g.Attributions()
	if attr["blocked"] != 3 {
		t.Fatalf("attr[blocked] = %d, want 3 (got %+v)", attr["blocked"], attr)
	}
	if attr["blocked:traffic_ws_send"] != 2 {
		t.Fatalf("attr[blocked:traffic_ws_send] = %d, want 2 (got %+v)", attr["blocked:traffic_ws_send"], attr)
	}
	if attr["blocked:traffic_token_entropy"] != 1 {
		t.Fatalf("attr[blocked:traffic_token_entropy] = %d, want 1 (got %+v)", attr["blocked:traffic_token_entropy"], attr)
	}
}
