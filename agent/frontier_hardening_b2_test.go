package agent

import "testing"

func TestMapStreamSignalsToStreamToolsInFrontier(t *testing.T) {
	cases := []struct {
		ruleID   string
		method   string
		wantTool string
	}{
		{"stream_secret_leak", "WS_FRAME", "traffic_messages"},
		{"stream_secret_leak", "SSE_EVENT", "traffic_messages"},
		{"stream_privileged_op", "WS_FRAME", "traffic_ws_send"},
		{"stream_idor_surface", "WS_FRAME", "traffic_ws_send"},
		{"stream_privileged_op", "SSE_EVENT", "traffic_messages"},
		{"stream_idor_surface", "SSE_EVENT", "traffic_messages"},
	}
	for _, tc := range cases {
		hyps, _ := BuildFrontier(FrontierInput{
			PassiveSignals: []map[string]any{
				{
					"rule_id":      tc.ruleID,
					"category":     "stream",
					"severity":     "medium",
					"host":         "ws.example.com",
					"method":       tc.method,
					"url_template": "/ws",
					"title":        "Stream signal " + tc.ruleID,
				},
			},
		})
		if len(hyps) != 1 {
			t.Fatalf("%s/%s: expected 1 hypothesis, got %d (%+v)", tc.ruleID, tc.method, len(hyps), hyps)
		}
		if hyps[0].SuggestedTool != tc.wantTool {
			t.Fatalf("%s/%s: SuggestedTool = %q, want %q", tc.ruleID, tc.method, hyps[0].SuggestedTool, tc.wantTool)
		}
	}
}
