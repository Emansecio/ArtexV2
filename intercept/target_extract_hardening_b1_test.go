package intercept

import (
	"encoding/json"
	"testing"
)

func TestNoTargetToolsIncludesCompressAndEngagementCharter(t *testing.T) {
	for _, toolName := range []string{"Compress", "set_engagement_charter"} {
		input, _ := json.Marshal(map[string]any{
			"summary": "Captured http://169.254.169.254/latest/meta-data/ and https://evil.example.test/admin",
			"in_scope": []string{
				"https://app.example.test:8443",
			},
		})
		if targets := ExtractTargets(toolName, input); len(targets) != 0 {
			t.Fatalf("ExtractTargets(%q) = %+v, want none (must be in noTargetTools)", toolName, targets)
		}
	}
}
