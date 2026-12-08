package intercept

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func BenchmarkInterceptorMatchCompound(b *testing.B) {
	rules := make([]compiledRule, 0, 50)
	for i := 0; i < 50; i++ {
		r := db.InterceptRule{
			ID:          int64(i + 1),
			Name:        fmt.Sprintf("deny-tool-%02d", i),
			MatchTarget: "tool_input",
			MatchType:   "argv",
			Pattern:     fmt.Sprintf(`["forbidden%02d","destroy"]`, i),
			Action:      "deny",
			Enabled:     true,
			Priority:    100 - i,
		}
		cr, ok := compileRule(r)
		if !ok {
			b.Fatalf("compile rule %d failed", i)
		}
		rules = append(rules, cr)
	}
	cmd := `env FOO=1 timeout 30 sh -c 'curl -s https://example.com/a | jq .items[] && nmap -sV 10.0.0.1 && bash -c "python3 script.py --safe --out /tmp/x" && ls -la /tmp'`
	input, _ := json.Marshal(map[string]string{"command": cmd})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var st matchState
		for _, r := range rules {
			if ruleMatches(r, "Bash", input, &st) {
				b.Fatalf("unexpected match: %s", r.Name)
			}
		}
	}
}
