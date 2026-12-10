package traffic

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const TrafficFuzzDescription = "Run a bounded stateful fuzzing campaign (sniper, battering_ram, pitchfork, or cluster_bomb) over one captured exchange, up to 250 requests at 10 concurrent, paced by the egress governor. Sessions, rotating CSRF, {{OOB}} placeholder minting/polling (for blind SSRF/XXE/RCE/OOB callbacks), and the destructive-endpoint safety classifier are applied automatically; responses are clustered server-side and only outliers (including oob_hit/oob_corr_id) are returned with their recorded traffic_id."

func (t *Traffic) buildFuzzTool(opts ToolOptions) actool.CoreTool {
	prop := func(typ, desc string) map[string]any { return map[string]any{"type": typ, "description": desc} }
	ro := func(json.RawMessage) bool { return false }
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	return actool.Build(actool.Spec{
		Name:        "traffic_fuzz",
		Description: TrafficFuzzDescription,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"from_id": prop("string", "Baseline exchange id from traffic_search or traffic_sitemap"),
				"profile": prop("string", "Optional session profile name to inject auth headers/cookies"),
				"mode":    map[string]any{"type": "string", "enum": []any{"sniper", "battering_ram", "pitchfork", "cluster_bomb"}, "description": "Combination strategy"},
				"targets": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Locations to fuzz: '{{FUZZ_N}}' markers in url/header/body, 'header:Name', 'query:name', 'path', 'body', or 'body:dot.path'",
				},
				"payload_sets": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"type":   map[string]any{"type": "string", "enum": []any{"list", "int_range", "preset", "wordlist"}},
							"values": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Payload strings for type='list'; supports {{OOB}} placeholder which expands per probe to a correlated OOB FQDN"},
							"from":   prop("integer", "int_range start"),
							"to":     prop("integer", "int_range end"),
							"preset": map[string]any{"type": "string", "enum": []any{"auto", "sqli_fast", "ssti_polyglot", "ssrf_schemes", "path_traversal", "auth_bypass_headers"}},
							"name":   map[string]any{"type": "string", "enum": []any{"api-params.txt", "common-paths.txt"}, "description": "Embedded wordlist name for type='wordlist'"},
							"offset": prop("integer", "Starting line offset for type='wordlist' (default 0)"),
							"limit":  prop("integer", "Max entries to slice from wordlist (capped at 250)"),
						},
					},
					"description": "One generator per target position; list values may include {{OOB}} to test blind out-of-band callbacks",
				},
				"grep_regex":   prop("string", "Extract matching snippets into outlier results"),
				"refresh_csrf": prop("boolean", "Fetch and patch rotating CSRF tokens before each probe"),
				"force_unsafe": prop("boolean", "Fuzz endpoints the safety classifier blocks (logout, auth exchange, single-use tokens)"),
				"concurrency":  prop("integer", "Probes in flight (default 4, max 10, paced by egress.Governor)"),
				"max_requests": prop("integer", "Probe budget (default 100, hard cap 250)"),
				"task_id":      prop("string", "Optional task_id fallback when not running inside an active task context"),
			},
			"required": []any{"from_id", "mode", "targets", "payload_sets"},
		},
		ReadOnly:    ro,
		Concurrent:  ro,
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if t == nil || t.db == nil {
				return actool.Errorf("traffic store unavailable"), nil
			}
			a, err := decodeToolArgs[FuzzSpec](in)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid arguments: %v", err)), nil
			}
			if a.Profile != "" && opts.Session == nil {
				return actool.Errorf(fmt.Sprintf("session profile %q requested, but session manager is unavailable", a.Profile)), nil
			}
			report, err := t.RunFuzz(ctx, a, opts)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(report)
			return actool.Text(string(b)), nil
		},
	})
}
