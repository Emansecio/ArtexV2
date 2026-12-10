package intercept

import "testing"

func TestNoTargetToolsExemptSkillAndReadOnlyTools(t *testing.T) {
	exempt := []string{
		"Skill",
		"SearchExtraTools",
		"AskUserQuestion",
		"shell_read",
		"shell_close",
		"shell_list",
	}
	input := []byte(`{"name":"ssrf","args":"http://169.254.169.254/latest/meta-data/","url":"https://internal.corp:8443/mcp"}`)
	for _, tool := range exempt {
		if got := ExtractTargets(tool, input); len(got) != 0 {
			t.Fatalf("expected %q to extract no targets, got %+v", tool, got)
		}
	}
	// Remote-fetching and config-provisioning tools must remain gated.
	for _, gated := range []string{"install_skill", "create_mcp", "update_mcp", "create_custom_tool", "update_custom_tool"} {
		if got := ExtractTargets(gated, input); len(got) == 0 {
			t.Fatalf("expected %q to remain target-gated", gated)
		}
	}
}

func TestTrafficSuiteTargetGateClassification(t *testing.T) {
	platformTools := []string{
		"traffic_search",
		"traffic_sitemap",
		"traffic_get",
		"traffic_blob",
		"traffic_messages",
		"traffic_signals",
		"traffic_rewrite_rule",
		"traffic_oob",
	}
	input := []byte(`{"url":"https://app.example.com/api/v1/orders","host":"203.0.113.7:8443"}`)

	for _, tool := range platformTools {
		if got := ExtractTargets(tool, input); len(got) != 0 {
			t.Fatalf("expected platform traffic tool %q to extract no targets, got %+v", tool, got)
		}
		wrapped := []byte(`{"tool_name":"` + tool + `","params":` + string(input) + `}`)
		if got := ExtractTargets(executeExtraTool, wrapped); len(got) != 0 {
			t.Fatalf("expected deferred platform traffic tool %q to extract no targets, got %+v", tool, got)
		}
	}

	replayIn := []byte(`{
		"from_id":"1-0001",
		"url":"https://app.example.com/api/v1/orders",
		"csrf_source_url":"https://csrf.example.com/form",
		"json_patch":{"webhook":"http://169.254.169.254/latest/meta-data/"},
		"set_query":{"next":"https://evil-ssrf.internal/"},
		"raw_body":"http://10.0.0.1:8080/internal"
	}`)
	replayTargets := ExtractTargets("traffic_replay", replayIn)
	if len(replayTargets) != 2 || replayTargets[0].Host != "app.example.com" || replayTargets[1].Host != "csrf.example.com" {
		t.Fatalf("traffic_replay extracted %+v, want app.example.com and csrf.example.com only", replayTargets)
	}

	raceIn := []byte(`{"requests":[{"from_id":"1-0001","url":"https://race.example.com/redeem","json_patch":{"callback":"http://169.254.169.254/"}}]}`)
	raceWrapped := []byte(`{"tool_name":"traffic_race","params":` + string(raceIn) + `}`)
	if got := ExtractTargets(executeExtraTool, raceWrapped); len(got) != 1 || got[0].Host != "race.example.com" {
		t.Fatalf("traffic_race extracted %+v, want race.example.com only", got)
	}

	sessionIn := []byte(`{"action":"upsert","name":"user_a","validity_oracle":{"check_url":"http://169.254.169.254/latest/meta-data/"}}`)
	if got := ExtractTargets("traffic_session", sessionIn); len(got) != 1 || got[0].Host != "169.254.169.254" {
		t.Fatalf("traffic_session extracted %+v, want 169.254.169.254", got)
	}

	fuzzIn := []byte(`{"from_id":"1-0001","mode":"sniper","targets":["query:u"],"payload_sets":[{"type":"list","values":["http://169.254.169.254/latest/meta-data/","http://127.0.0.1:8080/admin"]}]}`)
	for _, tool := range []string{"traffic_fuzz", "traffic_ws_send", "traffic_auth_matrix", "traffic_token_entropy"} {
		if got := ExtractTargets(tool, fuzzIn); len(got) != 0 {
			t.Fatalf("expected runtime-gated tool %q to ignore payload URLs, got %+v", tool, got)
		}
	}
}

func TestBountyProgramLookupDeclaresNoTarget(t *testing.T) {
	input := []byte(`{"host":"https://payments.acme.com/api","program":"acme"}`)
	if got := ExtractTargets("bounty_program_lookup", input); len(got) != 0 {
		t.Fatalf("expected bounty_program_lookup to extract no targets, got %+v", got)
	}
	wrapped := []byte(`{"tool_name":"bounty_program_lookup","params":` + string(input) + `}`)
	if got := ExtractTargets(executeExtraTool, wrapped); len(got) != 0 {
		t.Fatalf("expected deferred bounty_program_lookup to extract no targets, got %+v", got)
	}
}
