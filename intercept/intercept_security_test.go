package intercept

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestInterceptLoadErrorFailsClosed(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	// Closing the DB forces ListInterceptRules/GetSetting to return an error.
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	ic := New(d)
	for _, tool := range []string{"Bash", "WebFetch", "custom_tool"} {
		if !ic.IsToolEnabled(tool) {
			t.Fatalf("IsToolEnabled(%q) = false on DB error, want fail-closed true", tool)
		}
	}
	dec, ok := ic.Match("Bash", []byte(`{"command":"ls"}`))
	if !ok || dec.Action != "ask" || dec.RuleName != "[system] intercept-load-error" {
		t.Fatalf("Match on DB error = (%+v, %v), want ask [system] intercept-load-error", dec, ok)
	}
	bdec, bok := ic.MatchBuiltin("Bash", []byte(`{"command":"ls"}`))
	if !bok || bdec.Action != "deny" || bdec.RuleName != "[system] intercept-load-error" {
		t.Fatalf("MatchBuiltin on DB error = (%+v, %v), want deny [system] intercept-load-error", bdec, bok)
	}
}

func TestCorruptedDenyOrAskRuleFailsClosed(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	// Temporarily disable existing rules so only our test rules run.
	existing, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	var reenable []int64
	for _, r := range existing {
		if r.Enabled {
			reenable = append(reenable, r.ID)
		}
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled = FALSE WHERE enabled = TRUE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range reenable {
			_, _ = d.Exec(`UPDATE intercept_rules SET enabled = TRUE WHERE id = $1`, id)
		}
	})

	var createdIDs []int64
	insertRule := func(name string, prio int, mtype, pat, action string) {
		var id int64
		if err := d.QueryRow(`
			INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
			VALUES ($1, true, $2, 'tool_input', $3, $4, $5, '', false, 60, 'deny')
			RETURNING id`, name, prio, mtype, pat, action).Scan(&id); err != nil {
			t.Fatal(err)
		}
		createdIDs = append(createdIDs, id)
	}
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE id = $1`, id)
		}
	})

	insertRule("sec-test-valid-deny", 100, "string", "forbidden-cmd", "deny")
	insertRule("sec-test-bad-allow", 90, "regex", "[unclosed-allow", "allow")
	insertRule("sec-test-bad-deny", 80, "regex", "[unclosed-deny", "deny")
	insertRule("sec-test-valid-allow", 50, "string", "safe-cmd", "allow")

	ic := New(d)

	// Valid higher-priority deny rule still takes effect.
	dec, ok := ic.Match("Bash", []byte(`{"command":"forbidden-cmd"}`))
	if !ok || dec.Action != "deny" || dec.RuleName != "sec-test-valid-deny" {
		t.Fatalf("valid higher-priority deny = (%+v, %v), want deny", dec, ok)
	}

	// Corrupted deny rule must escalate to ask instead of falling through to lower-priority allow.
	dec, ok = ic.Match("Bash", []byte(`{"command":"safe-cmd"}`))
	if !ok || dec.Action != "ask" || dec.RuleName != "sec-test-bad-deny" {
		t.Fatalf("corrupted deny fallback = (%+v, %v), want ask from sec-test-bad-deny", dec, ok)
	}
}

func TestBashCaseInsensitiveAndEscapedCommandDecoding(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "deny rm argv", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["rm"]`, Action: "deny"},
		{ID: 2, Name: "deny nmap regex", Enabled: true, Priority: 90, MatchTarget: "tool_input", MatchType: "regex", Pattern: `\bnmap\b`, Action: "deny"},
		{ID: 3, Name: "deny redir dev regex", Enabled: true, Priority: 80, MatchTarget: "tool_input", MatchType: "regex", Pattern: `>\s*/dev/sd`, Action: "deny"},
		{ID: 4, Name: "deny string marker", Enabled: true, Priority: 70, MatchTarget: "tool_input", MatchType: "string", Pattern: "secret-marker", Action: "deny"},
	})

	shouldDeny := []struct {
		name  string
		tool  string
		input string
	}{
		{"uppercase Command argv", "Bash", `{"Command":"rm -rf /tmp/x"}`},
		{"allcaps COMMAND argv", "Bash", `{"COMMAND":"rm -rf /tmp/x"}`},
		{"mixed case Monitor argv", "Monitor", `{"cOmMaNd":"rm -rf /tmp/x"}`},
		{"unicode escaped rm argv", "Bash", `{"command":"\u0072\u006d -rf /tmp/x"}`},
		{"uppercase Command regex", "Bash", `{"Command":"nmap -sV 10.0.0.1"}`},
		{"allcaps COMMAND regex", "shell_open", `{"COMMAND":"nmap -sV 10.0.0.1"}`},
		{"unicode escaped nmap regex", "Bash", `{"command":"\u006emap -sV 10.0.0.1"}`},
		{"unicode escaped string match", "Bash", `{"Command":"echo \u0073ecret-marker"}`},
		{"html chars not mangled by re-encode", "Bash", `{"Command":"echo x > /dev/sda"}`},
		{"duplicate key last wins deny", "Bash", `{"command":"ls","Command":"rm -rf /tmp/x"}`},
	}
	for _, tc := range shouldDeny {
		t.Run("deny/"+tc.name, func(t *testing.T) {
			dec, ok := ic.Match(tc.tool, []byte(tc.input))
			if !ok || dec.Action != "deny" {
				t.Fatalf("Match(%s, %s) = (%+v, %v), want deny", tc.tool, tc.input, dec, ok)
			}
		})
	}

	// Duplicate key where safe "Command" overwrites "command" must follow Go JSON last-key-wins.
	if dec, ok := ic.Match("Bash", []byte(`{"command":"rm -rf /tmp/x","Command":"ls"}`)); ok {
		t.Fatalf("overwritten duplicate command unexpectedly matched: %+v", dec)
	}
	// Non-shell tool must not invoke argv or Bash decoding.
	if dec, ok := ic.Match("WebFetch", []byte(`{"Command":"rm -rf /tmp/x"}`)); ok {
		t.Fatalf("non-shell tool unexpectedly matched: %+v", dec)
	}
}

func TestBuiltinHardenedRmFindRmtreeRules(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	ic := New(d)

	shouldDeny := []struct {
		name string
		tool string
		raw  string
	}{
		{"rm -rf", "Bash", `{"command":"rm -rf /tmp/x"}`},
		{"rm -fr", "Bash", `{"command":"rm -fr /tmp/x"}`},
		{"rm -r -f", "Bash", `{"command":"rm -r -f /tmp/x"}`},
		{"rm -f -r", "Bash", `{"command":"rm -f -r /tmp/x"}`},
		{"rm -R -f", "Bash", `{"command":"rm -R -f /tmp/x"}`},
		{"rm -f -R", "Bash", `{"command":"rm -f -R /tmp/x"}`},
		{"rm --force -r", "Bash", `{"command":"rm --force -r /tmp/x"}`},
		{"rm -r --force", "Bash", `{"command":"rm -r --force /tmp/x"}`},
		{"rm --recursive", "Bash", `{"command":"rm --recursive /tmp/x"}`},
		{"rm --no-preserve-root", "Bash", `{"command":"rm --no-preserve-root /"}`},
		{"rm split uppercase Command", "Bash", `{"Command":"rm -r -f /tmp/x"}`},
		{"rm split unicode escape", "Bash", `{"command":"\u0072\u006d -r -f /tmp/x"}`},
		{"find -delete", "Bash", `{"command":"find /tmp/work -name '*.tmp' -delete"}`},
		{"find -delete uppercase COMMAND", "Monitor", `{"COMMAND":"find . -delete"}`},
		{"python shutil.rmtree", "Bash", `{"command":"python3 -c 'import shutil; shutil.rmtree(\"/tmp/x\")'"}`},
		{"python from shutil import rmtree", "Bash", `{"command":"python -c 'from shutil import rmtree; rmtree(\"/tmp/x\")'"}`},
		{"perl -MFile::Path=rmtree", "Bash", `{"command":"perl -MFile::Path=rmtree -e 'rmtree(\"/tmp/x\")'"}`},
		{"perl use File::Path rmtree", "Bash", `{"command":"perl -e 'use File::Path qw(rmtree); rmtree(\"/tmp/x\")'"}`},
	}
	for _, tc := range shouldDeny {
		t.Run("deny/"+tc.name, func(t *testing.T) {
			dec, ok := ic.MatchBuiltin(tc.tool, []byte(tc.raw))
			if !ok || dec.Action != "deny" || !strings.HasPrefix(dec.RuleName, "[built-in]") {
				t.Fatalf("MatchBuiltin(%s, %s) = (%+v, %v), want built-in deny", tc.tool, tc.raw, dec, ok)
			}
		})
	}

	shouldAllow := []struct {
		name string
		cmd  string
	}{
		{"plain rm file", "rm file.txt"},
		{"rm -f single file", "rm -f file.txt"},
		{"rm filename containing -rf", "rm my-rf-file.txt"},
		{"rm across segment boundary", "rm foo.txt && grep -r -f patterns.txt"},
		{"find without -delete", "find . -name '*.go' -type f"},
		{"find with filename containing -delete", "find . -name 'pre-delete.txt'"},
		{"find across segment boundary", "find . -name '*.go' && echo -delete"},
		{"python benign", "python3 -c 'print(\"hello\")'"},
		{"perl benign", "perl -e 'print \"ok\\n\"'"},
		{"grep rmtree", "grep rmtree notes.txt"},
	}
	for _, tc := range shouldAllow {
		t.Run("allow/"+tc.name, func(t *testing.T) {
			in, _ := json.Marshal(map[string]string{"command": tc.cmd})
			if dec, ok := ic.MatchBuiltin("Bash", in); ok {
				t.Fatalf("MatchBuiltin(%q) unexpectedly matched: %+v", tc.cmd, dec)
			}
		})
	}
}
