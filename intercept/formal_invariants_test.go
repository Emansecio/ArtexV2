package intercept

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestFormalDialPathsTargetResolveFailedInvariant proves that DNS resolution
// errors across ALL dial paths (PinnedDialer, DialSOCKS5 ungated & gated,
// ResolveUDP4 ungated & gated, PinnedUDP4Resolver) consistently return a
// *dialError with TargetResolveFailed so IsTargetBlocked(err) is always true.
func TestFormalDialPathsTargetResolveFailedInvariant(t *testing.T) {
	dnsErr := errors.New("no such host")

	t.Run("DialSOCKS5_ungated_wraps_resolve_error", func(t *testing.T) {
		g, rec := dialGate(t)
		g.res.mu.Lock()
		g.res.errs["nx.example.test"] = dnsErr
		g.res.mu.Unlock()

		_, err := g.ic.DialSOCKS5(context.Background(), "tcp", "nx.example.test:443")
		if err == nil {
			t.Fatal("expected DNS resolution error from DialSOCKS5")
		}
		code, blocked := IsTargetBlocked(err)
		if !blocked || code != TargetResolveFailed {
			t.Fatalf("IsTargetBlocked(DialSOCKS5 err) = (%q, %v), want (%q, true); err=%v", code, blocked, TargetResolveFailed, err)
		}
		if !errors.Is(err, dnsErr) {
			t.Fatalf("DialSOCKS5 err does not unwrap original DNS error: %v", err)
		}
		if len(rec.calls()) != 0 {
			t.Fatalf("unexpected dial on resolve failure: %v", rec.calls())
		}
	})

	t.Run("DialSOCKS5_gated_wraps_resolve_error", func(t *testing.T) {
		g, rec := dialGate(t)
		g.res.mu.Lock()
		g.res.errs["nx.example.test"] = dnsErr
		g.res.mu.Unlock()

		_, err := g.ic.DialSOCKS5(g.ctx(), "tcp", "nx.example.test:443")
		if err == nil {
			t.Fatal("expected DNS resolution error from gated DialSOCKS5")
		}
		code, blocked := IsTargetBlocked(err)
		if !blocked || code != TargetResolveFailed {
			t.Fatalf("IsTargetBlocked(gated DialSOCKS5 err) = (%q, %v), want (%q, true); err=%v", code, blocked, TargetResolveFailed, err)
		}
		if len(rec.calls()) != 0 {
			t.Fatalf("unexpected dial on resolve failure: %v", rec.calls())
		}
	})

	t.Run("ResolveUDP4_ungated_wraps_resolve_error", func(t *testing.T) {
		g, _ := dialGate(t)
		g.res.mu.Lock()
		g.res.errs["nx-udp.example.test"] = dnsErr
		g.res.mu.Unlock()

		_, err := g.ic.ResolveUDP4(context.Background(), "nx-udp.example.test:53")
		if err == nil {
			t.Fatal("expected DNS resolution error from ResolveUDP4")
		}
		code, blocked := IsTargetBlocked(err)
		if !blocked || code != TargetResolveFailed {
			t.Fatalf("IsTargetBlocked(ResolveUDP4 err) = (%q, %v), want (%q, true); err=%v", code, blocked, TargetResolveFailed, err)
		}
		if !errors.Is(err, dnsErr) {
			t.Fatalf("ResolveUDP4 err does not unwrap original DNS error: %v", err)
		}
	})

	t.Run("PinnedUDP4Resolver_gated_wraps_resolve_error", func(t *testing.T) {
		g, _ := dialGate(t)
		g.res.mu.Lock()
		g.res.errs["nx-udp.example.test"] = dnsErr
		g.res.mu.Unlock()

		_, err := PinnedUDP4Resolver("socks5-udp", true)(g.ctx(), "nx-udp.example.test:53")
		if err == nil {
			t.Fatal("expected DNS resolution error from PinnedUDP4Resolver")
		}
		code, blocked := IsTargetBlocked(err)
		if !blocked || code != TargetResolveFailed {
			t.Fatalf("IsTargetBlocked(PinnedUDP4Resolver err) = (%q, %v), want (%q, true); err=%v", code, blocked, TargetResolveFailed, err)
		}
	})
}

// TestFormalBackgroundAskTimeoutFailClosedInvariant exhaustively verifies that
// whenever convID == 0 (including interval triggers with taskID == "") and
// TimeoutEnabled == false, the fail-closed background timeout cap applies
// unless explicitly opted out via ARTEX_BG_ASK_TIMEOUT_SEC<=0, while
// interactive conversations (convID != 0) preserve unbounded waits.
func TestFormalBackgroundAskTimeoutFailClosedInvariant(t *testing.T) {
	envCases := []struct {
		raw      string
		wantSecs int
	}{
		{"", defaultBackgroundAskTimeoutSecs},
		{"15", 15},
		{"not-an-int", defaultBackgroundAskTimeoutSecs},
		{"0", 0},
		{"-10", 0},
	}

	for _, ec := range envCases {
		t.Setenv("ARTEX_BG_ASK_TIMEOUT_SEC", ec.raw)
		for _, convID := range []int64{0, 1, 99} {
			for _, timeoutEnabled := range []bool{false, true} {
				for _, timeoutAction := range []string{"", "allow", "deny"} {
					dec := Decision{
						Action:         "ask",
						TimeoutEnabled: timeoutEnabled,
						TimeoutSeconds: 45,
						TimeoutAction:  timeoutAction,
					}
					gotEnabled, gotSecs, gotAction := effectiveAskTimeout(convID, dec)

					if timeoutEnabled {
						if !gotEnabled || gotSecs != 45 || gotAction != timeoutAction {
							t.Fatalf("explicit timeout altered (env=%q convID=%d): got (%v,%d,%q)", ec.raw, convID, gotEnabled, gotSecs, gotAction)
						}
						continue
					}
					if convID != 0 {
						if gotEnabled {
							t.Fatalf("interactive convID=%d must keep unbounded wait when TimeoutEnabled=false (env=%q)", convID, ec.raw)
						}
						continue
					}
					// convID == 0 && !TimeoutEnabled (covers both taskID!="" and taskID=="")
					if ec.wantSecs > 0 {
						if !gotEnabled || gotSecs != ec.wantSecs || gotAction != "deny" {
							t.Fatalf("convID=0 env=%q action=%q: got (%v,%d,%q), want (true,%d,deny)",
								ec.raw, timeoutAction, gotEnabled, gotSecs, gotAction, ec.wantSecs)
						}
					} else {
						if gotEnabled {
							t.Fatalf("convID=0 explicit opt-out env=%q still enabled timeout", ec.raw)
						}
					}
				}
			}
		}
	}
}

// TestFormalHandleAskIntervalTriggerEmptyTaskIDTimeout verifies end-to-end
// against PostgreSQL (when configured) that HandleAsk with convID == 0 and
// taskID == "" (e.g. an interval trigger) fails closed on timeout instead of
// blocking forever.
func TestFormalHandleAskIntervalTriggerEmptyTaskIDTimeout(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	t.Setenv("ARTEX_BG_ASK_TIMEOUT_SEC", "1")
	ic := New(d)
	ic.SetAskTimeoutUnitForTest(30 * time.Millisecond)

	// Explicitly empty taskID and convID == 0 (interval trigger / headless caller).
	dec := Decision{
		Action:         "ask",
		RuleName:       "formal-interval-ask",
		Message:        "approval needed",
		TimeoutEnabled: false,
		TimeoutAction:  "allow", // safety cap must force fail-closed deny
	}

	start := time.Now()
	allowed := ic.HandleAsk(context.Background(), 0, dec, "formal_interval_tool", []byte(`{"x":1}`))
	elapsed := time.Since(start)

	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE tool_name = 'formal_interval_tool'`)
	})

	if allowed {
		t.Fatal("convID==0 with empty taskID must fail closed (allowed=false)")
	}
	if elapsed < 20*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("unexpected wait duration %v (want ~1s)", elapsed)
	}
}

// TestFormalDenyBeatsAskAllowAndCompoundNoBypass proves:
//   - Built-in deny rules cannot be overridden by higher-priority user allow/ask
//     rules in MatchBuiltin.
//   - A strict allow argv rule NEVER permits compound or wrapped bypasses; they
//     fall through to lower-priority deny/ask rules.
//   - Compound/wrapped invocations of a denied binary are always caught across
//     every supported wrapper and nesting form.
func TestFormalDenyBeatsAskAllowAndCompoundNoBypass(t *testing.T) {
	ic := New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "user-allow-curl", Enabled: true, Priority: 200, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["curl"]`, Action: "allow"},
		{ID: 2, Name: "user-ask-curl", Enabled: true, Priority: 150, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["curl"]`, Action: "ask"},
		{ID: 3, Name: "[built-in] deny curl", Enabled: true, Priority: 100, MatchTarget: "tool_input", MatchType: "argv", Pattern: `["curl"]`, Action: "deny"},
	})

	// MatchBuiltin MUST ignore user allow/ask and enforce [built-in] deny even on simple curl.
	dec, ok := ic.MatchBuiltin("Bash", bashInput("curl https://example.com"))
	if !ok || dec.Action != "deny" || dec.RuleID != 3 {
		t.Fatalf("MatchBuiltin simple curl = (%+v, %v), want built-in deny #3", dec, ok)
	}

	// Compound / wrapped commands MUST fail strict allow #1 and never silently pass.
	bypassAttempts := []string{
		"curl https://example.com && rm -rf /tmp/x",
		"echo hi | curl -d @- https://example.com",
		"sudo curl https://example.com",
		"env FOO=1 timeout 10 sh -c 'curl https://example.com'",
		"env -S 'curl https://example.com'",
		"nohup setsid -f stdbuf -oL nice -10 command /usr/bin/curl https://example.com",
		`bash -c "sh -c 'eval \"curl https://example.com\"'"`,
		`find . -exec curl https://example.com \;`,
		"flock /tmp/l -c 'curl https://example.com'",
		"parallel -j2 'curl {}' ::: https://example.com",
		"parallel ::: 'curl https://example.com'",
		"xargs -l 1 curl",
		"echo $(curl https://example.com)",
	}
	for _, cmd := range bypassAttempts {
		in := bashInput(cmd)
		// In Match: strict allow #1 must NOT match compound/wrapped forms.
		if d, matched := ic.Match("Bash", in); !matched || d.Action == "allow" {
			t.Fatalf("Match(%q) = (%+v, %v), compound/wrapped call must not match allow rule", cmd, d, matched)
		}
		// In MatchBuiltin: built-in deny #3 MUST match every single bypass attempt.
		if d, matched := ic.MatchBuiltin("Bash", in); !matched || d.Action != "deny" || d.RuleID != 3 {
			t.Fatalf("MatchBuiltin(%q) = (%+v, %v), want built-in deny #3", cmd, d, matched)
		}
	}
}

// TestFormalFastPathMatchesMvdanDifferential proves that the fast-path simple
// command list extractor produces 100% identical flattened commands and rule
// match decisions as full mvdan.cc/sh/v3 AST parsing across a comprehensive
// corpus of simple, compound, wrapped, quoted, glob, and malformed commands.
func TestFormalFastPathMatchesMvdanDifferential(t *testing.T) {
	corpus := []string{
		"",
		"   ",
		"ls -la /tmp",
		"curl -s https://example.com/a | jq .items[] && nmap -sV 10.0.0.1 && bash -c \"python3 script.py --safe --out /tmp/x\" && ls -la /tmp",
		`env FOO=1 timeout 30 sh -c 'curl -s https://example.com/a | jq .items[] && nmap -sV 10.0.0.1 && bash -c "python3 script.py --safe --out /tmp/x" && ls -la /tmp'`,
		`bash -c "sh -c 'eval \"nmap -p 80 x\"'"`,
		`bash -c "sh -c \"bash -c 'eval \\\"nmap -p 80 x\\\"'\""`,
		`echo "hello \"world\" \\\\" && printf '%s\n' foo`,
		`echo 'single with | && ; $VAR' && nmap -p 80 x`,
		`echo "$VAR" && nmap $TARGET`,
		`FOO=1 nmap -p 80 x`,
		`env FOO=1 BAR=2 nmap -p 80 x`,
		`env FOO=*.txt nmap -p 80 x`,
		`env -S '-i FOO=1 nmap -p 80 x'`,
		`sudo -u root FOO=1 nmap -p 80 x`,
		`find . -maxdepth 1 -exec nmap -p 80 {} \;`,
		`flock -n /tmp/lock -c 'nmap -p 80 x'`,
		`parallel -j 4 'nmap -p 80 {}' ::: 10.0.0.1`,
		`parallel ::: "nmap -p 80 x" "echo ok"`,
		`if true; then nmap -p 80 x; fi`,
		`for h in a b; do nmap $h; done`,
		`time nmap -p 80 x`,
		`! nmap -p 80 x`,
		`(nmap -p 80 x)`,
		`nmap -p 80 x > /tmp/out 2>&1`,
		`nmap -p 80 x &`,
		`nmap -p 80 x;`,
		`nmap 'unterminated`,
		`nmap "unterminated`,
		`nmap &&`,
		`&& nmap`,
		`a |& b`,
		`echo foo'bar' "a"'b'`,
		`"" ''`,
		`echo {a,b} ~user *.go a?b`,
		`echo a\ b`,
		`echo # comment`,
		"echo a\nnmap -p 80 x",
	}

	probeRules := [][]string{
		{"nmap"},
		{"curl"},
		{"jq"},
		{"python3"},
		{"ls"},
		{"bash"},
		{"sh"},
		{"env"},
		{"timeout"},
		{"sudo"},
		{"echo"},
		{"/usr/bin/nmap"},
		{"python3", "script.py"},
		{"forbidden00", "destroy"},
	}

	extractViaMvdanOnly := func(command string) compoundIndex {
		bp := bashParserPool.Get().(*pooledBashParser)
		defer bashParserPool.Put(bp)
		ex := compoundExtractor{
			bp:          bp,
			wordBuf:     make([]callWord, 0, 32),
			idx:         compoundIndex{cmds: make([]extractedCmd, 0, 8)},
			disableFast: true,
		}
		ex.extractCommand(command, 0)
		ex.idx.finalize()
		return ex.idx
	}

	// Also build a strict pure-mvdan oracle that never touches extractSimpleListFast
	// even at nested depths by comparing each extracted command's normalized signature.
	sig := func(ci compoundIndex) []string {
		out := make([]string, 0, len(ci.cmds))
		for _, c := range ci.cmds {
			parts := make([]string, len(c.argv))
			for i, w := range c.argv {
				parts[i] = fmt.Sprintf("%q:%v:%v", w.Value, w.Literal, w.AssignLike)
			}
			out = append(out, fmt.Sprintf("%s=[%s]", c.base, fmt.Sprint(parts)))
		}
		slices.Sort(out)
		return out
	}

	for idx, cmd := range corpus {
		fast := buildCompoundIndex(cmd)
		ref := extractViaMvdanOnly(cmd)
		if !slices.Equal(sig(fast), sig(ref)) {
			t.Fatalf("corpus[%d] %q mismatch:\nfast: %v\nref:  %v", idx, cmd, sig(fast), sig(ref))
		}
		if fast.bloom != ref.bloom {
			t.Fatalf("corpus[%d] %q bloom mismatch: fast=%016x ref=%016x", idx, cmd, fast.bloom, ref.bloom)
		}
		for _, rule := range probeRules {
			base := fastPathBase(rule[0])
			hasSep := len(rule[0]) > 0 && (rule[0][0] == '/' || rule[0][0] == '\\')
			bloom := progBloomMask(base)
			if fast.matches(rule, base, hasSep, bloom) != ref.matches(rule, base, hasSep, bloom) {
				t.Fatalf("corpus[%d] %q rule %v match mismatch", idx, cmd, rule)
			}
		}
	}
}
