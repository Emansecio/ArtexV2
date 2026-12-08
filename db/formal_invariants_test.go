package db

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDSLFormalInvariants_MaxTermsCap(t *testing.T) {
	// Exactly dslMaxTerms leaf terms is accepted.
	okTerms := make([]string, dslMaxTerms)
	for i := range okTerms {
		okTerms[i] = "a"
	}
	okQuery := strings.Join(okTerms, " OR ")
	if err := ValidateDSL(okQuery); err != nil {
		t.Fatalf("expected %d terms to succeed, got error: %v", dslMaxTerms, err)
	}

	// dslMaxTerms+1 terms is rejected to prevent clause amplification DoS.
	tooMany := okQuery + " OR a"
	if err := ValidateDSL(tooMany); err == nil {
		t.Fatalf("expected %d terms to be rejected", dslMaxTerms+1)
	}

	// A 4 KiB "a OR a OR ..." payload must be rejected before SQL generation.
	var sb strings.Builder
	for sb.Len()+6 <= dslMaxLen {
		if sb.Len() > 0 {
			sb.WriteString(" OR ")
		}
		sb.WriteString("a")
	}
	if err := ValidateDSL(sb.String()); err == nil {
		t.Fatalf("expected 4 KiB amplification payload (%d bytes) to be rejected", sb.Len())
	}
}

func TestDSLFormalInvariants_NullSafeNotEqualsAndEscapedWildcards(t *testing.T) {
	// Unit-level SQL verification.
	node, err := ParseDSL(`page_title!=admin`)
	if err != nil {
		t.Fatal(err)
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "page_title IS NULL OR page_title NOT ILIKE") || !strings.Contains(where, `ESCAPE '\'`) {
		t.Fatalf("string != must be NULL-safe and specify ESCAPE: %s", where)
	}
	if len(args) != 1 || args[0] != "%admin%" {
		t.Fatalf("args = %v, want [%%admin%%]", args)
	}

	// Behavioural PostgreSQL verification.
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("dslinv%d.invalid", stamp)

	type seedRow struct {
		domain string
		title  *string
		techs  []string
	}
	strPtr := func(s string) *string { return &s }
	rows := []seedRow{
		{"null." + root, nil, []string{}},
		{"pct-lit." + root, strPtr("100% legit"), []string{"100%tech"}},
		{"pct-other." + root, strPtr("1000 legit"), []string{"1000tech"}},
		{"under-lit." + root, strPtr("foo_bar"), []string{}},
		{"under-other." + root, strPtr("fooXbar"), []string{}},
		{"slash-lit." + root, strPtr(`a\b`), []string{}},
		{"slash-other." + root, strPtr("ab"), []string{}},
		{"admin." + root, strPtr("Admin Panel"), []string{}},
	}
	ids := make([]int64, 0, len(rows))
	idByDomain := map[string]int64{}
	for _, r := range rows {
		var id int64
		if err := d.QueryRow(`
			INSERT INTO assets(type, domain, root_domain, page_title, technologies, last_seen)
			VALUES ('service', $1, $2, $3, $4, now())
			RETURNING id`,
			r.domain, root, r.title, r.techs,
		).Scan(&id); err != nil {
			t.Fatalf("seed %s: %v", r.domain, err)
		}
		ids = append(ids, id)
		idByDomain[r.domain] = id
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE id = ANY($1::bigint[])`, ids)
	})

	queryDomains := func(dsl string) map[string]bool {
		t.Helper()
		got, err := assets.QueryDSL(dsl, "", 0, 100, 0)
		if err != nil {
			t.Fatalf("QueryDSL(%q): %v", dsl, err)
		}
		out := make(map[string]bool, len(got))
		for _, a := range got {
			out[a.Domain] = true
		}
		return out
	}

	// 1. NULL-safe string != must keep NULL page_title rows and exclude "Admin Panel".
	got := queryDomains(fmt.Sprintf(`root_domain==%s AND page_title!=Admin`, root))
	if !got["null."+root] {
		t.Fatalf("page_title!=Admin dropped NULL page_title row; got=%v", got)
	}
	if !got["pct-lit."+root] {
		t.Fatalf("page_title!=Admin dropped non-matching non-NULL row; got=%v", got)
	}
	if got["admin."+root] {
		t.Fatalf("page_title!=Admin failed to exclude matching row; got=%v", got)
	}
	cnt, err := assets.CountDSL(fmt.Sprintf(`root_domain==%s AND page_title!=Admin`, root), "", 0)
	if err != nil || cnt != len(rows)-1 {
		t.Fatalf("CountDSL NULL-safe != got %d (err=%v), want %d", cnt, err, len(rows)-1)
	}

	// 2. Literal '%' must not act as wildcard.
	got = queryDomains(fmt.Sprintf(`root_domain==%s AND page_title="100%%"`, root))
	if !got["pct-lit."+root] || got["pct-other."+root] {
		t.Fatalf("literal %% matched wrong rows: %v", got)
	}

	// 3. Literal '_' must not act as single-char wildcard.
	got = queryDomains(fmt.Sprintf(`root_domain==%s AND page_title=foo_bar`, root))
	if !got["under-lit."+root] || got["under-other."+root] {
		t.Fatalf("literal _ matched wrong rows: %v", got)
	}

	// 4. Literal '\' must be escaped properly.
	got = queryDomains(fmt.Sprintf(`root_domain==%s AND page_title="a\b"`, root))
	if !got["slash-lit."+root] || got["slash-other."+root] {
		t.Fatalf("literal \\ matched wrong rows: %v", got)
	}

	// 5. Bare-text and array field ILIKE must also escape wildcards.
	got = queryDomains(fmt.Sprintf(`root_domain==%s AND "100%%"`, root))
	if !got["pct-lit."+root] || got["pct-other."+root] {
		t.Fatalf("bare-text literal %% matched wrong rows: %v", got)
	}
	got = queryDomains(fmt.Sprintf(`root_domain==%s AND tech="100%%"`, root))
	if !got["pct-lit."+root] || got["pct-other."+root] {
		t.Fatalf("array tech literal %% matched wrong rows: %v", got)
	}
}

func TestActivityOutboxFormalInvariants_StrictFIFOAndPoisonDrop(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("outbox-fifo", "fifo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)

	// Row 1 references a nonexistent exploration_nodes.id -> fails FK on activity.node_id.
	badNodeID := int64(9_000_000_000_777)
	if err := es.EnqueueActivity(Activity{NodeID: &badNodeID, Worker: "w", Kind: "text", Summary: "row-1-stuck"}, "bad node fk"); err != nil {
		t.Fatal(err)
	}
	if err := es.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "row-2-valid"}, "queued"); err != nil {
		t.Fatal(err)
	}
	if err := es.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "row-3-valid"}, "queued"); err != nil {
		t.Fatal(err)
	}

	// Attempts 1..4: row 1 fails transiently; rows 2 and 3 MUST stay queued behind it (strict FIFO).
	for attempt := 1; attempt < activityOutboxMaxAttempts; attempt++ {
		n, err := es.FlushActivityOutbox()
		if err != nil || n != 0 {
			t.Fatalf("attempt %d: n=%d err=%v, want 0, nil", attempt, n, err)
		}
		var actCount, outboxCount, attempts int
		if err := d.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1`, expID).Scan(&actCount); err != nil {
			t.Fatal(err)
		}
		if err := d.QueryRow(`SELECT count(*), min(attempts) FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&outboxCount, &attempts); err != nil {
			t.Fatal(err)
		}
		if actCount != 0 || outboxCount != 3 {
			t.Fatalf("attempt %d: FIFO violated: activity=%d outbox=%d (want 0 and 3)", attempt, actCount, outboxCount)
		}
	}

	// Attempt 5: row 1 hits activityOutboxMaxAttempts and is dropped as poison;
	// rows 2 and 3 proceed in strict FIFO order.
	n, err := es.FlushActivityOutbox()
	if err != nil || n != 2 {
		t.Fatalf("attempt %d: n=%d err=%v, want 2, nil", activityOutboxMaxAttempts, n, err)
	}
	rows, err := d.Query(`SELECT summary FROM activity WHERE exploration_id=$1 ORDER BY id`, expID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		got = append(got, s)
	}
	if strings.Join(got, ",") != "row-2-valid,row-3-valid" {
		t.Fatalf("replayed order = %v, want [row-2-valid row-3-valid]", got)
	}

	// Corrupt non-object JSONB payload must be discarded without blocking valid rows.
	if _, err := d.Exec(`INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, '[]'::jsonb, 'corrupt')`, expID); err != nil {
		t.Fatal(err)
	}
	if err := es.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "after-corrupt"}, "queued"); err != nil {
		t.Fatal(err)
	}
	n, err = es.FlushActivityOutbox()
	if err != nil || n != 1 {
		t.Fatalf("flush after corrupt payload: n=%d err=%v, want 1, nil", n, err)
	}
	var remaining int
	if err := d.QueryRow(`SELECT count(*) FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("remaining outbox rows = %d, want 0", remaining)
	}
}

func TestActivityOutboxFormalInvariants_ConcurrentFlushSerialization(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	expID, err := d.CreateExploration("outbox-concurrent", "concurrent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)

	const total = 50
	for i := 0; i < total; i++ {
		if err := es.EnqueueActivity(Activity{
			Worker:  "w",
			Kind:    "text",
			Summary: fmt.Sprintf("seq-%02d", i),
			Detail:  "payload",
		}, "hiccup"); err != nil {
			t.Fatal(err)
		}
	}

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	totalStored := 0
	var firstErr error
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			n, err := es.FlushActivityOutbox()
			mu.Lock()
			totalStored += n
			if err != nil && firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()

	if firstErr != nil {
		t.Fatalf("concurrent flush error: %v", firstErr)
	}
	if totalStored != total {
		t.Fatalf("totalStored = %d, want %d (duplicate or missed replay)", totalStored, total)
	}

	rows, err := d.Query(`SELECT summary FROM activity WHERE exploration_id=$1 ORDER BY id`, expID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	i := 0
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf("seq-%02d", i)
		if s != want {
			t.Fatalf("activity[%d] = %q, want %q (FIFO order broken under concurrency)", i, s, want)
		}
		i++
	}
	if i != total {
		t.Fatalf("activity rows = %d, want %d", i, total)
	}

	// Concurrent flushes on a stuck row must serialize attempt increments (no lost updates).
	const missingExp = int64(9_000_000_000_099)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, missingExp) })
	stuck := d.Exploration(missingExp)
	if err := stuck.EnqueueActivity(Activity{Worker: "w", Kind: "text", Summary: "stuck"}, "no parent"); err != nil {
		t.Fatal(err)
	}
	const concurrentFlushes = activityOutboxMaxAttempts - 1
	start2 := make(chan struct{})
	for range concurrentFlushes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start2
			_, _ = stuck.FlushActivityOutbox()
		}()
	}
	close(start2)
	wg.Wait()

	var attempts int
	if err := d.QueryRow(`SELECT attempts FROM activity_outbox WHERE exploration_id=$1`, missingExp).Scan(&attempts); err != nil {
		t.Fatalf("query stuck row attempts: %v", err)
	}
	if attempts != concurrentFlushes {
		t.Fatalf("attempts = %d after %d concurrent flushes, want %d (lost update race)", attempts, concurrentFlushes, concurrentFlushes)
	}
}

func TestCompiledAssetGateFormalEquivalenceAndMutationSafety(t *testing.T) {
	// Reference unoptimized matcher matching exact legacy semantics.
	refMatch := func(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			p := strings.TrimSpace(r.Pattern)
			if p == "" {
				continue
			}
			switch r.Kind {
			case "exact_domain":
				kp := DomainKey(p)
				for _, d := range domains {
					if kp != "" && DomainKey(d) == kp {
						return r, d, true
					}
				}
			case "exact_ip":
				pip := net.ParseIP(p)
				for _, ip := range ips {
					tip := strings.TrimSpace(ip)
					if pip != nil {
						if cip := net.ParseIP(tip); cip != nil {
							if pip.Equal(cip) {
								return r, ip, true
							}
							continue
						}
					}
					if tip == p {
						return r, ip, true
					}
				}
			case "exact_url":
				for _, u := range urls {
					if strings.TrimSpace(u) == p {
						return r, u, true
					}
				}
			case "fuzzy_domain":
				lp := strings.ToLower(p)
				for _, d := range domains {
					if d != "" && strings.Contains(strings.ToLower(d), lp) {
						return r, d, true
					}
				}
			case "fuzzy_ip":
				for _, ip := range ips {
					if ip != "" && strings.Contains(ip, p) {
						return r, ip, true
					}
				}
			case "fuzzy_url":
				lp := strings.ToLower(p)
				for _, u := range urls {
					if u != "" && strings.Contains(strings.ToLower(u), lp) {
						return r, u, true
					}
				}
			case "cidr":
				_, ipnet, err := net.ParseCIDR(p)
				if err != nil {
					continue
				}
				for _, ip := range ips {
					if pip := net.ParseIP(strings.TrimSpace(ip)); pip != nil && ipnet.Contains(pip) {
						return r, ip, true
					}
				}
			}
		}
		return AssetInterceptRule{}, "", false
	}

	rules := []AssetInterceptRule{
		{ID: 1, Enabled: false, Kind: "exact_domain", Pattern: "disabled.example.com"},
		{ID: 2, Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov.cn", Note: "gov"},
		{ID: 3, Enabled: true, Kind: "exact_domain", Pattern: "portal.gov.cn", Note: "exact-after-fuzzy"},
		{ID: 4, Enabled: true, Kind: "exact_ip", Pattern: "2001:0db8::1"},
		{ID: 5, Enabled: true, Kind: "exact_ip", Pattern: "192.0.2.10"},
		{ID: 6, Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/8"},
		{ID: 7, Enabled: true, Kind: "cidr", Pattern: "2001:db8:abcd::/48"},
		{ID: 8, Enabled: true, Kind: "exact_url", Pattern: "https://target.example/secret"},
		{ID: 9, Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"},
		{ID: 10, Enabled: true, Kind: "fuzzy_ip", Pattern: "198.51.100."},
	}

	cases := []struct {
		domains, ips, urls []string
	}{
		{[]string{"PORTAL.GOV.CN."}, nil, nil}, // first-rule-wins: fuzzy #2 beats exact #3
		{[]string{"disabled.example.com"}, nil, nil},
		{nil, []string{"2001:db8::1"}, nil},
		{nil, []string{"::ffff:192.0.2.10"}, nil},
		{nil, []string{"10.42.1.9"}, nil},
		{nil, []string{"::ffff:10.42.1.9"}, nil},
		{nil, []string{"2001:db8:abcd::beef"}, nil},
		{nil, []string{"198.51.100.77"}, nil},
		{nil, nil, []string{"https://target.example/secret"}},
		{nil, nil, []string{"https://target.example/ADMIN/panel"}},
		{[]string{"safe.example.org"}, []string{"203.0.113.5"}, []string{"https://safe.example.org/"}},
	}

	compiled := CompileAssetInterceptRules(rules)
	for i, tc := range cases {
		wr, wv, wok := refMatch(rules, tc.domains, tc.ips, tc.urls)
		gr, gv, gok := MatchAssetInterceptRules(rules, tc.domains, tc.ips, tc.urls)
		cr, cv, cok := compiled.Match(tc.domains, tc.ips, tc.urls)
		if gok != wok || gr.ID != wr.ID || gv != wv {
			t.Fatalf("case %d MatchAssetInterceptRules = (%d,%q,%v), want (%d,%q,%v)", i, gr.ID, gv, gok, wr.ID, wv, wok)
		}
		if cok != wok || cr.ID != wr.ID || cv != wv {
			t.Fatalf("case %d Compiled.Match = (%d,%q,%v), want (%d,%q,%v)", i, cr.ID, cv, cok, wr.ID, wv, wok)
		}
	}

	// In-place slice mutation must invalidate the internal cache immediately.
	mutRules := []AssetInterceptRule{
		{ID: 1, Enabled: true, Kind: "exact_domain", Pattern: "mut.example.com"},
	}
	if dec := EvaluateAssetGate(mutRules, nil, []string{"mut.example.com"}, nil, nil); dec.Allowed {
		t.Fatal("expected initial rule to block")
	}
	mutRules[0].Enabled = false
	if dec := EvaluateAssetGate(mutRules, nil, []string{"mut.example.com"}, nil, nil); !dec.Allowed {
		t.Fatalf("in-place Enabled=false mutation used stale cache: %+v", dec)
	}
	mutRules[0].Enabled = true
	mutRules[0].Pattern = "other.example.com"
	if dec := EvaluateAssetGate(mutRules, nil, []string{"mut.example.com"}, nil, nil); !dec.Allowed {
		t.Fatalf("in-place Pattern mutation used stale cache: %+v", dec)
	}
	if dec := EvaluateAssetGate(mutRules, nil, []string{"other.example.com"}, nil, nil); dec.Allowed {
		t.Fatalf("in-place Pattern mutation failed to block new pattern")
	}
}
