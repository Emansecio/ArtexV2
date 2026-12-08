package db

import (
	"fmt"
	"testing"
)

func BenchmarkEvaluateAssetGateBatch(b *testing.B) {
	blockRules := make([]AssetInterceptRule, 0, 40)
	for i := 0; i < 15; i++ {
		blockRules = append(blockRules, AssetInterceptRule{ID: int64(i + 1), Kind: "exact_domain", Pattern: fmt.Sprintf("blocked-%02d.gov.example", i), Enabled: true})
	}
	for i := 0; i < 15; i++ {
		blockRules = append(blockRules, AssetInterceptRule{ID: int64(i + 16), Kind: "cidr", Pattern: fmt.Sprintf("10.%d.0.0/16", i+10), Enabled: true})
	}
	for i := 0; i < 10; i++ {
		blockRules = append(blockRules, AssetInterceptRule{ID: int64(i + 31), Kind: "fuzzy_domain", Pattern: fmt.Sprintf(".restricted-%02d.internal", i), Enabled: true})
	}
	allowRules := []AssetInterceptRule{
		{ID: 100, Kind: "fuzzy_domain", Pattern: ".target.example", Enabled: true},
		{ID: 101, Kind: "cidr", Pattern: "198.51.100.0/24", Enabled: true},
	}
	type candidate struct {
		domains []string
		ips     []string
		urls    []string
	}
	cands := make([]candidate, 500)
	for i := range cands {
		cands[i] = candidate{
			domains: []string{fmt.Sprintf("api-%d.target.example", i)},
			ips:     []string{fmt.Sprintf("198.51.100.%d", (i%250)+1)},
			urls:    []string{fmt.Sprintf("https://api-%d.target.example/v1/items", i)},
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, c := range cands {
			dec := EvaluateAssetGate(blockRules, allowRules, c.domains, c.ips, c.urls)
			if !dec.Allowed {
				b.Fatalf("expected allowed, got %s", dec.Reason)
			}
		}
	}
}

func BenchmarkFlushActivityOutboxPG(b *testing.B) {
	dsn, _, err := DSN()
	if err != nil {
		b.Skipf("no database config (%v) - skipping", err)
	}
	d, err := Open(dsn)
	if err != nil {
		b.Skipf("postgres unavailable (%v) - skipping", err)
	}
	b.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("bench-outbox", "bench")
	if err != nil {
		b.Fatalf("create exploration: %v", err)
	}
	es := d.Exploration(expID)
	b.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity_outbox WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM activities WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		for j := 0; j < 200; j++ {
			if err := es.EnqueueActivity(Activity{
				Kind:    "info",
				Summary: fmt.Sprintf("outbox item %d", j),
				Detail:  "bench detail payload",
			}, "db hiccup"); err != nil {
				b.Fatalf("enqueue: %v", err)
			}
		}
		b.StartTimer()
		n, err := es.FlushActivityOutbox()
		if err != nil || n != 200 {
			b.Fatalf("flush: n=%d err=%v", n, err)
		}
	}
}
