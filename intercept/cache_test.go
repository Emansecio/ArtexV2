package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TRAFFIC-007: loadLocked must cache a non-nil empty slice when zero rules are
// enabled so subsequent rules() calls hit the in-memory cache instead of
// re-querying the database on every call.
func TestLoadLockedCachesEmptyEnabledRuleSet(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("ARTEX_PG_DSN not configured")
	}
	adminDB, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { adminDB.Close() })

	existing, err := adminDB.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	var reenable []int64
	for _, r := range existing {
		if r.Enabled {
			reenable = append(reenable, r.ID)
		}
	}
	if _, err := adminDB.Exec(`UPDATE intercept_rules SET enabled = FALSE WHERE enabled = TRUE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, id := range reenable {
			_, _ = adminDB.Exec(`UPDATE intercept_rules SET enabled = TRUE WHERE id = $1`, id)
		}
	})

	testDB, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ic := New(testDB)

	rules, err := ic.rules()
	if err != nil {
		testDB.Close()
		t.Fatalf("initial rules(): %v", err)
	}
	if len(rules) != 0 {
		testDB.Close()
		t.Fatalf("expected 0 enabled rules, got %d", len(rules))
	}
	ic.mu.RLock()
	cachedNil := ic.cached == nil
	ic.mu.RUnlock()
	if cachedNil {
		testDB.Close()
		t.Fatal("ic.cached is nil after loading zero enabled rules; empty rule set was not cached")
	}

	// Closing testDB proves a subsequent rules() call serves from cache without hitting the DB.
	testDB.Close()
	rules2, err := ic.rules()
	if err != nil {
		t.Fatalf("cached rules() hit closed DB: %v", err)
	}
	if len(rules2) != 0 {
		t.Fatalf("cached rules() len = %d, want 0", len(rules2))
	}
}
