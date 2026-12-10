package bountyscope

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const sampleH1JSON = `[
  {
    "name": "Acme Corp",
    "handle": "acme",
    "url": "https://hackerone.com/acme",
    "offers_bounties": true,
    "targets": {
      "in_scope": [
        {
          "asset_identifier": "*.acme.com",
          "asset_type": "WILDCARD",
          "eligible_for_bounty": true,
          "eligible_for_submission": true,
          "max_severity": "high"
        },
        {
          "asset_identifier": "payments.acme.com",
          "asset_type": "URL",
          "eligible_for_bounty": true,
          "eligible_for_submission": true,
          "max_severity": "critical"
        },
        {
          "asset_identifier": "docs.acme.com",
          "asset_type": "URL",
          "eligible_for_bounty": false,
          "eligible_for_submission": true,
          "max_severity": "low"
        },
        {
          "asset_identifier": "com.acme.android",
          "asset_type": "GOOGLE_PLAY_APP_ID",
          "eligible_for_bounty": true,
          "eligible_for_submission": true,
          "max_severity": "high"
        }
      ],
      "out_of_scope": [
        {
          "asset_identifier": "status.acme.com",
          "asset_type": "URL",
          "eligible_for_bounty": false,
          "eligible_for_submission": false,
          "max_severity": "none"
        },
        {
          "asset_identifier": "*.sandbox.acme.com",
          "asset_type": "WILDCARD",
          "eligible_for_bounty": false,
          "eligible_for_submission": false,
          "max_severity": "none"
        },
        {
          "asset_identifier": "https://acme.com/blog",
          "asset_type": "URL",
          "eligible_for_bounty": false,
          "eligible_for_submission": false,
          "max_severity": "none"
        }
      ]
    }
  }
]`

const sampleBugcrowdJSON = `[
  {
    "name": "Beta Cloud",
    "url": "https://bugcrowd.com/engagements/betacloud",
    "max_payout": 15000,
    "targets": {
      "in_scope": [
        {"target": "*.betacloud.io", "type": "website", "max_severity": "critical"}
      ],
      "out_of_scope": [
        {"target": "marketing.betacloud.io", "type": "website"}
      ]
    }
  }
]`

const sampleIntigritiJSON = `[
  {
    "name": "Gamma Bank",
    "handle": "gammabank",
    "company_handle": "gamma",
    "url": "https://app.intigriti.com/programs/gamma/gammabank/detail",
    "max_bounty": {"value": 5000},
    "targets": {
      "in_scope": [
        {"endpoint": "api.gammabank.eu", "type": "url", "impact": "Tier 1 - Critical"},
        {"endpoint": "help.gammabank.eu", "type": "url", "impact": "Low - No Bounty"}
      ],
      "out_of_scope": [
        {"endpoint": "careers.gammabank.eu", "type": "url", "impact": "Out of scope"}
      ]
    }
  }
]`

const sampleYesWeHackJSON = `[
  {
    "slug": "delta-pay",
    "name": "Delta Pay",
    "bounty": true,
    "max_bounty": 3000,
    "targets": {
      "in_scope": [
        {"target": "*.deltapay.fr", "type": "web-application"}
      ],
      "out_of_scope": [
        "legacy.deltapay.fr",
        {"target": "blog.deltapay.fr", "type": "web-application"}
      ]
    }
  }
]`

const sampleHackenProofJSON = `[
  {
    "slug": "epsilon-defi",
    "name": "Epsilon DeFi",
    "url": "https://hackenproof.com/programs/epsilon-defi",
    "targets": {
      "in_scope": [
        {"target": "app.epsilon.org", "type": "WEB", "severity": "Critical", "reward_type": "Bounty"},
        {"target": "info.epsilon.org", "type": "WEB", "severity": "Low", "reward_type": "Points"}
      ],
      "out_of_scope": [
        {"target": "testnet.epsilon.org", "type": "WEB"}
      ]
    }
  }
]`

func loadAllSamplePlatforms(t *testing.T) *Index {
	t.Helper()
	idx := NewIndex()
	samples := map[string]string{
		PlatformHackerOne:   sampleH1JSON,
		PlatformBugcrowd:    sampleBugcrowdJSON,
		PlatformIntigriti:   sampleIntigritiJSON,
		PlatformYesWeHack:   sampleYesWeHackJSON,
		PlatformHackenProof: sampleHackenProofJSON,
	}
	for plat, raw := range samples {
		if err := idx.LoadJSON(plat, []byte(raw)); err != nil {
			t.Fatalf("LoadJSON(%s): %v", plat, err)
		}
	}
	return idx
}

func TestParseAllFivePlatformsAndEvaluateHosts(t *testing.T) {
	idx := loadAllSamplePlatforms(t)
	if got := idx.ProgramCount(); got != 5 {
		t.Fatalf("ProgramCount = %d, want 5", got)
	}

	// HackerOne exact paid critical > wildcard paid high > VDP low; out_of_scope beats wildcard.
	mPay := idx.EvaluateHost("payments.acme.com")
	if !mPay.Matched || mPay.Status != StatusInScope || !mPay.EligibleForBounty || mPay.MaxSeverity != "critical" {
		t.Fatalf("payments.acme.com match = %+v", mPay)
	}
	mWild := idx.EvaluateHost("api.acme.com")
	if !mWild.Matched || mWild.Status != StatusInScope || !mWild.EligibleForBounty || mWild.MaxSeverity != "high" {
		t.Fatalf("api.acme.com match = %+v", mWild)
	}
	mVDP := idx.EvaluateHost("docs.acme.com")
	if !mVDP.Matched || mVDP.Status != StatusInScope || mVDP.EligibleForBounty {
		t.Fatalf("docs.acme.com match = %+v", mVDP)
	}
	if !(mPay.PriorityScore > mWild.PriorityScore && mWild.PriorityScore > mVDP.PriorityScore) {
		t.Fatalf("priority order broken: pay=%d wild=%d vdp=%d", mPay.PriorityScore, mWild.PriorityScore, mVDP.PriorityScore)
	}

	// Out-of-scope exact & wildcard override *.acme.com.
	for _, oosHost := range []string{"status.acme.com", "foo.sandbox.acme.com", "https://acme.com/blog/post-1"} {
		m := idx.EvaluateHost(oosHost)
		if !m.Matched || m.Status != StatusOutOfScope {
			t.Fatalf("expected %s to be out_of_scope, got %+v", oosHost, m)
		}
	}
	// Path-scoped out_of_scope (/blog) must not exclude /api on apex.
	if m := idx.EvaluateHost("https://acme.com/api/v1"); m.Status != StatusInScope {
		t.Fatalf("expected https://acme.com/api/v1 in_scope, got %+v", m)
	}

	// Bugcrowd
	if m := idx.EvaluateHost("app.betacloud.io"); !m.Matched || m.Status != StatusInScope || !m.EligibleForBounty || m.Program.Platform != PlatformBugcrowd {
		t.Fatalf("bugcrowd in_scope failed: %+v", m)
	}
	if m := idx.EvaluateHost("marketing.betacloud.io"); m.Status != StatusOutOfScope {
		t.Fatalf("bugcrowd out_of_scope failed: %+v", m)
	}

	// Intigriti
	if m := idx.EvaluateHost("api.gammabank.eu"); !m.Matched || m.Status != StatusInScope || !m.EligibleForBounty || m.MaxSeverity != "critical" {
		t.Fatalf("intigriti paid target failed: %+v", m)
	}
	if m := idx.EvaluateHost("help.gammabank.eu"); !m.Matched || m.Status != StatusInScope || m.EligibleForBounty {
		t.Fatalf("intigriti no-bounty target failed: %+v", m)
	}
	if m := idx.EvaluateHost("careers.gammabank.eu"); m.Status != StatusOutOfScope {
		t.Fatalf("intigriti out_of_scope failed: %+v", m)
	}

	// YesWeHack (string and object out_of_scope)
	if m := idx.EvaluateHost("checkout.deltapay.fr"); m.Status != StatusInScope || !m.EligibleForBounty {
		t.Fatalf("yeswehack in_scope failed: %+v", m)
	}
	for _, h := range []string{"legacy.deltapay.fr", "blog.deltapay.fr"} {
		if m := idx.EvaluateHost(h); m.Status != StatusOutOfScope {
			t.Fatalf("yeswehack out_of_scope %s failed: %+v", h, m)
		}
	}

	// HackenProof
	if m := idx.EvaluateHost("app.epsilon.org"); m.Status != StatusInScope || !m.EligibleForBounty || m.MaxSeverity != "critical" {
		t.Fatalf("hackenproof bounty target failed: %+v", m)
	}
	if m := idx.EvaluateHost("info.epsilon.org"); m.Status != StatusInScope || m.EligibleForBounty {
		t.Fatalf("hackenproof points-only target should not be eligible_for_bounty: %+v", m)
	}
	if m := idx.EvaluateHost("testnet.epsilon.org"); m.Status != StatusOutOfScope {
		t.Fatalf("hackenproof out_of_scope failed: %+v", m)
	}
}

func TestStrictNonInterferenceGuard(t *testing.T) {
	idx := loadAllSamplePlatforms(t)

	privateTargets := []string{
		"127.0.0.1",
		"http://127.0.0.1:8080/login",
		"::1",
		"10.0.0.5",
		"172.16.10.2",
		"192.168.1.100",
		"169.254.169.254",
		"100.64.0.1",
		"10.10.0.0/16",
		"localhost",
		"http://localhost:3000",
		"app.local",
		"app.test",
		"api.internal",
		"admin.corp.internal",
		"intranet",
	}
	for _, raw := range privateTargets {
		if !IsPrivateOrLocal(raw) {
			t.Errorf("IsPrivateOrLocal(%q) = false, want true", raw)
		}
		if m := idx.EvaluateHost(raw); m.Matched || m.Status != StatusNonPublic {
			t.Errorf("EvaluateHost(%q) = %+v, want non-matching non_public", raw, m)
		}
		if res := idx.ResolveSeeds([]SeedInput{{Value: raw}}, "audit program acme "+raw); res.Matched {
			t.Errorf("ResolveSeeds(%q) unexpectedly matched: %+v", raw, res)
		}
	}
}

func TestMinimalScopeResolution(t *testing.T) {
	idx := loadAllSamplePlatforms(t)

	// 1. Single subdomain seed: NEVER widen InScope, only annotate & return OutOfScope.
	subRes := idx.ResolveSeeds([]SeedInput{{Kind: SeedKindSubdomain, Value: "https://app.acme.com/dashboard"}}, "")
	if !subRes.Matched || subRes.SeedKind != SeedKindSubdomain || subRes.WidenInScope {
		t.Fatalf("subdomain resolution unexpected: %+v", subRes)
	}
	if len(subRes.InScope) != 0 {
		t.Fatalf("subdomain seed MUST NOT widen InScope, got %v", subRes.InScope)
	}
	if !subRes.EligibleForBounty || !strings.Contains(subRes.AuthorizationBasis, "hackerone.com/acme") {
		t.Fatalf("subdomain annotation missing eligibility/url: %+v", subRes)
	}
	if !slices.Contains(subRes.OutOfScope, "status.acme.com") || !slices.Contains(subRes.OutOfScope, "*.sandbox.acme.com") {
		t.Fatalf("subdomain resolution missing OutOfScope exclusions: %v", subRes.OutOfScope)
	}

	// 2. Single VDP subdomain seed: marks eligible_for_bounty=false (VDP) and never widens.
	vdpRes := idx.ResolveSeeds([]SeedInput{{Value: "https://docs.acme.com"}}, "")
	if !vdpRes.Matched || vdpRes.WidenInScope || vdpRes.EligibleForBounty || len(vdpRes.InScope) != 0 {
		t.Fatalf("VDP subdomain resolution unexpected: %+v", vdpRes)
	}
	if !strings.Contains(vdpRes.AuthorizationBasis, "VDP") {
		t.Fatalf("expected VDP annotation in AuthorizationBasis, got %q", vdpRes.AuthorizationBasis)
	}

	// 3. Root domain seed: hydrates prioritized InScope + OutOfScope.
	rootRes := idx.ResolveSeeds([]SeedInput{{Kind: SeedKindRootDomain, Value: "acme.com"}}, "")
	if !rootRes.Matched || rootRes.SeedKind != SeedKindRootDomain || !rootRes.WidenInScope {
		t.Fatalf("root resolution unexpected: %+v", rootRes)
	}
	if len(rootRes.InScope) < 3 {
		t.Fatalf("expected hydrated InScope, got %v", rootRes.InScope)
	}
	if rootRes.InScope[0] != "payments.acme.com" {
		t.Fatalf("expected paid critical payments.acme.com first, got %v", rootRes.InScope)
	}
	if rootRes.InScope[len(rootRes.InScope)-1] != "docs.acme.com" {
		t.Fatalf("expected VDP docs.acme.com last, got %v", rootRes.InScope)
	}

	// 4. Program name seed from raw text: hydrates InScope + OutOfScope.
	progRes := idx.ResolveSeeds(nil, "Please audit bug bounty program acme for critical auth bugs")
	if !progRes.Matched || progRes.SeedKind != SeedKindProgram || !progRes.WidenInScope {
		t.Fatalf("program seed resolution failed: %+v", progRes)
	}
	if len(progRes.InScope) == 0 || !slices.Contains(progRes.OutOfScope, "status.acme.com") {
		t.Fatalf("program seed missing scope: %+v", progRes)
	}

	// 5. Generic non-matching text must not falsely activate any program.
	if none := idx.ResolveSeeds(nil, "Find SQL injection in the login endpoint"); none.Matched {
		t.Fatalf("generic goal falsely matched program: %+v", none)
	}
}

func TestSyncerETagOfflineAndAtomicReload(t *testing.T) {
	var hits atomic.Int32
	const etagV1 = `"v1-etag"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("If-None-Match") == etagV1 {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etagV1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleH1JSON))
	}))
	defer srv.Close()

	dir := t.TempDir()
	idx := NewIndex()
	syncer := NewSyncer(idx, SyncConfig{
		Dir:      dir,
		Interval: 8 * time.Hour,
		Sources: map[string]string{
			PlatformHackerOne: srv.URL + "/hackerone_data.json",
		},
	})

	// First sync: 200 OK, atomic write, index populated.
	rep1 := syncer.SyncOnce(context.Background())
	if len(rep1.Updated) != 1 || rep1.Updated[0] != PlatformHackerOne || len(rep1.Errors) != 0 {
		t.Fatalf("first sync unexpected: %+v", rep1)
	}
	if idx.ProgramCount() != 1 {
		t.Fatalf("expected 1 program after sync, got %d", idx.ProgramCount())
	}
	if _, err := os.Stat(filepath.Join(dir, PlatformFiles[PlatformHackerOne])); err != nil {
		t.Fatalf("cached file missing: %v", err)
	}

	// Second sync: If-None-Match -> 304 Not Modified.
	rep2 := syncer.SyncOnce(context.Background())
	if len(rep2.NotModified) != 1 || rep2.NotModified[0] != PlatformHackerOne || len(rep2.Updated) != 0 {
		t.Fatalf("second sync expected 304 NotModified, got %+v", rep2)
	}

	// Offline failure preserves cached data and existing index cleanly.
	srv.Close()
	rep3 := syncer.SyncOnce(context.Background())
	if len(rep3.Errors) != 1 {
		t.Fatalf("expected offline error recorded, got %+v", rep3)
	}
	if idx.ProgramCount() != 1 || idx.EvaluateHost("payments.acme.com").Status != StatusInScope {
		t.Fatalf("offline sync corrupted existing index")
	}

	// Fresh index loads cached directory offline without network.
	idx2 := NewIndex()
	if err := idx2.LoadDir(dir); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if idx2.EvaluateHost("status.acme.com").Status != StatusOutOfScope {
		t.Fatalf("reloaded index missing out_of_scope rule")
	}
}

func TestSyncerRejectsOversizedResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleH1JSON))
	}))
	defer srv.Close()

	idx := NewIndex()
	syncer := NewSyncer(idx, SyncConfig{
		Dir:          t.TempDir(),
		MaxFileBytes: 64,
		Sources:      map[string]string{PlatformHackerOne: srv.URL + "/h1.json"},
	})
	rep := syncer.SyncOnce(context.Background())
	if rep.Errors[PlatformHackerOne] == nil {
		t.Fatalf("expected oversized response error, got %+v", rep)
	}
	if idx.ProgramCount() != 0 {
		t.Fatalf("oversized response should not load into index")
	}
}

func TestIndexConcurrentReadAndReloadRace(t *testing.T) {
	idx := loadAllSamplePlatforms(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = idx.EvaluateHost("payments.acme.com")
				_ = idx.EvaluateHost("status.acme.com")
				_ = idx.LookupProgram("acme")
				_ = idx.Stats()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 10; j++ {
			_ = idx.LoadJSON(PlatformHackerOne, []byte(sampleH1JSON))
		}
	}()
	wg.Wait()
}

func TestPathScopedWildcardExclusionDoesNotOverblock(t *testing.T) {
	idx := NewIndex()
	idx.LoadPrograms([]*Program{
		{
			Platform:       PlatformHackerOne,
			Handle:         "acme",
			Name:           "Acme Corp",
			URL:            "https://hackerone.com/acme",
			OffersBounties: true,
			InScope: []TargetEntry{
				{Raw: "*.acme.com", EligibleForBounty: true, MaxSeverity: "high"},
			},
			OutOfScope: []TargetEntry{
				{Raw: "https://*.acme.com/blog"},
			},
		},
	})

	if m := idx.EvaluateHost("app.acme.com"); m.Status != StatusInScope {
		t.Fatalf("app.acme.com was over-blocked by path-scoped wildcard OOS: %+v", m)
	}
	if m := idx.EvaluateHost("https://app.acme.com/api/v1"); m.Status != StatusInScope {
		t.Fatalf("https://app.acme.com/api/v1 was over-blocked: %+v", m)
	}
	if m := idx.EvaluateHost("https://app.acme.com/blog/post-1"); m.Status != StatusOutOfScope {
		t.Fatalf("https://app.acme.com/blog/post-1 should be out_of_scope: %+v", m)
	}
	oos := OutOfScopePatterns(idx.LookupProgram("acme")[0], "acme.com")
	if len(oos) != 1 || oos[0] != "*.acme.com/blog" {
		t.Fatalf("expected preserved path-scoped wildcard pattern *.acme.com/blog, got %v", oos)
	}
}

func TestExplicitPublicSeedWithLocalhostInGoalText(t *testing.T) {
	idx := loadAllSamplePlatforms(t)
	res := idx.ResolveSeeds(
		[]SeedInput{{Kind: SeedKindSubdomain, Value: "https://app.acme.com"}},
		"Audit https://app.acme.com for SSRF to localhost and 127.0.0.1",
	)
	if !res.Matched || res.WidenInScope || !slices.Contains(res.OutOfScope, "status.acme.com") {
		t.Fatalf("explicit public seed with SSRF-to-localhost goal text should keep bounty OOS protection: %+v", res)
	}
}

func TestSyncerConcurrentStartCloseNoRace(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(sampleH1JSON))
	}))
	defer srv.Close()

	idx := NewIndex()
	syncer := NewSyncer(idx, SyncConfig{
		Dir:      t.TempDir(),
		Interval: time.Hour,
		Sources:  map[string]string{PlatformHackerOne: srv.URL + "/h1.json"},
	})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		syncer.Start(context.Background())
	}()
	go func() {
		defer wg.Done()
		syncer.Close()
	}()
	wg.Wait()
	syncer.Close()
}
