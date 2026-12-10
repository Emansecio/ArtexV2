package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func TestPhase1BountyEligibleHostFeedsFrontierBonus(t *testing.T) {
	m := &Manager{}
	m.SetBountyScope(newTestBountyIndex(t))

	task := &Task{ID: "9001"}
	if !m.IsBountyEligibleHostForTask(task, "payments.acme.com") {
		t.Fatalf("expected payments.acme.com to be bounty-eligible")
	}
	if m.IsBountyEligibleHostForTask(task, "docs.acme.com") {
		t.Fatalf("expected non-bounty docs.acme.com not to be bounty-eligible")
	}
	if m.IsBountyEligibleHostForTask(task, "status.acme.com") {
		t.Fatalf("expected out-of-scope status.acme.com not to be bounty-eligible")
	}

	overview := map[string]any{
		"traffic_surface_summary": &agent.TrafficSurfaceSummary{
			Hosts: []string{"payments.acme.com", "docs.acme.com"},
			Routes: []agent.TrafficSurfaceRoute{
				{Host: "docs.acme.com", Method: "GET", URLTemplate: "/api/v1/orders/{id}", Statuses: []int{200}, Hits: 5},
				{Host: "payments.acme.com", Method: "GET", URLTemplate: "/api/v1/orders/{id}", Statuses: []int{200}, Hits: 5},
			},
		},
		"traffic_sessions": []agent.TrafficSessionSummary{
			{Name: "user_a", Role: "user", Domain: "docs.acme.com", Status: "valid"},
			{Name: "user_b", Role: "user", Domain: "payments.acme.com", Status: "valid"},
		},
	}
	hyps, _ := agent.BuildFrontierFromOverview(overview, nil, func(host string) bool {
		return m.IsBountyEligibleHostForTask(task, host)
	})
	if len(hyps) < 2 {
		t.Fatalf("expected >= 2 hypotheses, got %d", len(hyps))
	}
	if hyps[0].Host != "payments.acme.com" {
		t.Fatalf("expected bounty-eligible host payments.acme.com ranked first, got %+v", hyps)
	}
	if hyps[0].Score <= hyps[1].Score {
		t.Fatalf("expected bounty-eligible host score (%d) > non-bounty (%d)", hyps[0].Score, hyps[1].Score)
	}

	// Operator charter for a conflicting private program must disable public bounty priority.
	task.SetEngagementCharter(db.EngagementCharter{
		Program:            "Private Client Pentest",
		AuthorizationBasis: "Signed SOW #42",
	})
	if m.IsBountyEligibleHostForTask(task, "payments.acme.com") {
		t.Fatalf("expected conflicting operator charter to disable bounty eligibility")
	}
}

func TestPhase1TrafficOverviewIncludesCompanySurfaceMemoryAdvisory(t *testing.T) {
	pg := openTestPGForAutonomous(t)
	ctx := context.Background()

	coA, _, err := pg.Companies().UpsertCompany("OverviewSurfCoA-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(coA) })

	coB, _, err := pg.Companies().UpsertCompany("OverviewSurfCoB-"+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Companies().DeleteCompany(coB) })

	taskA, err := pg.CreateTaskWithOptions("overview surf A", "goal A", db.TaskCreateOptions{CompanyIDs: []int64{coA}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskA.ID) })

	now := time.Now().UTC().Truncate(time.Second)
	if _, err := pg.UpsertCompanySurfaceMemory(ctx, db.SurfaceMemoryEntry{
		CompanyID:  coA,
		TaskID:     &taskA.ID,
		Host:       "api.coa.example",
		Endpoint:   "/v1/billing/export",
		Method:     "POST",
		AuthRole:   "member",
		Summary:    "Accepts invoice_id parameter",
		LastSeenAt: now.Add(-2 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.UpsertCompanySurfaceMemory(ctx, db.SurfaceMemoryEntry{
		CompanyID:  coB,
		Host:       "api.cob.example",
		Endpoint:   "/v1/private/admin",
		Method:     "GET",
		AuthRole:   "admin",
		Summary:    "Isolated company B endpoint",
		LastSeenAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: &Manager{pg: pg}}
	ov := s.trafficOverviewForTask(ctx, taskA.ID)
	if ov.CompanySurfaceMemory == nil {
		t.Fatalf("expected CompanySurfaceMemory in trafficOverviewForTask")
	}
	mem := ov.CompanySurfaceMemory
	if !mem.ReadOnly || !mem.AdvisoryOnly || mem.SuppressTests || mem.MarksClean {
		t.Fatalf("read-only advisory contract violated: %+v", mem)
	}
	if mem.CompanyID != coA || len(mem.Entries) != 1 || mem.Entries[0].Host != "api.coa.example" {
		t.Fatalf("unexpected CompanySurfaceMemory entries: %+v", mem)
	}
}
