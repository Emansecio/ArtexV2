package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/toolbox"
)

func TestRunInitialPreReconPersistsFactOnceBeforePlanner(t *testing.T) {
	pg := openScratchPGForServerTest(t, "prerecon_fact")
	task, err := pg.CreateTask("prerecon task", "Find web vulnerabilities", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Server", "Caddy")
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, `<html><head><title>App</title></head><body><script src="/app.js"></script></body></html>`)
		case "/app.js":
			_, _ = io.WriteString(w, `fetch("/api/v1/profile?user_id=1");`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	assetID, err := pg.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:    srv.URL + "/",
		TaskID: task.ID,
	})
	if err != nil || assetID <= 0 {
		t.Fatalf("UpsertHTTPService: id=%d err=%v", assetID, err)
	}

	enr := enrich.New(pg.Assets(), nil, 1)
	defer enr.Close()
	m := &Manager{pg: pg, assets: pg.Assets(), enrich: enr, tasks: map[string]*Task{}}
	e := NewEngine(m)
	defer e.Wait(context.Background())

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), nil)
	e.runInitialPreRecon(context.Background(), th)
	// Second invocation (e.g. restart/resume) must remain idempotent.
	e.runInitialPreRecon(context.Background(), th)

	facts, err := th.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	var prereconFacts []*db.Node
	for _, n := range facts {
		if n.Origin == "prerecon" {
			prereconFacts = append(prereconFacts, n)
		}
	}
	if len(prereconFacts) != 1 {
		t.Fatalf("expected exactly 1 prerecon fact node, got %d", len(prereconFacts))
	}
	var payloadMap map[string]any
	if err := json.Unmarshal(prereconFacts[0].Payload, &payloadMap); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	summary, _ := payloadMap["summary"].(string)
	if !strings.Contains(summary, "Caddy") || !strings.Contains(summary, "/api/v1/profile") {
		t.Fatalf("prerecon fact summary missing expected tech/route: %q", summary)
	}

	assets, err := pg.Assets().QueryByTask(task.ID, "service", 16, 0)
	if err != nil || len(assets) != 1 || assets[0].ID != assetID {
		t.Fatalf("QueryByTask(service): len=%d err=%v assets=%+v", len(assets), err, assets)
	}
	if !slices.Contains(assets[0].Technologies, "Caddy") {
		t.Fatalf("expected Caddy technology saved in AssetStore, got %v", assets[0].Technologies)
	}
}

func TestTaskPreflightDoctorRecordsFactWithoutNetworkWhenGated(t *testing.T) {
	pg := openScratchPGForServerTest(t, "preflight_doctor")
	gateOn := true
	task, err := pg.CreateTaskWithOptions("preflight gated", "Inspect target safely", db.TaskCreateOptions{
		TargetGate: &gateOn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	if _, err := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID: task.ID, Name: "user", Role: "user", Domain: "app.example", Status: "valid",
	}); err != nil {
		t.Fatal(err)
	}

	var netHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		netHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), interceptor: ic, oob: newOOBManager(pg), tasks: map[string]*Task{}}
	defer m.oob.Close()
	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)

	// Run twice to verify idempotency.
	RunTaskPreflightDoctor(context.Background(), m, th)
	RunTaskPreflightDoctor(context.Background(), m, th)

	if netHits.Load() != 0 {
		t.Fatalf("preflight doctor hit network %d times under target_gate", netHits.Load())
	}

	facts, err := th.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	var preflightFacts []*db.Node
	for _, f := range facts {
		if f.Origin == "preflight" {
			preflightFacts = append(preflightFacts, f)
		}
	}
	if len(preflightFacts) != 1 {
		t.Fatalf("expected 1 preflight fact, got %d", len(preflightFacts))
	}
	var payload map[string]any
	if err := json.Unmarshal(preflightFacts[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if gated, _ := payload["target_gate"].(bool); !gated {
		t.Fatalf("expected target_gate=true in preflight fact, got %+v", payload)
	}
	if oobReady, _ := payload["oob_ready"].(bool); !oobReady {
		t.Fatalf("expected oob_ready=true in preflight fact, got %+v", payload)
	}
	if wl, _ := payload["wordlists"].([]any); len(wl) != len(toolbox.WordlistNames()) {
		t.Fatalf("expected %d wordlists in preflight fact, got %+v", len(toolbox.WordlistNames()), payload["wordlists"])
	}
}

func TestRunInitialPreReconBootstrapsRootDomainAndCIDRRespectingTargetGate(t *testing.T) {
	pg := openScratchPGForServerTest(t, "prerecon_bootstrap_gated")
	gateOn := true
	task, err := pg.CreateTaskWithOptions("prerecon bootstrap", "Enumerate surface", db.TaskCreateOptions{
		TargetGate: &gateOn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	if _, err := pg.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
		Domain: "gated-boot.example",
		TaskID: task.ID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Assets().AddAgentScope(task.ID, "cidr", "127.0.0.0/30", "test cidr", "manual"); err != nil {
		t.Fatal(err)
	}

	enr := enrich.New(pg.Assets(), nil, 1)
	defer enr.Close()
	ic := intercept.New(pg)
	m := &Manager{pg: pg, assets: pg.Assets(), enrich: enr, interceptor: ic, tasks: map[string]*Task{}}
	e := NewEngine(m)
	defer e.Wait(context.Background())

	th := taskFromPG(task, pg.Exploration(task.ExplorationID), ic)
	// Under target_gate=true, BootstrapPreReconTargets must fail closed with 0 network probes.
	e.runInitialPreRecon(context.Background(), th)

	facts, err := th.Store.ListByKind(db.KindFact, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range facts {
		if f.Origin == "prerecon" {
			t.Fatalf("expected 0 prerecon facts when target_gate blocks bootstrap, got %+v", f)
		}
	}
}
