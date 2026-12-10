package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/analyzer"
)

func TestSessionManagerSingleflightCooldownAndSecretHygiene(t *testing.T) {
	pg := openScratchPGForServerTest(t, "session_mgr")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("session singleflight", "verify singleflight refresh", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	// Seed a real captured login exchange in an isolated Traffic instance.
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	var refreshCalls atomic.Int32
	loginSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			refreshCalls.Add(1)
			time.Sleep(40 * time.Millisecond) // widen singleflight overlap window
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Set-Cookie", "sid=fresh-cookie-token-999; Path=/; HttpOnly")
			_, _ = w.Write([]byte(`{"data":{"access_token":"fresh-jwt-secret-888"}}`))
		case "/me":
			if r.Header.Get("Authorization") == "Bearer fresh-jwt-secret-888" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"user":"alice","ok":true}`))
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"expired"}`))
		}
	}))
	t.Cleanup(loginSrv.Close)

	// Record a captured login exchange via Replay so loadTrafficExchange finds it.
	loginSeed, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method: http.MethodPost,
		URL:    loginSrv.URL + "/login",
		Headers: []traffic.ReplayHeader{
			{Name: "Content-Type", Value: "application/json"},
		},
		Body:               []byte(`{"email":"alice@acme.test","password":"old"}`),
		PreserveRawFraming: true,
	})
	if err != nil || loginSeed.ExchangeID == "" {
		t.Fatalf("seed login exchange: res=%+v err=%v", loginSeed, err)
	}
	refreshCalls.Store(0) // reset counter after seed

	sm := newSessionManager(pg, tr, nil)
	sm.cooldown = 15 * time.Second
	sm.replayFn = func(ctx context.Context, req traffic.ReplayRequest) (traffic.ReplayResult, error) {
		req.PreserveRawFraming = true
		return tr.Replay(ctx, req)
	}

	const oldBearer = "Bearer expired-jwt-secret-111"
	const oldCookie = "expired-cookie-secret-222"
	_, err = pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID:         task.ID,
		Name:           "user_a",
		Role:           "user",
		Domain:         "127.0.0.1",
		Cookies:        map[string]string{"sid": oldCookie},
		Headers:        map[string]string{"Authorization": oldBearer},
		ValidityOracle: json.RawMessage(`{"check_url":"` + loginSrv.URL + `/me","expect_status":[200],"logged_in_regex":"\"ok\":true"}`),
		RefreshRecipe:  json.RawMessage(`{"login_from_id":"` + loginSeed.ExchangeID + `","extract_token_json_path":"data.access_token"}`),
		Status:         "valid",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 10 concurrent goroutines hit HTTP 401 simultaneously -> MUST trigger exactly 1 refresh!
	var wg sync.WaitGroup
	var refreshedCount atomic.Int32
	start := make(chan struct{})
	wg.Add(10)
	for range 10 {
		go func() {
			defer wg.Done()
			<-start
			refreshed, rerr := sm.RefreshIfStale(context.Background(), task.ID, "user_a", 401, nil, []byte(`{"error":"unauthorized"}`))
			if rerr != nil {
				t.Errorf("RefreshIfStale error: %v", rerr)
				return
			}
			if refreshed {
				refreshedCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("singleflight broken: login endpoint hit %d times, want exactly 1", got)
	}
	if refreshedCount.Load() != 10 {
		t.Fatalf("expected all 10 waiters to receive refreshed=true, got %d", refreshedCount.Load())
	}

	// Verify updated credentials apply to requests and pass ValidityOracle.
	var probe traffic.ReplayRequest
	if err := sm.ApplyProfile(context.Background(), task.ID, "user_a", &probe); err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	if headerValue(probe.Headers, "Authorization") != "Bearer fresh-jwt-secret-888" {
		t.Fatalf("Authorization not updated: %+v", probe.Headers)
	}
	if !strings.Contains(headerValue(probe.Headers, "Cookie"), "sid=fresh-cookie-token-999") {
		t.Fatalf("Cookie not updated: %+v", probe.Headers)
	}
	valid, status, _, err := sm.VerifyProfile(context.Background(), task.ID, "user_a")
	if err != nil || !valid || status != 200 {
		t.Fatalf("VerifyProfile = valid:%v status:%d err:%v", valid, status, err)
	}

	// Immediate second 401 within 15s cooldown MUST NOT hit /login again and must mark failed.
	refreshed2, err := sm.RefreshIfStale(context.Background(), task.ID, "user_a", 401, nil, []byte(`{"error":"unauthorized"}`))
	if err != nil || refreshed2 {
		t.Fatalf("expected cooldown suppression (refreshed=false), got refreshed=%v err=%v", refreshed2, err)
	}
	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("cooldown bypassed: login endpoint hit %d times, want 1", got)
	}
	prof, err := pg.GetTaskAuthProfile(task.ID, "user_a")
	if err != nil || prof.Status != "failed" {
		t.Fatalf("expected status=failed after cooldown hit, got %+v err=%v", prof, err)
	}

	// Tool list output and trafficOverviewForTask MUST NEVER expose raw tokens/cookies.
	s := &Server{m: &Manager{pg: pg, traffic: tr, sessions: sm, trafficOn: true}}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: task.ID})
	listOut, err := s.toolTrafficSession().Call(ctx, json.RawMessage(`{"action":"list"}`), nil)
	if err != nil || listOut.IsError {
		t.Fatalf("traffic_session list failed: err=%v out=%s", err, listOut.Flatten())
	}
	ov := s.trafficOverviewForTask(ctx, task.ID)
	ovJSON, _ := json.Marshal(ov)
	combined := listOut.Flatten() + string(ovJSON)
	for _, secret := range []string{"fresh-jwt-secret-888", "fresh-cookie-token-999", oldBearer, oldCookie} {
		if strings.Contains(combined, secret) {
			t.Fatalf("secret %q leaked into tool list or overview: %s", secret, combined)
		}
	}

	// capture_from_traffic extracts Set-Cookie from captured login exchange.
	capOut, err := s.toolTrafficSession().Call(ctx, json.RawMessage(`{"action":"capture_from_traffic","name":"captured_u","role":"user","from_id":"`+loginSeed.ExchangeID+`"}`), nil)
	if err != nil || capOut.IsError {
		t.Fatalf("capture_from_traffic failed: err=%v out=%s", err, capOut.Flatten())
	}
	if strings.Contains(capOut.Flatten(), "fresh-cookie-token-999") {
		t.Fatalf("capture_from_traffic leaked raw cookie value: %s", capOut.Flatten())
	}
	capturedProf, err := pg.GetTaskAuthProfile(task.ID, "captured_u")
	if err != nil || capturedProf.Cookies["sid"] != "fresh-cookie-token-999" {
		t.Fatalf("captured profile cookies mismatch: %+v err=%v", capturedProf, err)
	}

	// Regression checks:
	// 1. Domain mismatch rejected in ApplyProfile.
	crossReq := traffic.ReplayRequest{URL: "https://other.evil.test/me"}
	if err := sm.ApplyProfile(context.Background(), task.ID, "user_a", &crossReq); err == nil {
		t.Fatal("expected ApplyProfile to reject mismatched prof.Domain")
	}

	// 2. ApplyProfile("unauth") strips X-Session-ID alongside other managed headers.
	unauthReq := traffic.ReplayRequest{
		Headers: []traffic.ReplayHeader{{Name: "X-Session-ID", Value: "secret-sid"}, {Name: "X-Keep", Value: "ok"}},
	}
	if err := sm.ApplyProfile(context.Background(), task.ID, "unauth", &unauthReq); err != nil {
		t.Fatal(err)
	}
	if headerValue(unauthReq.Headers, "X-Session-ID") != "" || headerValue(unauthReq.Headers, "X-Keep") != "ok" {
		t.Fatalf("ApplyProfile unauth did not strip X-Session-ID properly: %+v", unauthReq.Headers)
	}

	// 3. Case-variant captured authorization header + refresh produces a single Authorization header.
	lowerSeed, err := tr.Replay(context.Background(), traffic.ReplayRequest{
		Method:             http.MethodGet,
		URL:                loginSrv.URL + "/me",
		Headers:            []traffic.ReplayHeader{{Name: "authorization", Value: "Bearer old-lowercase"}},
		PreserveRawFraming: true,
	})
	if err != nil || lowerSeed.ExchangeID == "" {
		t.Fatalf("seed lowercase auth: %+v err=%v", lowerSeed, err)
	}
	capLower, err := sm.CaptureFromTraffic(task.ID, "lower_u", "user", "127.0.0.1", lowerSeed.ExchangeID, nil,
		json.RawMessage(`{"login_from_id":"`+loginSeed.ExchangeID+`","extract_token_json_path":"data.access_token"}`))
	if err != nil {
		t.Fatalf("CaptureFromTraffic lower_u: %v", err)
	}
	if _, ok := capLower.Headers["authorization"]; ok || capLower.Headers["Authorization"] != "Bearer old-lowercase" {
		t.Fatalf("expected canonical Authorization header, got %+v", capLower.Headers)
	}
	sm.ClearCooldown(task.ID, "lower_u")
	if refreshed, rerr := sm.RefreshProfile(context.Background(), task.ID, "lower_u"); rerr != nil || !refreshed {
		t.Fatalf("RefreshProfile lower_u = (%v, %v)", refreshed, rerr)
	}
	var singleAuthReq traffic.ReplayRequest
	if err := sm.ApplyProfile(context.Background(), task.ID, "lower_u", &singleAuthReq); err != nil {
		t.Fatal(err)
	}
	authCount := 0
	for _, h := range singleAuthReq.Headers {
		if strings.EqualFold(h.Name, "Authorization") {
			authCount++
		}
	}
	if authCount != 1 {
		t.Fatalf("expected exactly 1 Authorization header after refresh, got %d (%+v)", authCount, singleAuthReq.Headers)
	}

	// 4. toolTrafficSession upsert resets cooldown so immediate refresh runs.
	upOut, err := s.toolTrafficSession().Call(ctx, json.RawMessage(`{
		"action":"upsert",
		"name":"lower_u",
		"role":"user",
		"headers":{"Authorization":"Bearer stale-again"},
		"refresh_recipe":{"login_from_id":"`+loginSeed.ExchangeID+`","extract_token_json_path":"data.access_token"}
	}`), nil)
	if err != nil || upOut.IsError {
		t.Fatalf("upsert failed: %v %s", err, upOut.Flatten())
	}
	beforeCalls := refreshCalls.Load()
	if refreshed, rerr := sm.RefreshProfile(context.Background(), task.ID, "lower_u"); rerr != nil || !refreshed || refreshCalls.Load() != beforeCalls+1 {
		t.Fatalf("upsert did not reset refresh cooldown: refreshed=%v err=%v calls=%d->%d", refreshed, rerr, beforeCalls, refreshCalls.Load())
	}

	// 5. ApplyProfile parses scheme-prefixed prof.Domain without breaking host comparison.
	if _, uerr := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID: task.ID, Name: "scheme_dom", Role: "user",
		Domain: "https://app.example.com:8443/api", Headers: map[string]string{"Authorization": "Bearer s1"},
	}); uerr != nil {
		t.Fatal(uerr)
	}
	goodReq := traffic.ReplayRequest{URL: "https://sub.app.example.com/v1/items"}
	if aerr := sm.ApplyProfile(context.Background(), task.ID, "scheme_dom", &goodReq); aerr != nil {
		t.Fatalf("ApplyProfile rejected matching host for scheme-prefixed Domain: %v", aerr)
	}
	badReq := traffic.ReplayRequest{URL: "https://evil.example.org/v1/items"}
	if aerr := sm.ApplyProfile(context.Background(), task.ID, "scheme_dom", &badReq); aerr == nil {
		t.Fatal("ApplyProfile allowed mismatched host for scheme-prefixed Domain")
	}

	// 6. Concurrent stale worker calling RefreshIfStaleSince with pre-refresh generation
	// gets (true, nil) without triggering cooldown or downgrading status to failed.
	genBefore := sm.ProfileGeneration(task.ID, "lower_u")
	sm.ClearCooldown(task.ID, "lower_u")
	callsBeforeGen := refreshCalls.Load()
	if refreshed, rerr := sm.RefreshProfile(context.Background(), task.ID, "lower_u"); rerr != nil || !refreshed {
		t.Fatalf("RefreshProfile lower_u for gen test = (%v, %v)", refreshed, rerr)
	}
	if sm.ProfileGeneration(task.ID, "lower_u") <= genBefore {
		t.Fatalf("expected ProfileGeneration to increment after RefreshProfile")
	}
	staleRefreshed, staleErr := sm.RefreshIfStaleSince(context.Background(), task.ID, "lower_u", genBefore, 401, nil, nil)
	if staleErr != nil || !staleRefreshed {
		t.Fatalf("expected RefreshIfStaleSince with older gen to return (true, nil), got (%v, %v)", staleRefreshed, staleErr)
	}
	if refreshCalls.Load() != callsBeforeGen+1 {
		t.Fatalf("RefreshIfStaleSince hit login again: calls=%d want %d", refreshCalls.Load(), callsBeforeGen+1)
	}
	profAfterGen, perr := pg.GetTaskAuthProfile(task.ID, "lower_u")
	if perr != nil || profAfterGen.Status != "valid" {
		t.Fatalf("expected profile status=valid after RefreshIfStaleSince, got %+v err=%v", profAfterGen, perr)
	}
}

func TestObservePassiveAuthRequiresTaskIDAndNeverClobbersInFlightOrPinnedProfiles(t *testing.T) {
	pg := openScratchPGForServerTest(t, "passive_auth_guard")
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task1, err := pg.CreateTask("passive-auth-1", "test passive auth isolation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task1.ID) })
	task2, err := pg.CreateTask("passive-auth-2", "test hostScopeCache no cross-task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task2.ID) })

	// Seed task_scope on task2 for single.example so hostScopeCache WOULD resolve task2 when TaskID=="".
	if _, err := pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1, 'root_domain', 'single.example', 'manual') ON CONFLICT DO NOTHING`, task2.ID); err != nil {
		t.Fatal(err)
	}
	pg.BumpGraphVersion()

	sm := newSessionManager(pg, nil, nil)
	m := &Manager{pg: pg, sessions: sm, tasks: map[string]*Task{}}
	bridge := newPassiveIntelBridge(m)
	defer bridge.Close()

	// Seed a single non-pinned user profile on task1 and on task2.
	for _, tid := range []int64{task1.ID, task2.ID} {
		if _, err := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
			TaskID:  tid,
			Name:    "user",
			Role:    "user",
			Domain:  "single.example",
			Cookies: map[string]string{"sid": "init-sid"},
			Headers: map[string]string{"Authorization": "Bearer init-jwt"},
			Status:  "valid",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Empty TaskID in persistBatch MUST NOT attribute AuthObservations via hostScopeCache!
	bridge.persistBatch([]analyzer.Result{{
		TaskID: "",
		Host:   "single.example",
		AuthObservations: []analyzer.AuthObservation{{
			TaskID:  "",
			Host:    "single.example",
			URL:     "https://single.example/api/me",
			Cookies: map[string]string{"sid": "leaked-empty-tid"},
		}},
	}})
	p2, _ := pg.GetTaskAuthProfile(task2.ID, "user")
	if p2.Cookies["sid"] != "init-sid" {
		t.Fatalf("empty TaskID leaked into task2 via hostScopeCache: %+v", p2.Cookies)
	}

	// 2. Direct ObservePassiveAuth rejects mismatched obs.TaskID and mismatched host.
	sm.ObservePassiveAuth(task1.ID, []analyzer.AuthObservation{
		{TaskID: itoaTest(task2.ID), Host: "single.example", URL: "https://single.example/me", Cookies: map[string]string{"sid": "wrong-tid"}},
		{TaskID: itoaTest(task1.ID), Host: "other.example", URL: "https://other.example/me", Cookies: map[string]string{"sid": "wrong-host"}},
	})
	p1, _ := pg.GetTaskAuthProfile(task1.ID, "user")
	if p1.Cookies["sid"] != "init-sid" {
		t.Fatalf("ObservePassiveAuth updated on mismatched TaskID or host: %+v", p1.Cookies)
	}

	// 3. In-flight refresh lock prevents ObservePassiveAuth from clobbering.
	genBefore := sm.ProfileGeneration(task1.ID, "user")
	key1 := itoaTest(task1.ID) + ":user"
	sm.mu.Lock()
	sm.inFlight[key1] = &refreshCall{done: make(chan struct{})}
	sm.mu.Unlock()
	sm.ObservePassiveAuth(task1.ID, []analyzer.AuthObservation{{
		TaskID:  itoaTest(task1.ID),
		Host:    "single.example",
		URL:     "https://single.example/me",
		Cookies: map[string]string{"sid": "clobber-inflight"},
	}})
	sm.mu.Lock()
	delete(sm.inFlight, key1)
	sm.mu.Unlock()
	p1, _ = pg.GetTaskAuthProfile(task1.ID, "user")
	if p1.Cookies["sid"] != "init-sid" {
		t.Fatalf("ObservePassiveAuth clobbered inFlight profile: %+v", p1.Cookies)
	}

	// 4. Valid matching TaskID + host updates rotated token and bumps refreshGen.
	sm.ObservePassiveAuth(task1.ID, []analyzer.AuthObservation{{
		TaskID:  itoaTest(task1.ID),
		Host:    "single.example",
		URL:     "https://single.example/me",
		Cookies: map[string]string{"sid": "rotated-sid-1"},
		Headers: map[string]string{"Authorization": "Bearer rotated-jwt-1"},
		JWTExp:  1900000000,
	}})
	p1, _ = pg.GetTaskAuthProfile(task1.ID, "user")
	if p1.Cookies["sid"] != "rotated-sid-1" || p1.Headers["Authorization"] != "Bearer rotated-jwt-1" {
		t.Fatalf("ObservePassiveAuth did not rotate credentials: cookies=%+v headers=%+v", p1.Cookies, p1.Headers)
	}
	if sm.ProfileGeneration(task1.ID, "user") != genBefore+1 {
		t.Fatalf("expected refreshGen bump %d->%d, got %d", genBefore, genBefore+1, sm.ProfileGeneration(task1.ID, "user"))
	}

	// 5. Operator-pinned profile (Pinned: true) and multi-role host (>1 non-unauth profile) are never clobbered.
	if _, err := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID:        task1.ID,
		Name:          "pinned_user",
		Role:          "user",
		Domain:        "pinned.example",
		Cookies:       map[string]string{"sid": "pinned-sid"},
		RefreshRecipe: json.RawMessage(`{"pinned":true}`),
		Status:        "valid",
	}); err != nil {
		t.Fatal(err)
	}
	sm.ObservePassiveAuth(task1.ID, []analyzer.AuthObservation{{
		TaskID:  itoaTest(task1.ID),
		Host:    "pinned.example",
		URL:     "https://pinned.example/me",
		Cookies: map[string]string{"sid": "clobber-pinned"},
	}})
	pPinned, _ := pg.GetTaskAuthProfile(task1.ID, "pinned_user")
	if pPinned.Cookies["sid"] != "pinned-sid" {
		t.Fatalf("ObservePassiveAuth clobbered pinned profile: %+v", pPinned.Cookies)
	}

	if _, err := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID:  task1.ID,
		Name:    "admin",
		Role:    "admin",
		Domain:  "single.example",
		Cookies: map[string]string{"sid": "admin-sid"},
		Status:  "valid",
	}); err != nil {
		t.Fatal(err)
	}
	sm.ObservePassiveAuth(task1.ID, []analyzer.AuthObservation{{
		TaskID:  itoaTest(task1.ID),
		Host:    "single.example",
		URL:     "https://single.example/admin",
		Cookies: map[string]string{"sid": "clobber-multirole"},
	}})
	pAdmin, _ := pg.GetTaskAuthProfile(task1.ID, "admin")
	pUserAfter, _ := pg.GetTaskAuthProfile(task1.ID, "user")
	if pAdmin.Cookies["sid"] != "admin-sid" || pUserAfter.Cookies["sid"] != "rotated-sid-1" {
		t.Fatalf("ObservePassiveAuth clobbered multi-role profiles: admin=%+v user=%+v", pAdmin.Cookies, pUserAfter.Cookies)
	}

	// 6. BrowserRefreshURL / BrowserRefreshSteps fallback works when LoginFromID is empty.
	if _, err := pg.UpsertTaskAuthProfile(db.TaskAuthProfile{
		TaskID:        task1.ID,
		Name:          "spa_user",
		Role:          "user",
		Domain:        "spa.example",
		RefreshRecipe: json.RawMessage(`{"browser_refresh_url":"https://spa.example/login","browser_refresh_steps":[{"action":"fill","selector":"#user","value":"alice"},{"action":"click","selector":"#submit"}]}`),
		Status:        "stale",
	}); err != nil {
		t.Fatal(err)
	}
	var gotBrowserURL string
	var gotSteps int
	sm.setBrowserRefreshFn(func(_ context.Context, _ int64, recipe RefreshRecipe) (map[string]string, map[string]string, error) {
		gotBrowserURL = recipe.BrowserRefreshURL
		gotSteps = len(recipe.BrowserRefreshSteps)
		return nil, nil, nil
	})
	if ok, rerr := sm.RefreshProfile(context.Background(), task1.ID, "spa_user"); rerr != nil || !ok {
		t.Fatalf("RefreshProfile spa_user failed: ok=%v err=%v", ok, rerr)
	}
	if gotBrowserURL != "https://spa.example/login" || gotSteps != 2 {
		t.Fatalf("unexpected browser refresh invocation: url=%q steps=%d", gotBrowserURL, gotSteps)
	}
}
