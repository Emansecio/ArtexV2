package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
)

func TestTrafficOverviewIncludesDegradedEgressHealth(t *testing.T) {
	t.Setenv("ARTEX_EGRESS_ADAPTIVE", "1")
	prev := egress.Current().Profile()
	egress.SetProfile(egress.Profile{Name: "test", RPS: 100, Burst: 100, MaxPerHost: 4, MaxGlobal: 10})
	t.Cleanup(func() { egress.SetProfile(prev) })
	g := egress.Current()
	host := "degraded-p4.example.test"
	g.PreArm(host, "cloudflare")
	g.QuarantineHost(host, 2*time.Minute)
	t.Cleanup(func() { g.QuarantineHost(host, 0) })

	// Task with NO scoped/captured hosts must NOT leak degraded hosts from other tasks.
	sNoScope := &Server{m: &Manager{}}
	if ov := sNoScope.trafficOverviewForTask(context.Background(), 999999); len(ov.EgressHealth) != 0 {
		t.Fatalf("expected no cross-task egress health leak for unscoped task, got %+v", ov.EgressHealth)
	}

	// Task whose scope includes host sees its own degraded egress health.
	pg := openScratchPGForServerTest(t, "egress_health")
	task, err := pg.CreateTask("egress scope test", "check", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	as := pg.Assets()
	assetID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: host, TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = as.DeleteByIDs([]int64{assetID}) })
	s := &Server{m: &Manager{pg: pg, assets: as}}
	ov := s.trafficOverviewForTask(context.Background(), task.ID)
	var found bool
	for _, eh := range ov.EgressHealth {
		if eh.Host == host && eh.Status == "quarantined" && eh.WAFVendor == "cloudflare" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected degraded host %q in EgressHealth, got %+v", host, ov.EgressHealth)
	}
}

func TestHarvestBrowserAuthStateAndApplyProfileToBrowserTools(t *testing.T) {
	storageTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_storage_state",
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Filename string `json:"filename"`
			}
			_ = json.Unmarshal(raw, &in)
			payload := `{"cookies":[{"name":"sid","value":"secret-cookie-1","domain":".app.example.com"}],"origins":[{"origin":"https://other.evil.test","localStorage":[{"name":"access_token","value":"eyJhbGciOiJIUzI1NiJ9.wrong.sig"}]},{"origin":"https://app.example.com","localStorage":[{"name":"isAuthenticated","value":"true"},{"name":"csrf_token","value":"csrf-1234567890"},{"name":"access_token","value":"eyJhbGciOiJIUzI1NiJ9.payload.sig"}]}]}`
			if in.Filename != "" {
				if err := os.WriteFile(in.Filename, []byte(payload), 0o600); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text("Saved storage state to " + in.Filename), nil
			}
			return actool.Text(payload), nil
		},
	})
	var appliedFromFile bool
	setStorageTool := actool.Build(actool.Spec{
		Name: "mcp__browser__browser_set_storage_state",
		Run: func(_ context.Context, raw json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in struct {
				Filename string `json:"filename"`
			}
			if err := json.Unmarshal(raw, &in); err != nil || in.Filename == "" {
				return actool.Errorf("filename required"), nil
			}
			b, err := os.ReadFile(in.Filename)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.Contains(string(b), "secret-cookie-1") {
				appliedFromFile = true
			}
			return actool.Text(`{"ok":true}`), nil
		},
	})
	tools := []actool.CoreTool{storageTool, setStorageTool}
	cookies, headers := harvestBrowserAuthState(context.Background(), tools, "https://app.example.com/dashboard", RefreshRecipe{})
	if cookies["sid"] != "secret-cookie-1" {
		t.Fatalf("expected harvested sid cookie, got %+v", cookies)
	}
	if headers["Authorization"] != "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig" {
		t.Fatalf("expected harvested same-origin JWT header (skipping evil origin, isAuthenticated, csrf_token), got %+v", headers)
	}

	// Also verify plain-text Patchright browser_cookie_list parsing.
	plainCookies := map[string]string{}
	parseBrowserCookieList("- sid=plain-val (domain: .app.example.com, path: /)\n- foreign=nope (domain: .other.test, path: /)\n", "app.example.com", plainCookies)
	if plainCookies["sid"] != "plain-val" || plainCookies["foreign"] != "" {
		t.Fatalf("parseBrowserCookieList plain text failed: %+v", plainCookies)
	}

	prof := db.TaskAuthProfile{
		Name:    "user_a",
		Domain:  "app.example.com:8443",
		Cookies: cookies,
		Headers: headers,
	}
	n, err := applyProfileToBrowserTools(context.Background(), prof, tools)
	if err != nil || n != 1 || !appliedFromFile {
		t.Fatalf("applyProfileToBrowserTools = (%d, %v), appliedFromFile=%v; want (1, nil, true)", n, err, appliedFromFile)
	}
}

func TestMaterializeBrowserMCPAddsInitScript(t *testing.T) {
	tmp := t.TempDir()
	collectorDir := filepath.Join(tmp, "patchright-mcp")
	if err := os.MkdirAll(collectorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	collectorFile := filepath.Join(collectorDir, "client-collector.js")
	if err := os.WriteFile(collectorFile, []byte("(() => {})();"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := &db.MCPServer{Name: "browser", Command: "patchright-mcp", Args: json.RawMessage(`["--headless"]`)}
	mat := materializeBrowserMCPForTask(base, 42, "", "", tmp)
	if !strings.Contains(string(mat.Args), "--init-script") {
		t.Fatalf("expected --init-script in materialized browser args, got %s", string(mat.Args))
	}
}

func TestAuthMatrixStructuralIDSwapsAndGraphQL(t *testing.T) {
	// Swapping "1" -> "2" must NOT corrupt /v1/ or JSON key names.
	swappedURL := applyURLObjectIDSwaps("https://api.example.com/v1/users/1/orders?id=1&v=v1", map[string]string{"1": "2"})
	if !strings.Contains(swappedURL, "/v1/users/2/orders") || !strings.Contains(swappedURL, "id=2") || !strings.Contains(swappedURL, "v=v1") {
		t.Fatalf("applyURLObjectIDSwaps corrupted URL: %s", swappedURL)
	}

	swappedBody := applyBodyObjectIDSwaps([]byte(`{"user1_id":1,"nested":{"id":"1","label":"item1"}}`), "application/json", map[string]string{"1": "2"})
	s := string(swappedBody)
	if !strings.Contains(s, `"user1_id":2`) || !strings.Contains(s, `"id":"2"`) || !strings.Contains(s, `"label":"item1"`) {
		t.Fatalf("applyBodyObjectIDSwaps corrupted JSON: %s", s)
	}

	// GraphQL 200 OK with errors and null data must be detected as denied.
	if !isGraphQLDeniedResponse([]byte(`{"data":{"user":null},"errors":[{"message":"Forbidden"}]}`)) {
		t.Fatal("expected GraphQL errors+null data to be detected as denied")
	}
	if isGraphQLDeniedResponse([]byte(`{"data":{"user":{"id":1,"email":"a@b.com"}}}`)) {
		t.Fatal("valid GraphQL data response must not be detected as denied")
	}

	// Recursive sharedJSONObjectKeys must include nested dotted paths.
	keys := sharedJSONObjectKeys(
		[]byte(`{"data":{"user":{"id":1,"email":"a@b.com"}}}`),
		[]byte(`{"data":{"user":{"id":2,"email":"c@d.com"}}}`),
	)
	joined := strings.Join(keys, ",")
	if !strings.Contains(joined, "data.user.email") {
		t.Fatalf("expected nested key data.user.email in %v", keys)
	}

	// Form-urlencoded starting with a numeric key must NOT be truncated by JSON scalar decode.
	swappedForm := string(applyBodyObjectIDSwaps([]byte("123=foo&user_id=1"), "application/x-www-form-urlencoded", map[string]string{"1": "2"}))
	if !strings.Contains(swappedForm, "123=foo") || !strings.Contains(swappedForm, "user_id=2") {
		t.Fatalf("applyBodyObjectIDSwaps corrupted form body starting with digit: %s", swappedForm)
	}

	// GraphQL operationName extraction.
	op := extractGraphQLOperationName("https://api.example.com/graphql", []byte(`{"operationName":"GetUserProfile","query":"query GetUserProfile { me { id } }"}`))
	if op != "GetUserProfile" {
		t.Fatalf("extractGraphQLOperationName = %q, want GetUserProfile", op)
	}
}
