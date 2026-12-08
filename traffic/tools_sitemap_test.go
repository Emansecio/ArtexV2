package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
)

func TestQuerySiteMapGroupingAndTaskSurfaceSummary(t *testing.T) {
	tr, _ := openTraffic(t)

	// Multiple hits to parameterized endpoint /api/users/{id}
	seedExchangeForTools(t, tr, "GET", "https://api.acme.test/api/users/1", 200, "application/json; charset=utf-8", nil, []byte(`{"id":1,"name":"alice"}`), "42", "proxy", 1000)
	seedExchangeForTools(t, tr, "GET", "https://api.acme.test/api/users/2", 403, "application/json", nil, []byte(`{"err":"no"}`), "42", "proxy", 1010)
	latestUserID := seedExchangeForTools(t, tr, "GET", "https://api.acme.test/api/users/3", 200, "application/json", nil, []byte(`{"id":3,"name":"charlie-longer-body"}`), "42", "proxy", 1020)

	// Distinct method on same path
	seedExchangeForTools(t, tr, "PUT", "https://api.acme.test/api/users/1", 200, "application/json", []byte(`{"role":"user"}`), []byte(`{"ok":true}`), "42", "proxy", 1005)
	// Static asset (should be excluded by default)
	seedExchangeForTools(t, tr, "GET", "https://api.acme.test/assets/main.css", 200, "text/css", nil, []byte("body{}"), "42", "proxy", 1015)
	// Another task's host
	seedExchangeForTools(t, tr, "GET", "https://other.acme.test/admin/panel", 200, "text/html", nil, []byte("<html>admin</html>"), "99", "proxy", 1030)

	routes, total, err := tr.QuerySiteMap(SiteMapQuery{Host: "api.acme.test"})
	if err != nil {
		t.Fatalf("QuerySiteMap: %v", err)
	}
	if total != 2 || len(routes) != 2 {
		t.Fatalf("got total=%d routes=%+v, want 2 deduplicated non-static routes", total, routes)
	}
	// Ordered by last_ts DESC so GET /api/users/{id} (ts=1020) comes first.
	r0 := routes[0]
	if r0.Method != "GET" || r0.Hits != 3 || r0.SampleID != latestUserID || r0.ContentType != "application/json" {
		t.Fatalf("route[0] = %+v, want GET hits=3 sample_id=%s ct=application/json", r0, latestUserID)
	}
	if !slices.Equal(r0.Statuses, []int{200, 403}) {
		t.Fatalf("route[0].Statuses = %v, want [200 403]", r0.Statuses)
	}
	if r0.MinLen != len(`{"err":"no"}`) || r0.MaxLen != len(`{"id":3,"name":"charlie-longer-body"}`) {
		t.Fatalf("route[0] len range = [%d..%d]", r0.MinLen, r0.MaxLen)
	}

	// Methods + PathPrefix filter via tool handler with RunContextFrom.
	opts := ToolOptions{
		RunContextFrom: func(context.Context) (int64, int64) { return 42, 0 },
	}
	out, isErr := callToolWithOpts(t, tr, opts, context.Background(), "traffic_sitemap", `{"task_only":true,"methods":["put"],"path_prefix":"/api/"}`)
	if isErr {
		t.Fatalf("traffic_sitemap error: %s", out)
	}
	var resp struct {
		TotalUniqueRoutes int            `json:"total_unique_routes"`
		Routes            []SiteMapRoute `json:"routes"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("unmarshal sitemap response: %v", err)
	}
	if resp.TotalUniqueRoutes != 1 || len(resp.Routes) != 1 || resp.Routes[0].Method != "PUT" {
		t.Fatalf("sitemap tool output = %+v, want 1 PUT route", resp)
	}

	// TaskSurfaceSummary isolates task 42 from task 99.
	summary, err := tr.TaskSurfaceSummary("42", 8)
	if err != nil {
		t.Fatalf("TaskSurfaceSummary: %v", err)
	}
	if summary.TaskID != "42" || summary.TotalUniqueRoutes != 2 || !slices.Equal(summary.Hosts, []string{"api.acme.test"}) {
		t.Fatalf("summary = %+v", summary)
	}

	// Pagination correctness with COUNT(*) OVER(): offset=0, offset=1, offset>=total.
	for i := 0; i < 3; i++ {
		seedExchangeForTools(t, tr, "GET", fmt.Sprintf("https://page.acme.test/r%d", i), 200, "application/json", nil, []byte(`{}`), "43", "proxy", int64(2000+i))
	}
	p0, tot0, err := tr.QuerySiteMapContext(t.Context(), SiteMapQuery{Host: "page.acme.test", Limit: 2, Offset: 0})
	if err != nil || tot0 != 3 || len(p0) != 2 {
		t.Fatalf("page0 = (%d, %d, %v), want len=2 total=3", len(p0), tot0, err)
	}
	p1, tot1, err := tr.QuerySiteMapContext(t.Context(), SiteMapQuery{Host: "page.acme.test", Limit: 2, Offset: 1})
	if err != nil || tot1 != 3 || len(p1) != 2 {
		t.Fatalf("page1 = (%d, %d, %v), want len=2 total=3", len(p1), tot1, err)
	}
	pEnd, totEnd, err := tr.QuerySiteMapContext(t.Context(), SiteMapQuery{Host: "page.acme.test", Limit: 2, Offset: 10})
	if err != nil || totEnd != 3 || len(pEnd) != 0 {
		t.Fatalf("pageEnd = (%d, %d, %v), want len=0 total=3", len(pEnd), totEnd, err)
	}
}
