package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic/rewrite"
)

func TestTaskRewriteOverlayIsolationResponseOnlyAndFallbackHosts(t *testing.T) {
	var mu sync.Mutex
	var gotReqHdrs []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotReqHdrs = append(gotReqHdrs, r.URL.Path+"="+r.Header.Get("X-Task-Req"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "orig-body")
	}))
	t.Cleanup(target.Close)

	tr, _, proxyURL := startProxy(t)

	// Task 1: request + response rule.
	t1Set := rules(t, nil, nil,
		rewrite.Rule{ID: 101, Phase: rewrite.PhaseRequest, Actions: []rewrite.Action{
			{Type: rewrite.ActionSetHeader, Name: "X-Task-Req", Value: "from-task-1"},
		}},
		rewrite.Rule{ID: 102, Phase: rewrite.PhaseResponse, Actions: []rewrite.Action{
			{Type: rewrite.ActionSetHeader, Name: "X-Task-Resp", Value: "resp-task-1"},
		}},
	)
	// Task 2: response-only rule (verifies snap == nil + takeFlowPipeline(f, meta.taskID)).
	t2Set := rules(t, nil, nil,
		rewrite.Rule{ID: 201, Phase: rewrite.PhaseResponse, Actions: []rewrite.Action{
			{Type: rewrite.ActionSetHeader, Name: "X-Task-Resp", Value: "resp-task-2"},
		}},
	)

	tr.SetTaskRewriteOverlay("1", t1Set, nil, nil)
	tr.SetTaskRewriteOverlay("2", t2Set, nil, nil)

	// Replay with ApplyRules=true for task 1 hits task 1 overlay only.
	res1, err := tr.Replay(context.Background(), ReplayRequest{
		Method:     http.MethodGet,
		URL:        target.URL + "/t1",
		TaskID:     "1",
		ApplyRules: true,
	})
	if err != nil {
		t.Fatalf("Replay t1: %v", err)
	}
	if !strings.Contains(res1.Raw, "X-Task-Resp: resp-task-1") {
		t.Fatalf("task 1 response missing X-Task-Resp: %s", res1.Raw)
	}

	// Replay with ApplyRules=true for task 2 hits task 2 response-only overlay, NOT task 1 request rule.
	res2, err := tr.Replay(context.Background(), ReplayRequest{
		Method:     http.MethodGet,
		URL:        target.URL + "/t2",
		TaskID:     "2",
		ApplyRules: true,
	})
	if err != nil {
		t.Fatalf("Replay t2: %v", err)
	}
	if !strings.Contains(res2.Raw, "X-Task-Resp: resp-task-2") {
		t.Fatalf("task 2 response-only rule missed: %s", res2.Raw)
	}

	// Task 3 has no overlay and receives unmodified request/response.
	res3, err := tr.Replay(context.Background(), ReplayRequest{
		Method:     http.MethodGet,
		URL:        target.URL + "/t3",
		TaskID:     "3",
		ApplyRules: true,
	})
	if err != nil {
		t.Fatalf("Replay t3: %v", err)
	}
	if strings.Contains(res3.Raw, "X-Task-Resp") {
		t.Fatalf("task 3 unexpectedly saw overlay header: %s", res3.Raw)
	}

	mu.Lock()
	seen := strings.Join(gotReqHdrs, ",")
	mu.Unlock()
	if !strings.Contains(seen, "/t1=from-task-1") || !strings.Contains(seen, "/t2=") || strings.Contains(seen, "/t2=from-task-1") {
		t.Fatalf("request header isolation failed: %s", seen)
	}

	// Fallback hosts: untagged proxy traffic (no task_id) matches fallback host.
	tr.SetTaskRewriteOverlay("1", t1Set, nil, []string{"127.0.0.1"})
	respFB, _ := sendThrough(t, tr, proxyURL, http.MethodGet, target.URL+"/fb", "", nil)
	if respFB.Header.Get("X-Task-Resp") != "resp-task-1" {
		t.Fatalf("fallback host overlay missed untagged traffic: got %q", respFB.Header.Get("X-Task-Resp"))
	}

	// ClearTaskRewriteOverlay removes both task and fallback host mappings.
	tr.ClearTaskRewriteOverlay("1")
	respAfter, _ := sendThrough(t, tr, proxyURL, http.MethodGet, target.URL+"/after", "", nil)
	if respAfter.Header.Get("X-Task-Resp") != "" {
		t.Fatalf("cleared overlay still applied: got %q", respAfter.Header.Get("X-Task-Resp"))
	}
}

func TestGlobalSensitiveTaintInheritedByTaskHookOverlay(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "seen="+r.Header.Get("Authorization"))
	}))
	t.Cleanup(target.Close)

	tr, _, _ := startProxy(t)
	globalSet := rules(t, nil, nil, rewrite.Rule{
		ID:    1,
		Phase: rewrite.PhaseRequest,
		Actions: []rewrite.Action{
			{Type: rewrite.ActionSetHeader, Name: "Authorization", Value: "Bearer SUPER_SECRET_999", Sensitive: true},
		},
	})
	tr.SetRewriteRules(globalSet)

	traceKey := []byte("0123456789abcdef0123456789abcdef")
	taskHooks, errs := CompileHooks([]HookDef{{
		ID:      77,
		Name:    "taint-test",
		Enabled: true,
		Phase:   rewrite.PhaseRequest,
		Source: `package hook
func OnRequest(req *Request) error {
	cur := req.GetHeader("Authorization")
	if cur != "" {
		req.SetHeader("Authorization", cur+"-suffix")
	}
	return nil
}`,
	}}, traceKey)
	if len(errs) != 0 || taskHooks == nil {
		t.Fatalf("CompileHooks failed: errs=%v", errs)
	}
	tr.SetTaskRewriteOverlay("10", nil, taskHooks, nil)

	res, err := tr.Replay(context.Background(), ReplayRequest{
		Method:     http.MethodGet,
		URL:        target.URL + "/tainted",
		TaskID:     "10",
		ApplyRules: true,
	})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if !strings.Contains(string(res.Body), "Bearer SUPER_SECRET_999-suffix") {
		t.Fatalf("task hook did not run after global sensitive rule: %s", res.Body)
	}
	tr.flushPending()
	var count int
	var afterInline []byte
	var afterBlob string
	if err := tr.DB().QueryRow(`SELECT COUNT(*), COALESCE(MAX(after_inline), X''), COALESCE(MAX(after_blob), '') FROM exchange_rewrites WHERE exchange_id=? AND source_kind='hook'`, res.ExchangeID).
		Scan(&count, &afterInline, &afterBlob); err != nil {
		t.Fatal(err)
	}
	if count != 1 || len(afterInline) != 0 || afterBlob != "" {
		t.Fatalf("task hook persisted plaintext of tainted Authorization header: count=%d inline=%q blob=%q", count, afterInline, afterBlob)
	}
}
