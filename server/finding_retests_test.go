package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type retestProvider struct {
	complete func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (p retestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return p.complete(ctx, req)
}
func (p retestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("test expects non-streaming"))
	}
}

func newRetestServer(t *testing.T) (*Server, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	if err := pg.InitSecrets(td); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: td, tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(0, 0, "retest-server", "retest test", "high", "summary", "original proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment(), agent.ToolResolve(), agent.PromptOverride()
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return s.findingRetestTools(), agent.DeferredInfo{}, func() {}
	})
	agent.SetToolResolve(nil)
	agent.SetPromptOverride(func(string) (string, bool) { return agent.RetesterDefaultPrompt, true })
	t.Cleanup(func() {
		cancel()
		waitRetestIdle(t, s)
		agent.SetToolAugment(oldAugment)
		agent.SetToolResolve(oldResolve)
		agent.SetPromptOverride(oldPrompt)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, fid)
		_, _ = pg.DeleteFinding(fid)
		pg.Close()
	})
	return s, fid
}

func setRetestProvider(s *Server, p retestProvider) {
	s.chatAgent = agent.NewChatAgent(p, "test", s.m.dir, nil, 10000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
}

func retestRequest(handler http.HandlerFunc, method string, id int64, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	r.SetPathValue("id", strconv.FormatInt(id, 10))
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

func waitRetestIdle(t *testing.T, s *Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.chatMu.Lock()
		n := len(s.chatBusy)
		s.chatMu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("conversation did not become idle")
}

func TestRetestActiveStatusLifecycle(t *testing.T) {
	s, fid := newRetestServer(t)
	check := func(want string, conversationID int64) {
		t.Helper()
		w := retestRequest(s.listActiveFindingRetests, http.MethodGet, 0, "")
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		var body struct {
			Retests []db.ActiveFindingRetest `json:"retests"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		var matches []db.ActiveFindingRetest
		for _, item := range body.Retests {
			if item.FindingID == fid {
				matches = append(matches, item)
			}
		}
		if want == "" {
			if len(matches) != 0 {
				t.Fatalf("terminal retest still active: %+v", matches)
			}
		} else if len(matches) != 1 || matches[0].Status != want || matches[0].ConversationID != conversationID {
			t.Fatalf("active=%+v want status=%s conversation=%d", matches, want, conversationID)
		}
		for _, field := range []string{`"snapshot"`, `"evidence"`, `"notes"`, `"summary"`} {
			if strings.Contains(w.Body.String(), field) {
				t.Fatalf("status response leaks %s", field)
			}
		}
	}
	check("", 0)
	for _, terminal := range []string{"completed", "failed", "stopped"} {
		r, c, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "private notes")
		if err != nil {
			t.Fatal(err)
		}
		check("pending", c.ID)
		if _, err := s.m.pg.StartFindingRetest(t.Context(), r.ID); err != nil {
			t.Fatal(err)
		}
		check("running", c.ID)
		if terminal == "completed" {
			if err := s.m.pg.RecordFindingRetestResult(t.Context(), c.ID, "fixed", "summary", "proof"); err != nil {
				t.Fatal(err)
			}
			check("running", c.ID) // A staged verdict is still running until the turn ends.
		}
		if err := s.m.pg.FinishFindingRetest(r.ID, terminal, ""); err != nil {
			t.Fatal(err)
		}
		check("", 0)
	}
}

func TestRetestHTTPThroughConversationAndTools(t *testing.T) {
	s, fid := newRetestServer(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		n := calls.Add(1)
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
		}
		name, input := "get_finding_retest_context", `{}`
		if n == 2 {
			serialized, _ := json.Marshal(req.Messages)
			if !bytes.Contains(serialized, []byte("original proof")) {
				t.Error("agent did not receive source evidence")
			}
			name, input = "record_finding_retest_result", `{"verdict":"inconclusive","summary":"missing test login state","evidence":"checked the original evidence; no valid login state is currently available, so the fix status cannot be confirmed."}`
		}
		if n > 2 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("retest conclusion saved")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: strconv.Itoa(int(n)), Name: name, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingRetest, "POST", fid, `{"notes":"only verify the original interface"}`)
	if w.Code != 202 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("provider not called")
	}
	dup := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
	if dup.Code != 200 || !strings.Contains(dup.Body.String(), `"created":false`) {
		t.Fatalf("duplicate %d %s", dup.Code, dup.Body)
	}
	close(release)
	waitRetestIdle(t, s)
	rows, err := s.m.pg.ListFindingRetests(fid)
	if err != nil || len(rows) != 1 || rows[0].Status != "completed" || rows[0].Verdict != "inconclusive" {
		t.Fatalf("history=%+v err=%v", rows, err)
	}
	if calls.Load() != 3 {
		t.Fatal("unexpected LLM calls", calls.Load())
	}
	f, _ := s.m.pg.GetFinding(fid)
	if f.Status != db.FindingPending || f.Evidence != "original proof" {
		t.Fatal("source modified")
	}
	listing := retestRequest(s.listFindingRetests, "GET", fid, "")
	if listing.Code != 200 || strings.Contains(listing.Body.String(), `"snapshot"`) {
		t.Fatalf("history %d %s", listing.Code, listing.Body)
	}
	res, err := s.findingRetestTools()[1].Call(intercept.WithConvID(t.Context(), *rows[0].ConversationID), json.RawMessage(`{"verdict":"fixed","summary":"bad overwrite","evidence":"bad"}`), nil)
	if err != nil || !res.IsError {
		t.Fatal("sealed result accepted", res, err)
	}
}

func TestRetestStopsFailuresAndNoVerdict(t *testing.T) {
	for _, mode := range []string{"stop", "failure", "no_verdict"} {
		t.Run(mode, func(t *testing.T) {
			s, fid := newRetestServer(t)
			setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if mode == "stop" {
					<-ctx.Done()
					return llm.Message{}, "", llm.Usage{}, ctx.Err()
				}
				if mode == "failure" {
					return llm.Message{}, "", llm.Usage{}, errors.New("test model failed")
				}
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("conclusion not saved")}}, "end_turn", llm.Usage{}, nil
			}})
			w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
			if w.Code != 202 {
				t.Fatalf("create %d %s", w.Code, w.Body)
			}
			if mode == "stop" {
				var body struct {
					Retest db.FindingRetest `json:"retest"`
				}
				_ = json.Unmarshal(w.Body.Bytes(), &body)
				stop := retestRequest(s.pgStopConversation, "POST", *body.Retest.ConversationID, `{}`)
				if stop.Code != 200 || !strings.Contains(stop.Body.String(), "stopping") {
					t.Fatalf("immediate stop: %d %s", stop.Code, stop.Body)
				}
			}
			waitRetestIdle(t, s)
			rows, _ := s.m.pg.ListFindingRetests(fid)
			want := "failed"
			if mode == "stop" {
				want = "stopped"
			}
			if len(rows) != 1 || rows[0].Status != want || rows[0].Error == "" {
				t.Fatalf("expected %s: %+v", want, rows)
			}
		})
	}
}

func TestRetestFixedUpdatesFindingThroughConversation(t *testing.T) {
	s, fid := newRetestServer(t)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "fixed-result", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"fixed","summary":"fix is effective","evidence":"the original trigger condition no longer works; the normal control remains usable."}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("conclusion saved")}}, "end_turn", llm.Usage{}, nil
	}})
	w := retestRequest(s.startFindingRetest, "POST", fid, `{}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f.Status != db.FindingFixed || f.Evidence != "original proof" {
		t.Fatalf("fixed finding=%+v err=%v", f, err)
	}
	// The new manual status is also accepted by the existing update API.
	w = retestRequest(s.patchFinding, "PATCH", fid, `{"status":"fixed"}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"fixed"`) {
		t.Fatalf("manual fixed: %d %s", w.Code, w.Body)
	}
}

func TestRetestValidationSeedingAndScope(t *testing.T) {
	s, fid := newRetestServer(t)
	for _, tc := range []struct {
		id   int64
		body string
		code int
	}{{0, `{}`, 400}, {fid, `{`, 400}, {fid, `{"notes":"` + strings.Repeat("x", 4001) + `"}`, 400}, {999999999, `{}`, 404}, {fid, `{}`, 503}} {
		w := retestRequest(s.startFindingRetest, "POST", tc.id, tc.body)
		if w.Code != tc.code {
			t.Fatalf("code=%d want=%d %s", w.Code, tc.code, w.Body)
		}
	}
	rows, _ := s.m.pg.ListFindingRetests(fid)
	if len(rows) != 0 {
		t.Fatal("invalid request created state")
	}
	for _, tool := range s.findingRetestTools() {
		res, err := tool.Call(t.Context(), json.RawMessage(`{"verdict":"fixed","summary":"x","evidence":"y"}`), nil)
		if err != nil || !res.IsError {
			t.Fatal("unassociated conversation accepted", tool.Name(), res, err)
		}
	}
	a, _ := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if a == nil || a.Builtin {
		t.Fatal("missing editable retester")
	}
	var triggers int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM agent_triggers WHERE agent_key=$1`, db.FindingRetestAgentKey).Scan(&triggers); err != nil || triggers != 0 {
		t.Fatal("unexpected automatic trigger", triggers, err)
	}
	if _, err := s.m.pg.SavePrompt(a.ID, "customized retest prompt", "test", "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	var prompt string
	if err := s.m.pg.QueryRow(`SELECT p.template_text FROM agent_prompts p JOIN agents a ON a.current_prompt_id=p.id WHERE a.key=$1`, a.Key).Scan(&prompt); err != nil || prompt != "customized retest prompt" {
		t.Fatal("seed overwrote prompt", prompt, err)
	}
	_, _ = s.m.pg.SavePrompt(a.ID, agent.RetesterDefaultPrompt, "restore", "test")
}

func newAutoVerifyRetestServer(t *testing.T, severity string) (*Server, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	if err := pg.InitSecrets(td); err != nil {
		t.Fatal(err)
	}
	tr, err := traffic.Open(filepath.Join(td, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		ctx:                  ctx,
		m:                    &Manager{pg: pg, dir: td, traffic: tr, tasks: map[string]*Task{}},
		chatBusy:             map[string]bool{},
		chatCancel:           map[string]context.CancelCauseFunc{},
		deferredPendingTurns: map[string]db.PendingChatTurn{},
		triggerQ:             map[string][]triggeredRun{},
		triggerActive:        map[string]int{},
		triggerCfg:           map[string]triggerBehavior{},
		agentCache:           map[string]cachedAgentEntry{},
		oracleAllowLoopback:  true,
	}
	if err := s.seedFindingRetester(); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("auto-verify retest test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := pg.Exploration(task.ExplorationID).RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: task.ID, VulnClass: "Business Logic", Name: "AutoVerify candidate",
		Severity: severity, Summary: "candidate summary", Evidence: "GET http://127.0.0.1/test",
		Worker: "w", InitialVerificationStatus: db.VerificationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	probeTool := roTool("traffic_replay", "mock probe", objSchema(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text(`{"status":200}`), nil
	})
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment(), agent.ToolResolve(), agent.PromptOverride()
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		tools := append(s.findingRetestTools(), probeTool)
		return tools, agent.DeferredInfo{}, func() {}
	})
	agent.SetToolResolve(nil)
	agent.SetPromptOverride(func(string) (string, bool) { return agent.AutoVerifierPrompt, true })
	t.Cleanup(func() {
		cancel()
		waitRetestIdle(t, s)
		agent.SetToolAugment(oldAugment)
		agent.SetToolResolve(oldResolve)
		agent.SetPromptOverride(oldPrompt)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, rec.FindingID)
		_, _ = pg.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, rec.FindingID)
		_, _ = pg.DeleteFinding(rec.FindingID)
		_ = pg.DeleteTask(task.ID)
		_ = tr.Close()
		pg.Close()
	})
	return s, rec.FindingID
}

func runAutoVerifyAndWait(t *testing.T, s *Server, fid int64) {
	t.Helper()
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("load finding %d: %v", fid, err)
	}
	if _, err := s.launchAutoVerifyConv(context.Background(), f, nil, OracleResult{Oracle: "diagnostic_diff", Verdict: OracleInconclusive}, json.RawMessage(`{"oracle":"diagnostic_diff","verdict":"inconclusive"}`)); err != nil {
		t.Fatalf("launchAutoVerifyConv: %v", err)
	}
	waitRetestIdle(t, s)
}

func TestAutoVerifyReproducedWithoutLiveProbeDowngradesToNeedsReview(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"reproduced","summary":"hallucinated without probe","evidence":"claimed impact"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected reproduced without probe to downgrade to needs_review, got %+v", f)
	}
}

func TestAutoVerifyReproducedWithoutValidS1QuoteDowngradesToNeedsReview(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	exID := "fresh-probe-bad-quote"
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/p','http://127.0.0.1/p',200,'text/plain',0,20,'/p')`, exID, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /p HTTP/1.1','HTTP/1.1 200 OK',?,?)`, exID, []byte{}, []byte("actual server response body"))
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			in := fmt.Sprintf(`{"verdict":"reproduced","summary":"bad quote","evidence":"claimed","proof_traffic_ids":[%q],"evidence_quotes":["nonexistent-fabricated-quote"]}`, exID)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected mismatched S1 quote to downgrade to needs_review, got %+v", f)
	}
}

func TestAutoVerifyReproducedWithFreshTrafficAndS1QuoteVerifiesAndBinds(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	exID := "fresh-probe-good-quote"
	body := []byte(`{"proof":"confirmed-exploit-marker-9876"}`)
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/p','http://127.0.0.1/p',200,'application/json',0,?,'/p')`, exID, time.Now().Unix(), len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /p HTTP/1.1','HTTP/1.1 200 OK',?,?)`, exID, []byte{}, body)
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			in := fmt.Sprintf(`{"verdict":"reproduced","summary":"live proof verified","evidence":"replayed successfully","proof_traffic_ids":[%q],"evidence_quotes":["confirmed-exploit-marker-9876"],"poe_level":3}`, exID)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationVerified || f.PoELevel < 3 {
		t.Fatalf("expected verified PoE>=3 with valid S1 receipt, got %+v", f)
	}
	ft, err := s.m.pg.GetFindingTraffic(context.Background(), fid)
	if err != nil || len(ft.Bindings) != 1 || ft.Bindings[0].Role != "verification" || ft.Bindings[0].Snapshot.SourceTrafficID != exID {
		t.Fatalf("expected bound verification traffic %s, got %+v err=%v", exID, ft, err)
	}
}

func TestAutoVerifyReproducedRejectsStaleWorkerTrafficReuse(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	staleID := "stale-worker-exchange"
	oldTS := time.Now().Add(-1 * time.Hour).Unix()
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/p','http://127.0.0.1/p',200,'application/json',0,40,'/p')`, staleID, oldTS)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /p HTTP/1.1','HTTP/1.1 200 OK',?,?)`, staleID, []byte{}, []byte(`{"proof":"old-worker-marker-12345"}`))
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			in := fmt.Sprintf(`{"verdict":"reproduced","summary":"reused old traffic","evidence":"claimed","proof_traffic_ids":[%q],"evidence_quotes":["old-worker-marker-12345"]}`, staleID)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected stale worker exchange reuse to downgrade to needs_review, got %+v", f)
	}
}

func TestAutoVerifySuppressesPriorRetestsForIndependence(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	prevR, prevC, _, err := s.m.pg.CreateFindingRetest(context.Background(), fid, "prior manual round")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.StartFindingRetest(context.Background(), prevR.ID)
	_ = s.m.pg.RecordFindingRetestResult(context.Background(), prevC.ID, "false_positive", "secret-round1-verdict", "round1 evidence")
	_ = s.m.pg.FinishFindingRetest(prevR.ID, "completed", "")

	_, c2, _, err := s.m.pg.CreateAutoVerificationRun(context.Background(), fid, json.RawMessage(`{}`), "round 2")
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.findingRetestTools()[0].Call(intercept.WithConvID(context.Background(), c2.ID), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("get_finding_retest_context failed: res=%s err=%v", res.Flatten(), err)
	}
	if strings.Contains(res.Flatten(), "secret-round1-verdict") {
		t.Fatalf("auto_verify context leaked prior_retests: %s", res.Flatten())
	}
}

func TestAutoVerifyFalsePositiveHighTriggersSecondOpinionConsensus(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	var convProbes atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		// Each conversation runs 2 turns: probe -> record false_positive -> end.
		hasToolResult := false
		for _, m := range req.Messages {
			for _, cb := range m.Content {
				if cb.Type == llm.BlockToolResult {
					hasToolResult = true
				}
			}
		}
		if !hasToolResult {
			n := convProbes.Add(1)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("p%d", n), Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		}
		alreadySaved := false
		for _, m := range req.Messages {
			for _, cb := range m.Content {
				if cb.Type == llm.BlockToolUse && cb.Name == "record_finding_retest_result" {
					alreadySaved = true
				}
			}
		}
		if !alreadySaved {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "fp", Name: "record_finding_retest_result", Input: json.RawMessage(`{"verdict":"false_positive","summary":"control identical","evidence":"replayed control and matched","block_source":"handler","block_point":"routes/checkout.go:42","block_why":"ownership check rejects foreign tenant_id"}`)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("saved")}}, "end_turn", llm.Usage{}, nil
	}})

	runAutoVerifyAndWait(t, s, fid)
	// Wait briefly in case Round 2 goroutine started as Round 1 finished.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, _ := s.m.pg.ListFindingRetests(fid)
		f, _ := s.m.pg.GetFinding(fid)
		if len(rows) == 2 && rows[0].Status == "completed" && f.VerificationStatus == db.VerificationFalsePositive {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitRetestIdle(t, s)
	rows, _ := s.m.pg.ListFindingRetests(fid)
	if len(rows) != 2 {
		t.Fatalf("expected 2 independent consensus retests, got %d (%+v)", len(rows), rows)
	}
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationFalsePositive || !strings.Contains(f.VerificationNote, "2/2 false_positive") {
		t.Fatalf("expected consensus false_positive closure, got %+v", f)
	}
}

func TestAutoVerifyFalsePositiveHighDivergenceRoutesToNeedsReview(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityCritical)
	var roundCounter atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		hasToolResult := false
		alreadySaved := false
		for _, m := range req.Messages {
			for _, cb := range m.Content {
				if cb.Type == llm.BlockToolResult {
					hasToolResult = true
				}
				if cb.Type == llm.BlockToolUse && cb.Name == "record_finding_retest_result" {
					alreadySaved = true
				}
			}
		}
		if !hasToolResult {
			n := roundCounter.Add(1)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("p%d", n), Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		}
		if !alreadySaved {
			verdict := "false_positive"
			if roundCounter.Load() >= 2 {
				verdict = "needs_review"
			}
			in := fmt.Sprintf(`{"verdict":%q,"summary":"round verdict","evidence":"checked live"}`, verdict)
			if verdict == "false_positive" {
				in = `{"verdict":"false_positive","summary":"round verdict","evidence":"checked live","block_source":"middleware","block_point":"auth.go:19","block_why":"JWT middleware rejects missing role"}`
			}
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("saved")}}, "end_turn", llm.Usage{}, nil
	}})

	runAutoVerifyAndWait(t, s, fid)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, _ := s.m.pg.ListFindingRetests(fid)
		f, _ := s.m.pg.GetFinding(fid)
		if len(rows) == 2 && rows[0].Status == "completed" && f.VerificationStatus == db.VerificationNeedsReview {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitRetestIdle(t, s)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview || !strings.Contains(f.VerificationNote, "diverged") {
		t.Fatalf("expected diverged consensus to route to needs_review, got %+v", f)
	}
}

func TestSeedFindingRetestSchemaUpgradesExistingToolRow(t *testing.T) {
	s, _ := newRetestServer(t)
	legacy := `{"type":"object","properties":{"verdict":{"type":"string"},"summary":{"type":"string"},"evidence":{"type":"string"}},"required":["verdict","summary","evidence"]}`
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$1::jsonb WHERE key='record_finding_retest_result' AND system`, legacy); err != nil {
		t.Fatal(err)
	}
	s.m.pg.InvalidateToolCache()
	s.seedFindingRetestSchema()
	toolRow, err := s.m.pg.GetTool("record_finding_retest_result")
	if err != nil || toolRow == nil {
		t.Fatalf("GetTool: %v", err)
	}
	var doc struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(toolRow.Schema, &doc); err != nil {
		t.Fatal(err)
	}
	for _, prop := range []string{"proof_traffic_ids", "control_traffic_id", "evidence_quotes", "poe_level", "block_source", "block_point", "block_why"} {
		if _, ok := doc.Properties[prop]; !ok {
			t.Fatalf("expected property %q added by seedFindingRetestSchema, got %+v", prop, doc.Properties)
		}
	}
}

func TestHasRetestActiveProbeFallbackIgnoresErroredExecuteExtraTool(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	_, conv, _, err := s.m.pg.CreateAutoVerificationRun(context.Background(), fid, json.RawMessage(`{}`), "fallback probe test")
	if err != nil {
		t.Fatal(err)
	}
	if s.hasRetestActiveProbe(context.Background(), conv.ID) {
		t.Fatal("expected false before any probe")
	}
	// Errored ExecuteExtraTool must NOT count as a successful active probe.
	_, _ = s.m.pg.AppendConvActivity(conv.ID, db.Activity{
		Kind: "tool_use", Tool: actool.ExecuteExtraToolName, ToolUseID: "u-err",
		Detail: `{"tool_name":"traffic_race"}`,
	})
	_, _ = s.m.pg.AppendConvActivity(conv.ID, db.Activity{
		Kind: "tool_result", Tool: actool.ExecuteExtraToolName, ToolUseID: "u-err", IsError: true, Detail: "denied",
	})
	if s.hasRetestActiveProbe(context.Background(), conv.ID) {
		t.Fatal("errored ExecuteExtraTool must not count as active probe")
	}
	// Successful ExecuteExtraTool must count.
	_, _ = s.m.pg.AppendConvActivity(conv.ID, db.Activity{
		Kind: "tool_use", Tool: actool.ExecuteExtraToolName, ToolUseID: "u-ok",
		Detail: `{"tool_name":"traffic_race"}`,
	})
	_, _ = s.m.pg.AppendConvActivity(conv.ID, db.Activity{
		Kind: "tool_result", Tool: actool.ExecuteExtraToolName, ToolUseID: "u-ok", IsError: false, Detail: "ok",
	})
	if !s.hasRetestActiveProbe(context.Background(), conv.ID) {
		t.Fatal("successful ExecuteExtraTool should count as active probe")
	}
}

func TestAutoVerifyReproducedIgnoresBadOptionalControlTrafficID(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	exID := "fresh-probe-with-bad-ctrl"
	body := []byte(`{"proof":"confirmed-optional-ctrl-9876"}`)
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/p','http://127.0.0.1/p',200,'application/json',0,?,'/p')`, exID, time.Now().Unix(), len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /p HTTP/1.1','HTTP/1.1 200 OK',?,?)`, exID, []byte{}, body)
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			in := fmt.Sprintf(`{"verdict":"reproduced","summary":"verified despite bad optional control","evidence":"proof verified","proof_traffic_ids":[%q],"control_traffic_id":"nonexistent-ctrl-id","evidence_quotes":["confirmed-optional-ctrl-9876"]}`, exID)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationVerified {
		t.Fatalf("valid S1 proof should still verify when optional control_traffic_id is invalid, got %+v", f)
	}
}

func TestAutoVerifyReproducedRejectsZeroCapturedAtSnapshot(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	exID := "zero-ts-exchange"
	body := []byte(`{"proof":"zero-ts-marker-12345"}`)
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,0,'127.0.0.1','GET','/p','http://127.0.0.1/p',200,'application/json',0,?,'/p')`, exID, len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /p HTTP/1.1','HTTP/1.1 200 OK',?,?)`, exID, []byte{}, body)
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			in := fmt.Sprintf(`{"verdict":"reproduced","summary":"zero ts","evidence":"claimed","proof_traffic_ids":[%q],"evidence_quotes":["zero-ts-marker-12345"]}`, exID)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected CapturedAt==0 snapshot to be rejected by freshness gate, got %+v", f)
	}
}

func TestAutoVerifyReadBeforeJudgeDowngradesUnreadDismissal(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityMedium)
	exID := "rbj-bound-proof"
	body := []byte(`{"ok":true}`)
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/item','http://127.0.0.1/item',200,'application/json',0,?,'/item')`, exID, time.Now().Unix(), len(body))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /item HTTP/1.1','HTTP/1.1 200 OK',?,?)`, exID, []byte{}, body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.evidenceStore().Bind(context.Background(), fid, []db.TrafficRef{{TrafficID: exID, Role: "proof"}}); err != nil {
		t.Fatal(err)
	}

	// Register get_finding_traffic tool in augment so positive case can read it.
	oldAugment := agent.ToolAugment()
	readTool := roTool("get_finding_traffic", "read bound traffic", objSchema(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text(`{"bindings":1}`), nil
	})
	agent.SetToolAugment(func(ctx context.Context, k string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		tools, def, clean := oldAugment(ctx, k)
		return append(tools, readTool), def, clean
	})

	// 1. Dismissing bound finding as false_positive WITHOUT reading traffic_get/traffic_blob/get_finding_traffic/Read downgrades to needs_review.
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			in := `{"verdict":"false_positive","summary":"dismissed unread","evidence":"skipped reading evidence","block_source":"handler","block_point":"main.go:10","block_why":"sanitized"}`
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview || !strings.Contains(strings.ToLower(f.VerificationNote), "read-before-judge") {
		t.Fatalf("expected unread dismissal to downgrade to needs_review via read-before-judge, got %+v", f)
	}

	// 2. Reset finding to candidate and read evidence via get_finding_traffic before dismissing -> false_positive accepted.
	if _, err := s.m.pg.Exec(`UPDATE findings SET verification_status='candidate', status='pending' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	calls.Store(0)
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "g1", Name: "get_finding_traffic", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 3:
			in := `{"verdict":"false_positive","summary":"verified safe after reading","evidence":"read traffic and confirmed control","block_source":"handler","block_point":"main.go:10","block_why":"ownership check enforced"}`
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f2, _ := s.m.pg.GetFinding(fid)
	if f2.VerificationStatus != db.VerificationFalsePositive {
		t.Fatalf("expected false_positive after reading bound traffic, got %+v", f2)
	}
}

func TestAutoVerifySymmetricDisproofRequiresStructuredBasis(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityMedium)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
		case 2:
			// Missing block_source / block_point / block_why
			in := `{"verdict":"false_positive","summary":"no basis","evidence":"looks safe"}`
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview || !strings.Contains(strings.ToLower(f.VerificationNote), "symmetric disproof") {
		t.Fatalf("expected false_positive without block_* fields to downgrade to needs_review, got %+v", f)
	}
}

func TestAutoVerifyDifferentialControlPoCRequiredForDifferentialClasses(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	if _, err := s.m.pg.Exec(`UPDATE findings SET vulnclass='SQLi', name='Boolean SQLi' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}

	nowTS := time.Now().Unix()
	insertEx := func(id string, ts int64, status int, body string) {
		t.Helper()
		_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/item','http://127.0.0.1/item',?,'application/json',0,?,'/item')`, id, ts, status, len(body))
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /item HTTP/1.1',?,?,?)`, id, fmt.Sprintf("HTTP/1.1 %d OK", status), []byte{}, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
	}

	origID := "diff-orig-sqli"
	proofID := "diff-proof-sqli"
	sameCtrlID := "diff-ctrl-nondivergent"
	goodCtrlID := "diff-ctrl-divergent"
	insertEx(origID, nowTS-60, 200, `{"user":"alice","sql_leak":"secret-sqli-row-8899"}`)
	insertEx(proofID, nowTS, 200, `{"user":"alice","sql_leak":"secret-sqli-row-8899","ts":"2026-12-07T10:00:00Z"}`)
	// Differs ONLY by ISO timestamp (normalized out by NormalizeDynamicNoise) and still contains the S1 quote!
	insertEx(sameCtrlID, nowTS, 200, `{"user":"alice","sql_leak":"secret-sqli-row-8899","ts":"2026-12-07T10:00:05Z"}`)
	insertEx(goodCtrlID, nowTS, 200, `{"user":null}`)

	if _, err := s.evidenceStore().Bind(context.Background(), fid, []db.TrafficRef{{TrafficID: origID, Role: "proof"}}); err != nil {
		t.Fatal(err)
	}

	runWithCtrl := func(ctrlJSON string) *db.DBFinding {
		if _, err := s.m.pg.Exec(`UPDATE findings SET verification_status='candidate', status='pending' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			switch calls.Add(1) {
			case 1:
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "p1", Name: "traffic_replay", Input: json.RawMessage(`{}`)}}}, "tool_use", llm.Usage{}, nil
			case 2:
				in := fmt.Sprintf(`{"verdict":"reproduced","summary":"sqli check","evidence":"replayed",%s"proof_traffic_ids":[%q],"evidence_quotes":["secret-sqli-row-8899"]}`, ctrlJSON, proofID)
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "r1", Name: "record_finding_retest_result", Input: json.RawMessage(in)}}}, "tool_use", llm.Usage{}, nil
			default:
				return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
			}
		}})
		runAutoVerifyAndWait(t, s, fid)
		f, _ := s.m.pg.GetFinding(fid)
		return f
	}

	// 1. Missing control_traffic_id -> downgraded to needs_review.
	f1 := runWithCtrl("")
	if f1.VerificationStatus != db.VerificationNeedsReview || !strings.Contains(strings.ToLower(f1.VerificationNote), "differential control") {
		t.Fatalf("expected missing control_traffic_id to downgrade to needs_review, got %+v", f1)
	}

	// 2. Non-divergent control_traffic_id (only timestamp noise differs) -> downgraded to needs_review.
	f2 := runWithCtrl(fmt.Sprintf(`"control_traffic_id":%q,`, sameCtrlID))
	if f2.VerificationStatus != db.VerificationNeedsReview || !strings.Contains(strings.ToLower(f2.VerificationNote), "diverge") {
		t.Fatalf("expected non-divergent control_traffic_id to downgrade to needs_review, got %+v", f2)
	}

	// 3. Divergent fresh control_traffic_id -> verified.
	f3 := runWithCtrl(fmt.Sprintf(`"control_traffic_id":%q,`, goodCtrlID))
	if f3.VerificationStatus != db.VerificationVerified || f3.PoELevel < 3 {
		t.Fatalf("expected divergent control_traffic_id to verify SQLi, got %+v", f3)
	}
}

func TestAutoVerifySelectsDistinctVerifierModelFamilyWithSingleProviderFallback(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	pg := s.m.pg
	if err := pg.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	reg := llmpool.NewRegistry(nil, nil)
	s.llmHealth = reg

	// Isolate llm_profiles table rows created in this test.
	var priorDefaultID int64
	_ = pg.QueryRow(`SELECT id FROM llm_profiles WHERE is_default LIMIT 1`).Scan(&priorDefaultID)
	var createdIDs []int64
	// Temporarily mark any pre-existing profiles pool_exclude=true so PoolProfiles reflects only our test setup, and restore in Cleanup.
	type prevExcl struct {
		id   int64
		excl bool
	}
	var savedExcl []prevExcl
	rows, err := pg.Query(`SELECT id, pool_exclude FROM llm_profiles`)
	if err == nil {
		for rows.Next() {
			var pe prevExcl
			if rows.Scan(&pe.id, &pe.excl) == nil {
				savedExcl = append(savedExcl, pe)
			}
		}
		rows.Close()
	}
	_, _ = pg.Exec(`UPDATE llm_profiles SET pool_exclude=true, is_default=false`)
	t.Cleanup(func() {
		for _, id := range createdIDs {
			_, _ = pg.Exec(`DELETE FROM task_llm_profiles WHERE profile_id=$1`, id)
			_, _ = pg.Exec(`UPDATE tasks SET llm_profile_id=NULL, active_llm_profile_id=NULL WHERE llm_profile_id=$1 OR active_llm_profile_id=$1`, id)
			_, _ = pg.Exec(`UPDATE agents SET llm_profile_id=NULL WHERE llm_profile_id=$1`, id)
			_, _ = pg.Exec(`UPDATE conversations SET llm_profile_id=NULL WHERE llm_profile_id=$1`, id)
			_, _ = pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id)
		}
		for _, pe := range savedExcl {
			_, _ = pg.Exec(`UPDATE llm_profiles SET pool_exclude=$2 WHERE id=$1`, pe.id, pe.excl)
		}
		if priorDefaultID > 0 {
			_, _ = pg.Exec(`UPDATE llm_profiles SET is_default=true WHERE id=$1`, priorDefaultID)
		}
	})

	saveProf := func(name, format, model string, prio int) int64 {
		id, err := pg.SaveProfile(&db.LLMProfile{
			Name:     name,
			Format:   format,
			Model:    model,
			APIKey:   "sk-test-" + name,
			Priority: prio,
		})
		if err != nil {
			t.Fatal(err)
		}
		createdIDs = append(createdIDs, id)
		return id
	}

	// 1. Single-provider setup: only worker's own profile exists -> falls back cleanly without error.
	pOpusA := saveProf("fv-opus-a", "anthropic", "claude-opus-4-6", 100)
	f, _ := pg.GetFinding(fid)
	if _, err := pg.Exec(`UPDATE tasks SET llm_profile_id=$2, active_llm_profile_id=$2 WHERE id=$1`, *f.TaskID, pOpusA); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`INSERT INTO task_llm_profiles(task_id, profile_id, position, status) VALUES ($1,$2,0,'ready') ON CONFLICT DO NOTHING`, *f.TaskID, pOpusA); err != nil {
		t.Fatal(err)
	}
	singleChoice := s.selectVerifierProfileID(f)
	if singleChoice == nil || *singleChoice != pOpusA {
		t.Fatalf("single-provider fallback: got %v, want %d", singleChoice, pOpusA)
	}

	// 2. Multi-provider setup: add sibling same-family Opus and distinct-family OpenAI GPT -> must pick distinct family!
	pOpusB := saveProf("fv-opus-b", "anthropic", "claude-opus-4-7", 90)
	pGPT := saveProf("fv-gpt", "openai", "gpt-5.2", 50)
	distinctChoice := s.selectVerifierProfileID(f)
	if distinctChoice == nil || *distinctChoice != pGPT {
		t.Fatalf("expected distinct ModelFamily profile (%d), got %v (sibling same-family was %d)", pGPT, distinctChoice, pOpusB)
	}

	// 3. When distinct-family profile circuit is open, fall back to healthy different profile ID (pOpusB).
	reg.Restore(pGPT, llmpool.State{OpenUntil: time.Now().Add(time.Minute), Trips: 1})
	fallbackDiffID := s.selectVerifierProfileID(f)
	if fallbackDiffID == nil || *fallbackDiffID != pOpusB {
		t.Fatalf("expected healthy different profile ID (%d) when %d is open, got %v", pOpusB, pGPT, fallbackDiffID)
	}

	// 4. Verify resolveChatAgent honors conversation.LLMProfileID for retester even when agents.llm_profile_id is pinned.
	retesterAgent, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || retesterAgent == nil {
		t.Fatal(err)
	}
	prevRetesterProf := retesterAgent.LLMProfileID
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE agents SET llm_profile_id=$2 WHERE key=$1`, db.FindingRetestAgentKey, prevRetesterProf)
		s.invalidateAgentCache(db.FindingRetestAgentKey)
	})
	_, _ = pg.Exec(`UPDATE agents SET llm_profile_id=$2 WHERE key=$1`, db.FindingRetestAgentKey, pOpusA)
	s.invalidateAgentCache(db.FindingRetestAgentKey)
	// Verify CreateAutoVerificationRunWithProfile pins conv.LLMProfileID to pOpusB.
	_, conv, created, err := pg.CreateAutoVerificationRunWithProfile(context.Background(), fid, json.RawMessage(`{}`), "cross-model", &pOpusB)
	if err != nil || !created || conv == nil || conv.LLMProfileID == nil || *conv.LLMProfileID != pOpusB {
		t.Fatalf("expected conversation pinned to %d, got conv=%+v created=%v err=%v", pOpusB, conv, created, err)
	}
	if eff := s.effectiveProfileForAgent(db.FindingRetestAgentKey, conv.LLMProfileID); eff == nil || *eff != pOpusA {
		t.Fatalf("sanity check: effectiveProfileForAgent should reflect agent pin %d, got %v", pOpusA, eff)
	}
	if ca := s.resolveChatAgent(conv); ca == nil {
		t.Fatalf("expected resolveChatAgent to return non-nil ChatAgent for pinned conversation profile %d", pOpusB)
	}
	// Verify resolveChatAgent actually picks pOpusB over agent-pinned pOpusA by checking provider model name.
	if ca := s.resolveChatAgent(conv); ca != s.chatAgentForProfile(pOpusB) {
		t.Fatalf("expected resolveChatAgent to prefer conversation profile %d over agent pin %d", pOpusB, pOpusA)
	}
}
