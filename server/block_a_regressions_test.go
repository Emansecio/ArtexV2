package server

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestFilterReportFindingsExcludesQuarantinedOnly(t *testing.T) {
	nodes := []*db.Node{
		{ID: 1, Kind: db.KindFinding},
		{ID: 2, Kind: db.KindFinding},
		{ID: 3, Kind: db.KindFinding},
		{ID: 4, Kind: db.KindFinding},
		{ID: 5, Kind: db.KindFinding}, // legacy node without quality record
	}
	quality := map[int64]db.FindingQuality{
		1: {VerificationStatus: db.VerificationCandidate},
		2: {VerificationStatus: db.VerificationFalsePositive},
		3: {VerificationStatus: db.VerificationVerified},
		4: {VerificationStatus: db.VerificationNeedsReview},
	}
	got := filterReportFindings(nodes, quality)
	if len(got) != 3 {
		t.Fatalf("want 3 non-quarantined findings, got %d (%+v)", len(got), got)
	}
	wantIDs := []int64{3, 4, 5}
	for i, w := range wantIDs {
		if got[i].ID != w {
			t.Fatalf("got[%d].ID = %d, want %d", i, got[i].ID, w)
		}
	}
}

func TestAutoVerifyFixedWithoutProbeDowngradesToNeedsReview(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if calls.Add(1) == 1 {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "r1",
				Name:  "record_finding_retest_result",
				Input: json.RawMessage(`{"verdict":"fixed","summary":"claimed fixed without probe","evidence":"assumed patched"}`),
			}}}, "tool_use", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.VerificationStatus != db.VerificationNeedsReview {
		t.Fatalf("expected fixed without probe to downgrade to needs_review, got status=%q verif=%q", f.Status, f.VerificationStatus)
	}
}

func TestAutoVerifyFixedWithLiveProbeAndConcise403PassesWithoutPoEFloor(t *testing.T) {
	s, fid := newAutoVerifyRetestServer(t, db.SeverityHigh)
	exID := "fresh-fix-probe-403"
	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,'127.0.0.1','GET','/admin','http://127.0.0.1/admin',403,'text/plain',0,14,'/admin')`, exID, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,'GET /admin HTTP/1.1','HTTP/1.1 403 Forbidden',?,?)`, exID, []byte{}, []byte("Access Denied!"))
	if err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		switch calls.Add(1) {
		case 1:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "p1",
				Name:  "traffic_replay",
				Input: json.RawMessage(`{}`),
			}}}, "tool_use", llm.Usage{}, nil
		case 2:
			// Explicitly omit poe_level (or pass 0) and cite a concise 403 body.
			in := fmt.Sprintf(`{"verdict":"fixed","summary":"access now denied","evidence":"probe returned 403","proof_traffic_ids":[%q],"evidence_quotes":["Access Denied!"]}`, exID)
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{
				Type:  llm.BlockToolUse,
				ID:    "r1",
				Name:  "record_finding_retest_result",
				Input: json.RawMessage(in),
			}}}, "tool_use", llm.Usage{}, nil
		default:
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
	}})
	runAutoVerifyAndWait(t, s, fid)
	f, _ := s.m.pg.GetFinding(fid)
	if f.Status != db.FindingFixed || f.VerificationStatus != db.VerificationVerified {
		t.Fatalf("expected fixed with live probe + fresh 403 snapshot to pass, got status=%q verif=%q note=%q", f.Status, f.VerificationStatus, f.VerificationNote)
	}
}
