package traffic

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnomalyScorerMedianMADTimingOutlierAndOOBHit(t *testing.T) {
	observed := []*fuzzResult{
		{status: 200, body: []byte("ok"), durationMS: 50, respHeaders: http.Header{"Content-Type": {"text/plain"}}},
		{status: 200, body: []byte("ok"), durationMS: 55, respHeaders: http.Header{"Content-Type": {"text/plain"}}},
		{status: 200, body: []byte("ok"), durationMS: 48, respHeaders: http.Header{"Content-Type": {"text/plain"}}},
		{status: 200, body: []byte("ok"), durationMS: 52, respHeaders: http.Header{"Content-Type": {"text/plain"}}},
		{status: 200, body: []byte("ok"), durationMS: 3200, respHeaders: http.Header{"Content-Type": {"text/plain"}}},
		{status: 200, body: []byte("ok"), durationMS: 51, oobHit: true, respHeaders: http.Header{"Content-Type": {"text/plain"}}},
	}
	scorer := NewAnomalyScorer(observed)
	normalScore := scorer.Score(observed[0])
	slowScore := scorer.Score(observed[4])
	oobScore := scorer.Score(observed[5])
	if slowScore <= normalScore*2 {
		t.Fatalf("expected MAD timing outlier score (%v) >> normal score (%v)", slowScore, normalScore)
	}
	if oobScore <= slowScore {
		t.Fatalf("expected OOB hit score (%v) > timing outlier score (%v)", oobScore, slowScore)
	}
}

type stubOOBProvider struct {
	minted int
	polled int
}

func (s *stubOOBProvider) Mint(_ context.Context, _, _ int64, tag, _, _, _ string) (string, string, error) {
	s.minted++
	return "corr-" + tag, tag + ".oob.test", nil
}

func (s *stubOOBProvider) Poll(_ context.Context, _ int64, _ string, _ bool) ([]OOBInteraction, error) {
	s.polled++
	return []OOBInteraction{{CorrID: "corr-fuzz-0", Protocol: "dns"}}, nil
}

func TestFuzzBlindOOBHitEmitsOutlierOnIdenticalHTTPResponse(t *testing.T) {
	tr, _ := openTraffic(t)
	rec := &fuzzRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.add(r.URL.Query().Get("cb"))
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	baseID := seedExchangeForTools(t, tr, "GET", srv.URL+"/hook?cb=init", 200, "text/plain", nil, []byte("ok"), "77", "proxy", 1000)
	oob := &stubOOBProvider{}
	rep, err := tr.RunFuzz(context.Background(), FuzzSpec{
		FromID:      baseID,
		Mode:        "sniper",
		Targets:     []string{"query:cb"},
		PayloadSets: []FuzzPayloadSet{{Type: "list", Values: []string{"http://{{OOB}}/hit", "http://example.invalid/miss"}}},
		TaskID:      "77",
	}, ToolOptions{OOB: oob})
	if err != nil {
		t.Fatalf("RunFuzz: %v", err)
	}
	if oob.minted != 1 || oob.polled != 1 {
		t.Fatalf("expected minted=1 polled=1, got minted=%d polled=%d", oob.minted, oob.polled)
	}
	seen := rec.take()
	var sawExpanded bool
	for _, v := range seen {
		if strings.Contains(v, "fuzz-0.oob.test") {
			sawExpanded = true
		}
	}
	if !sawExpanded {
		t.Fatalf("expected {{OOB}} placeholder expansion in request, got %v", seen)
	}
	if len(rep.Outliers) != 1 || !rep.Outliers[0].OOBHit || rep.Outliers[0].OOBCorrID != "corr-fuzz-0" || !strings.Contains(rep.Outliers[0].Reason, "oob_hit") {
		t.Fatalf("expected 1 blind OOB outlier with oob_hit reason, got %+v", rep.Outliers)
	}
}
