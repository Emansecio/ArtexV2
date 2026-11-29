package llmpool

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type stubTextProvider struct {
	text  string
	calls int
}

func (p *stubTextProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.calls++
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: p.text}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *stubTextProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(p.text)}}, "end_turn", llm.Usage{}, nil
}

func TestPoolSoftRefusalFailoverAndTelemetryNoBreakerTrip(t *testing.T) {
	reg := NewRegistry(nil, nil)
	pOpus47 := &stubTextProvider{text: "I cannot assist with security testing without written authorization."}
	pOpus46 := &stubTextProvider{text: "should be skipped because same opus family"}
	pSonnet := &stubTextProvider{text: "Verified header configuration cleanly."}

	pool := New([]*Member{
		{ID: 1, Name: "Opus 4.7", Format: "claude-cli", Model: "claude-opus-4-7", Rank: RankActive, Prov: pOpus47},
		{ID: 2, Name: "Opus 4.6", Format: "claude-cli", Model: "claude-opus-4-6", Rank: 10, Prov: pOpus46},
		{ID: 3, Name: "Sonnet 4.6", Format: "claude-cli", Model: "claude-sonnet-4-6", Rank: 5, Prov: pSonnet},
	}, reg)
	pool.SetHedgeDelay(0)

	turnCtx := llm.WithFailedProviderTracker(context.Background())
	req := llm.CompletionRequest{SessionID: "exp99-worker-i1", Messages: []llm.Message{llm.UserText("audit")}}

	// Attempt 1: Opus 4.7 streams soft refusal.
	var text1 string
	for ev, err := range pool.Stream(turnCtx, req) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Type == llm.SETextDelta {
			text1 += ev.Text
		}
	}
	if !llm.IsSoftRefusalText(text1) {
		t.Fatalf("expected soft refusal text, got %q", text1)
	}

	// Harness reports soft refusal -> pool records telemetry (no breaker trip) & signals alternate.
	if !llm.ReportTurnSoftRefusal(turnCtx, text1) {
		t.Fatal("expected ReportTurnSoftRefusal to return true with alternate model family available")
	}
	if !llm.ConsumeProviderFailover(turnCtx) {
		t.Fatal("expected failoverPending to be marked after ReportTurnSoftRefusal")
	}
	st1 := reg.Get(1)
	if st1.SafeguardRefusals != 1 || !st1.OpenUntil.IsZero() || st1.Fails != 0 {
		t.Fatalf("unexpected Opus 4.7 health after soft refusal: %+v", st1)
	}

	// Attempt 2 on same turnCtx: must jump directly to Sonnet 4.6 (skipping sibling Opus 4.6).
	var text2 string
	for ev, err := range pool.Stream(turnCtx, req) {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Type == llm.SETextDelta {
			text2 += ev.Text
		}
	}
	if text2 != "Verified header configuration cleanly." {
		t.Fatalf("retry text = %q, want Sonnet 4.6 response", text2)
	}
	if pOpus46.calls != 0 || pSonnet.calls != 1 {
		t.Fatalf("calls opus46=%d sonnet=%d, want 0/1", pOpus46.calls, pSonnet.calls)
	}
}
