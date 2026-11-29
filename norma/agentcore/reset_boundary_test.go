package agentcore

import (
	"context"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
)

type captureBoundaryProvider struct {
	seenCounts []int
}

func (p *captureBoundaryProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.seenCounts = append(p.seenCounts, len(req.Messages))
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureBoundaryProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.seenCounts = append(p.seenCounts, len(req.Messages))
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}}, "end_turn", llm.Usage{}, nil
}

func TestSessionResetWithBoundaryNonDestructiveAndResume(t *testing.T) {
	tx := transcript.NewStore(t.TempDir())
	defer tx.Close()
	prov := &captureBoundaryProvider{}

	s := NewSession(Options{
		Provider:       prov,
		PermissionMode: permission.ModeBypass,
		Transcript:     tx,
		SessionID:      "exp1-worker-i7",
	})
	defer s.Close()

	for _, err := range s.Prompt(context.Background(), "turn 1 noisy context") {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, err := range s.Prompt(context.Background(), "turn 2 more noise") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(llm.MessagesForAPI(s.Messages())) != 4 {
		t.Fatalf("active messages before boundary = %d, want 4", len(llm.MessagesForAPI(s.Messages())))
	}

	if !s.ResetWithBoundary("clean_slate_checkpoint") {
		t.Fatal("ResetWithBoundary returned false for default session")
	}
	for _, err := range s.Prompt(context.Background(), "clean checkpoint resume") {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Third call must see ONLY the <system-reminder> + single post-boundary user prompt (len == 2),
	// dropping the 4 prior messages from turns 1 and 2.
	if len(prov.seenCounts) != 3 || prov.seenCounts[0] != 2 || prov.seenCounts[1] != 4 || prov.seenCounts[2] != 2 {
		t.Fatalf("seen message counts = %v, want [2 4 2] (system-reminder + 1 clean post-boundary message)", prov.seenCounts)
	}
	// Full history remains preserved non-destructively.
	if len(s.Messages()) <= 5 {
		t.Fatalf("expected full non-destructive history, got %d messages", len(s.Messages()))
	}

	// Resume into a brand-new Session must restore the post-boundary clean view.
	if err := tx.Flush(); err != nil {
		t.Fatal(err)
	}
	s2 := NewSession(Options{
		Provider:       prov,
		PermissionMode: permission.ModeBypass,
		Transcript:     tx,
		SessionID:      "exp1-worker-i7",
	})
	defer s2.Close()
	if err := s2.Resume("exp1-worker-i7"); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if got := len(llm.MessagesForAPI(s2.Messages())); got != 2 {
		t.Fatalf("resumed API view len = %d, want 2 (clean prompt + ok reply)", got)
	}
}
