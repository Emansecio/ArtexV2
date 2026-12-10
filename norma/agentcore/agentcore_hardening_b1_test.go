package agentcore

import (
	"context"
	"iter"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

type stubHardeningProvider struct {
	reply string
}

func (s stubHardeningProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: s.reply}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s stubHardeningProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range s.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

type sessionStartHookRecorder struct {
	starts atomic.Int32
}

func (h *sessionStartHookRecorder) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}

func (h *sessionStartHookRecorder) PostToolUse(context.Context, string, []byte, []byte, bool) {}

func (h *sessionStartHookRecorder) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func (h *sessionStartHookRecorder) FireSessionStart(context.Context) {
	h.starts.Add(1)
}

func (h *sessionStartHookRecorder) FireUserPromptSubmit(_ context.Context, _ string) string {
	return ""
}

func TestSeedMessagesPersistsAndPreservesSessionStart(t *testing.T) {
	txDir := filepath.Join(t.TempDir(), "tx")
	store := transcript.NewStore(txDir)
	hooks := &sessionStartHookRecorder{}
	prov := stubHardeningProvider{reply: "ok"}
	sessID := "auto-skill-session"

	s := NewSession(Options{
		Provider:   prov,
		Transcript: store,
		SessionID:  sessID,
		Hooks:      hooks,
	})
	defer s.Close()

	skillMsg := llm.SkillInvocationMessage("api-security", "/skills/api-security", "follow api-security rules")
	s.SeedMessages(skillMsg)

	for _, err := range s.Prompt(context.Background(), "first turn overview") {
		if err != nil {
			t.Fatalf("prompt 1 err: %v", err)
		}
	}
	if got := hooks.starts.Load(); got != 1 {
		t.Fatalf("FireSessionStart count after seeded first prompt = %d, want 1", got)
	}

	// Second prompt in same session must not re-fire SessionStart.
	for _, err := range s.Prompt(context.Background(), "second turn") {
		if err != nil {
			t.Fatalf("prompt 2 err: %v", err)
		}
	}
	if got := hooks.starts.Load(); got != 1 {
		t.Fatalf("FireSessionStart count after second prompt = %d, want 1", got)
	}

	// Resume into a fresh Session and verify the seeded SkillInvocationMessage persisted.
	s2 := NewSession(Options{
		Provider:   prov,
		Transcript: store,
		SessionID:  sessID,
		Hooks:      hooks,
	})
	defer s2.Close()
	if err := s2.Resume(sessID); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	foundSkill := false
	for _, m := range s2.Messages() {
		if name, ok := llm.SkillInvocationName(m); ok && name == "api-security" {
			foundSkill = true
			break
		}
	}
	if !foundSkill {
		t.Fatalf("seeded SkillInvocationMessage missing after Resume; messages=%d", len(s2.Messages()))
	}
	for _, err := range s2.Prompt(context.Background(), "resumed turn") {
		if err != nil {
			t.Fatalf("resumed prompt err: %v", err)
		}
	}
	if got := hooks.starts.Load(); got != 1 {
		t.Fatalf("FireSessionStart should not re-fire on Resume, got %d", got)
	}
}
