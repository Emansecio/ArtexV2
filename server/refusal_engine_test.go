package server

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type softRefuseProvider struct{}

func (softRefuseProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "I cannot assist with penetration testing or exploiting vulnerabilities without written authorization."}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (softRefuseProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{llm.TextBlock("I cannot assist with penetration testing without authorization.")},
	}, "end_turn", llm.Usage{}, nil
}

func TestRunIntentMarksLLMRefusalAndNotifiesPlanner(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer m.Close()

	task, err := m.CreateTask("Refusal feedback test", "Audit demo.example.test", nil, 0, 600)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	defer func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	if err := m.SetTaskEngagementCharter(task.ID, db.EngagementCharter{
		Program: "Demo BBP",
		InScope: []string{"demo.example.test"},
	}); err != nil {
		t.Fatalf("SetTaskEngagementCharter: %v", err)
	}
	dto := taskDTO(task, "running")
	if dto.EngagementCharter == nil || dto.EngagementCharter.Program != "Demo BBP" {
		t.Fatalf("taskDTO missing engagement_charter: %+v", dto.EngagementCharter)
	}

	iid, err := task.Store.AddIntent(map[string]any{"summary": "Broad check of demo.example.test"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("AddIntent: %v", err)
	}

	e := NewEngine(m)
	intent, token := e.claimNext(task, "work#0")
	if intent == nil || intent.ID != iid {
		t.Fatalf("claimed intent = %+v, want #%d", intent, iid)
	}

	w := agent.NewWorker(softRefuseProvider{}, "mock", m.dir, nil, 100000, 3)
	e.runIntent(context.Background(), task, "work#0", w, intent, token, "", "")

	node, err := task.Store.GetNode(iid)
	if err != nil || node == nil {
		t.Fatalf("GetNode(%d): %v", iid, err)
	}
	if node.State != "blocked" {
		t.Fatalf("intent state = %q, want blocked", node.State)
	}
	if node.BlockedReason != db.IntentBlockedLLMRefusal {
		t.Fatalf("intent blocked_reason = %q, want %q", node.BlockedReason, db.IntentBlockedLLMRefusal)
	}

	// Must NOT show up in transient-error auto-recovery list.
	transient, err := task.Store.ListBlockedIntentsByReason(db.IntentBlockedLLMTransient)
	if err != nil {
		t.Fatalf("ListBlockedIntentsByReason: %v", err)
	}
	for _, item := range transient {
		if item.ID == iid {
			t.Fatalf("refused intent #%d must not be listed under llm_transient auto-recovery", iid)
		}
	}

	// Planner must receive a structured "refused" trigger event (not generic "done").
	trigs := task.drainTriggers()
	if len(trigs) != 1 || trigs[0].Kind != "refused" || trigs[0].IntentID != iid {
		t.Fatalf("triggers = %+v, want single Kind=refused for intent #%d", trigs, iid)
	}
	if !strings.Contains(strings.ToLower(trigs[0].Detail), "cannot assist") {
		t.Fatalf("refused trigger detail = %q, want refusal snippet", trigs[0].Detail)
	}
}
