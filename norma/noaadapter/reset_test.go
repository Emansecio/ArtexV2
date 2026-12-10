package noaadapter

import (
	"context"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/noa"
)

func TestNoaAdapterCompactorResetClearsViewState(t *testing.T) {
	cfg := noa.DefaultConfig(64000)
	cfg.ProtectedTools = append(cfg.ProtectedTools, "Skill", "record_fact")
	opts := &agentcore.Options{}
	sess, err := EnableWithSession(opts, Options{
		ArchiveBaseDir:    t.TempDir(),
		SessionID:         "reset-test",
		Config:            &cfg,
		ModelContextLimit: 64000,
	})
	if err != nil {
		t.Fatalf("EnableWithSession: %v", err)
	}
	msgs := []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "hello"}}}}
	_ = sess.View(msgs)
	sess.setEmergencyFloor(12000)

	r, ok := opts.Compactor.(interface{ Reset() })
	if !ok {
		t.Fatal("expected noaadapter.Compactor to implement Reset()")
	}
	r.Reset()
	if sess.sentTokens() != 0 {
		t.Fatalf("sentTokens after Reset = %d, want 0", sess.sentTokens())
	}
	if got := opts.Compactor.Pre(context.Background(), msgs, 0); len(got) != 1 {
		t.Fatalf("Pre after Reset returned %d msgs, want 1", len(got))
	}
}
