package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestBuildDomainRegExcludesTaskScopedTools(t *testing.T) {
	reg := buildDomainReg(&db.AssetStore{})
	if len(reg) == 0 {
		t.Fatal("expected non-empty global domain registry")
	}
	for _, want := range []string{"insert_assets", "add_company_scope", "list_assets", "list_companies"} {
		if _, ok := reg[want]; !ok {
			t.Errorf("buildDomainReg missing global tool %q", want)
		}
	}
	for _, forbid := range []string{"report_finding", "list_task_credentials", "save_task_credential", "record_fact", "node_detail", "add_intent", "graph_overview"} {
		if _, ok := reg[forbid]; ok {
			t.Errorf("buildDomainReg must not expose nil-store task-scoped tool %q", forbid)
		}
	}
}
