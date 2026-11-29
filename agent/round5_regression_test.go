package agent

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Regression test for RT5-03:
// 1. task_credentials and task_scope mutations must bump GraphVersion so
//    graphOverviewData immediately reflects new credentials and scope/coverage.
// 2. A ToolSet without an AssetStore (as == nil) must not poison overviewCache
//    for a ToolSet with an AssetStore (as != nil).
func TestOverviewCacheInvalidatedByCredsScopeAndAssetStorePresence(t *testing.T) {
	t.Setenv("ARTEX_SECRET_KEY", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}

	stamp := time.Now().UnixNano()
	domain := fmt.Sprintf("rt5-03-%d.invalid", stamp)

	task, err := d.CreateTask("rt5-03 cache coherence", "test "+domain, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	assets := d.Assets()
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain=$1 OR root_domain=$1`, domain)
	})

	store := d.Exploration(task.ExplorationID)

	// (2) Prime cache via a ToolSet without AssetStore, then read via one with AssetStore.
	noAssetsTS := NewToolSet(store, "planner")
	noAssetsTS.SetTaskID(task.ID)
	ovNoAssets := noAssetsTS.graphOverviewData()
	if _, hasCov := ovNoAssets["coverage"]; hasCov {
		t.Fatalf("expected no coverage block when AssetStore is nil, got %v", ovNoAssets["coverage"])
	}

	withAssetsTS := NewToolSet(store, "planner")
	withAssetsTS.SetTaskID(task.ID)
	withAssetsTS.SetAssetStore(assets, d.Companies())
	ovWithAssets := withAssetsTS.graphOverviewData()
	if _, hasCov := ovWithAssets["coverage"]; !hasCov {
		t.Fatalf("ToolSet without AssetStore poisoned overviewCache for ToolSet with AssetStore")
	}

	// (1a) UpsertTaskCredential must bump GraphVersion and appear immediately in overview.
	gvBeforeCred := d.GraphVersion()
	cred, err := d.UpsertTaskCredential(task.ID, db.TaskCredentialInput{
		Domain:   domain,
		Username: "tester",
		Password: "secret",
		Source:   "agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.GraphVersion() <= gvBeforeCred {
		t.Fatalf("UpsertTaskCredential did not bump GraphVersion: %d -> %d", gvBeforeCred, d.GraphVersion())
	}
	ovAfterCred := withAssetsTS.graphOverviewData()
	creds, _ := ovAfterCred["task_credentials"].([]map[string]any)
	if len(creds) != 1 || creds[0]["username"] != "tester" {
		t.Fatalf("expected freshly upserted credential in overview, got %#v", ovAfterCred["task_credentials"])
	}

	gvBeforeDelCred := d.GraphVersion()
	if err := d.DeleteTaskCredential(task.ID, cred.ID); err != nil {
		t.Fatal(err)
	}
	if d.GraphVersion() <= gvBeforeDelCred {
		t.Fatalf("DeleteTaskCredential did not bump GraphVersion: %d -> %d", gvBeforeDelCred, d.GraphVersion())
	}
	ovAfterDelCred := withAssetsTS.graphOverviewData()
	if _, hasCreds := ovAfterDelCred["task_credentials"]; hasCreds {
		t.Fatalf("expected deleted credential to disappear from overview, got %#v", ovAfterDelCred["task_credentials"])
	}

	// (1b) AddAgentScope and DeleteTaskScope must bump GraphVersion and update coverage immediately.
	if _, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain}); err != nil {
		t.Fatal(err)
	}
	gvBeforeScope := d.GraphVersion()
	if _, err := assets.AddAgentScope(task.ID, "root_domain", domain, "rt5-03", "agent"); err != nil {
		t.Fatal(err)
	}
	if d.GraphVersion() <= gvBeforeScope {
		t.Fatalf("AddAgentScope did not bump GraphVersion: %d -> %d", gvBeforeScope, d.GraphVersion())
	}
	ovAfterScope := withAssetsTS.graphOverviewData()
	cov, _ := ovAfterScope["coverage"].(map[string]any)
	if denom, _ := cov["denominator"].(int); denom < 1 {
		t.Fatalf("expected coverage denominator >= 1 after AddAgentScope, got %#v", cov)
	}

	scopeRows, err := assets.ListTaskScope(task.ID)
	if err != nil || len(scopeRows) == 0 {
		t.Fatalf("ListTaskScope: rows=%d err=%v", len(scopeRows), err)
	}
	gvBeforeDelScope := d.GraphVersion()
	deleted, err := assets.DeleteTaskScope(task.ID, scopeRows[0].ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteTaskScope: deleted=%v err=%v", deleted, err)
	}
	if d.GraphVersion() <= gvBeforeDelScope {
		t.Fatalf("DeleteTaskScope did not bump GraphVersion: %d -> %d", gvBeforeDelScope, d.GraphVersion())
	}
	ovAfterDelScope := withAssetsTS.graphOverviewData()
	covAfterDel, _ := ovAfterDelScope["coverage"].(map[string]any)
	if denom, _ := covAfterDel["denominator"].(int); denom != 0 {
		t.Fatalf("expected coverage denominator == 0 after DeleteTaskScope, got %#v", covAfterDel)
	}
}
