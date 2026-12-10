package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// GHSA-53wc-rf5h-fgpx: agents must not widen their own task scope to an
// arbitrary company via add_task_scope (AddAgentScope), and any pre-existing or
// seeded agent/auto company rows must be ignored by scopeTargetCTE and coverage
// queries while manual (operator) company scope and agent root_domain scope
// continue to work.
func TestTaskScopeCompanyEscalationBlocked(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	stamp := time.Now().UnixNano()
	victimCompany := fmt.Sprintf("VictimCorp-%d", stamp)
	victimDomain := fmt.Sprintf("victim-%d.invalid", stamp)
	ownDomain := fmt.Sprintf("own-%d.invalid", stamp)

	assets := d.Assets()
	companies := d.Companies()

	victimCompID, added, _, invalid, errs, err := companies.CreateCompanyWithScope(victimCompany, "", []ScopeInput{
		{Kind: "domain", Value: victimDomain},
	}, "security test")
	if err != nil || added != 1 || invalid != 0 || len(errs) > 0 {
		t.Fatalf("CreateCompanyWithScope: id=%d added=%d invalid=%d errs=%v err=%v", victimCompID, added, invalid, errs, err)
	}
	victimAssetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
		Domain: victimDomain,
	})
	if err != nil {
		t.Fatal(err)
	}
	victimAssets, err := assets.GetByIDs([]int64{victimAssetID})
	if err != nil || len(victimAssets) != 1 || victimAssets[0].CompanyID == nil || *victimAssets[0].CompanyID != victimCompID {
		t.Fatalf("victim asset not attributed to company %d: assets=%+v err=%v", victimCompID, victimAssets, err)
	}
	task, err := d.CreateTaskWithOptions("scope boundary", "test only "+ownDomain, TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ownAssetID, err := assets.UpsertRootDomain(UpsertRootDomainReq{
		Domain: ownDomain,
		TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupErr(t, "task", d.DeleteTask(task.ID))
		_, err := assets.DeleteByIDs([]int64{ownAssetID, victimAssetID})
		cleanupErr(t, "assets", err)
		cleanupErr(t, "company", companies.DeleteCompany(victimCompID))
	})

	// 1. AddAgentScope must reject kind="company" for agent and non-operator sources.
	for _, src := range []string{"agent", "", "auto", "worker"} {
		if _, err := assets.AddAgentScope(task.ID, "company", victimCompany, "widen", src); err == nil {
			t.Fatalf("AddAgentScope(kind=company, source=%q) succeeded, want error", src)
		}
		if _, err := assets.AddAgentScope(task.ID, "company", fmt.Sprint(victimCompID), "widen by id", src); err == nil {
			t.Fatalf("AddAgentScope(kind=company by id, source=%q) succeeded, want error", src)
		}
	}

	// Agent root_domain scope remains allowed.
	if _, err := assets.AddAgentScope(task.ID, "root_domain", ownDomain, "declared target", "agent"); err != nil {
		t.Fatalf("AddAgentScope(kind=root_domain, source=agent) failed: %v", err)
	}

	// 2. Even if non-manual company scope rows exist in DB ('agent' or 'auto'),
	// scopeTargetCTE, coverage, hosts, TaskCompanyIDs, GetTask, and TaskOutcome must ignore them.
	for _, badSrc := range []string{"agent", "auto"} {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source, reason) VALUES ($1, 'company', $2, $3, 'seeded non-manual')`,
			task.ID, victimCompID, badSrc); err != nil {
			t.Fatal(err)
		}
		got, err := assets.QueryDSLInScope("", "", task.ID, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range got {
			if a.ID == victimAssetID || strings.Contains(a.Domain, victimDomain) {
				t.Fatalf("source=%q company scope leaked victim asset %+v into QueryDSLInScope", badSrc, a)
			}
		}
		byID, err := assets.GetByIDsInScope(task.ID, []int64{ownAssetID, victimAssetID})
		if err != nil {
			t.Fatal(err)
		}
		if len(byID) != 1 || byID[0].ID != ownAssetID {
			t.Fatalf("source=%q GetByIDsInScope = %+v, want only ownAssetID=%d", badSrc, byID, ownAssetID)
		}
		cov, err := assets.TaskCoverageWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if cov.Denominator != 1 {
			t.Fatalf("source=%q TaskCoverageWithSources denominator=%d, want 1", badSrc, cov.Denominator)
		}
		hosts, err := assets.HostsByTaskWithSources(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hosts {
			if h == victimDomain {
				t.Fatalf("source=%q HostsByTaskWithSources leaked victim company host %q", badSrc, h)
			}
		}
		if cids, err := d.TaskCompanyIDs(task.ID); err != nil || len(cids) != 0 {
			t.Fatalf("source=%q TaskCompanyIDs=%v err=%v, want empty", badSrc, cids, err)
		}
		if gt, err := d.GetTask(task.ID); err != nil || len(gt.CompanyIDs) != 0 {
			t.Fatalf("source=%q GetTask.CompanyIDs=%v err=%v, want empty", badSrc, gt.CompanyIDs, err)
		}
		if outc, err := d.TaskOutcome(t.Context(), task.ID); err != nil || outc.CompanyID != 0 {
			t.Fatalf("source=%q TaskOutcome.CompanyID=%d err=%v, want 0", badSrc, outc.CompanyID, err)
		}
		if _, err := d.Exec(`DELETE FROM task_scope WHERE task_id=$1 AND kind='company' AND source=$2`, task.ID, badSrc); err != nil {
			t.Fatal(err)
		}
	}

	// 3. Operator (source="manual") company scope remains permitted and visible.
	if _, err := assets.AddAgentScope(task.ID, "company", victimCompany, "operator approved", "manual"); err != nil {
		t.Fatalf("AddAgentScope(kind=company, source=manual) failed: %v", err)
	}
	byIDManual, err := assets.GetByIDsInScope(task.ID, []int64{ownAssetID, victimAssetID})
	if err != nil {
		t.Fatal(err)
	}
	if len(byIDManual) != 2 {
		t.Fatalf("GetByIDsInScope with manual company row = %+v, want 2 assets", byIDManual)
	}
	if cids, err := d.TaskCompanyIDs(task.ID); err != nil || len(cids) != 1 || cids[0] != victimCompID {
		t.Fatalf("manual TaskCompanyIDs=%v err=%v, want [%d]", cids, err, victimCompID)
	}
	if outc, err := d.TaskOutcome(t.Context(), task.ID); err != nil || outc.CompanyID != victimCompID {
		t.Fatalf("manual TaskOutcome.CompanyID=%d err=%v, want %d", outc.CompanyID, err, victimCompID)
	}
}
