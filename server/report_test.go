package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// R9-SERVER-01: getReport must aggregate asset counts via Assets().CountsByType()
// instead of calling QueryByType(ty, 100000, 0) six times (which loads and
// decrypts up to 600,000 full Asset rows and silently zeros a type if any row
// fails scanning or auth decryption).
func TestGetReportUsesAssetCountsByType(t *testing.T) {
	s, initial, request := trafficEvidenceServer(t)
	pg := s.m.pg
	as := s.m.Assets()

	domain := fmt.Sprintf("r9-report-%d.invalid", time.Now().UnixNano())
	rootID, err := as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	subID, err := as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "api." + domain})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, []int64{rootID, subID})
	})

	// Put an undecryptable sealed auth entry on the root_domain row.
	// QueryByType("root_domain", ...) must fail to decrypt it, whereas
	// CountsByType() only aggregates counts in SQL and still succeeds.
	if _, err := pg.Exec(`UPDATE assets SET auth = ARRAY['{"__artex_enc":"enc:v1:invalid-ciphertext"}'::jsonb] WHERE id=$1`, rootID); err != nil {
		t.Fatal(err)
	}
	if _, err := as.QueryByType("root_domain", 100000, 0); err == nil {
		t.Fatal("expected QueryByType(root_domain) to fail on corrupt sealed auth entry")
	}

	wantCounts, err := as.CountsByType()
	if err != nil {
		t.Fatal(err)
	}
	if wantCounts["root_domain"] < 1 || wantCounts["subdomain"] < 1 {
		t.Fatalf("unexpected CountsByType: %v", wantCounts)
	}

	f, err := pg.GetFinding(initial.FindingID)
	if err != nil || f == nil || f.TaskID == nil {
		t.Fatalf("load fixture finding: f=%+v err=%v", f, err)
	}
	rec := request("GET", fmt.Sprintf("/api/report?task=%d", *f.TaskID), "")
	if rec.Code != 200 {
		t.Fatalf("GET /api/report status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	wantRoot := fmt.Sprintf("root_domain %d", wantCounts["root_domain"])
	wantSub := fmt.Sprintf("subdomain %d", wantCounts["subdomain"])
	if !strings.Contains(body, wantRoot) {
		t.Fatalf("report missing %q (CountsByType root_domain count); got:\n%s", wantRoot, body)
	}
	if !strings.Contains(body, wantSub) {
		t.Fatalf("report missing %q (CountsByType subdomain count); got:\n%s", wantSub, body)
	}
}
