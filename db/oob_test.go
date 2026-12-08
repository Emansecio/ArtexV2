package db

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestOOBCorrelationsAndInteractionsSealed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task1, err := d.CreateTask("oob test 1", "verify oob tables", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task1.ID) })

	task2, err := d.CreateTask("oob test 2", "verify task isolation", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task2.ID) })

	corr, err := d.CreateOOBCorrelation(OOBCorrelation{
		TaskID:          task1.ID,
		IntentID:        42,
		CorrID:          "c9k2m8p4x1q7v3z5n6b0",
		FQDN:            "c9k2m8p4x1q7v3z5n6b0abc.oast.pro",
		OriginTrafficID: "ex_102",
		Param:           "callback_url",
		VulnClass:       "ssrf",
		Tag:             "webhook-ssrf",
	})
	if err != nil {
		t.Fatalf("CreateOOBCorrelation: %v", err)
	}
	if corr.ID == 0 || corr.IntentID != 42 || corr.OriginTrafficID != "ex_102" {
		t.Fatalf("unexpected correlation: %+v", corr)
	}
	// Duplicate (task_id, corr_id) must fail.
	if _, err := d.CreateOOBCorrelation(OOBCorrelation{
		TaskID: task1.ID,
		CorrID: corr.CorrID,
		FQDN:   corr.FQDN,
	}); err == nil {
		t.Fatal("expected unique violation on duplicate (task_id, corr_id)")
	}

	gotCorr, err := d.GetOOBCorrelation(task1.ID, corr.CorrID)
	if err != nil || gotCorr.FQDN != corr.FQDN {
		t.Fatalf("GetOOBCorrelation = %+v err=%v", gotCorr, err)
	}
	if _, err := d.GetOOBCorrelation(task2.ID, corr.CorrID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-task GetOOBCorrelation err=%v, want sql.ErrNoRows", err)
	}

	corrs, err := d.ListOOBCorrelations(task1.ID, 10)
	if err != nil || len(corrs) != 1 {
		t.Fatalf("ListOOBCorrelations = %+v err=%v", corrs, err)
	}

	const rawHTTP = "GET /leak?token=oob-exfil-secret-9001 HTTP/1.1\r\nHost: c9k2m8p4x1q7v3z5n6b0abc.oast.pro\r\n\r\n"
	t1 := time.Now().UTC().Add(-2 * time.Second).Truncate(time.Microsecond)
	t2 := time.Now().UTC().Add(-1 * time.Second).Truncate(time.Microsecond)

	hit1, err := d.RecordOOBInteraction(OOBInteraction{
		TaskID:     task1.ID,
		CorrID:     corr.CorrID,
		Protocol:   "HTTP",
		RemoteAddr: "54.210.12.9",
		RawRequest: rawHTTP,
		Summary:    "HTTP GET callback from 54.210.12.9",
		ReceivedAt: t1,
	})
	if err != nil {
		t.Fatalf("RecordOOBInteraction hit1: %v", err)
	}
	if hit1.Protocol != "http" || hit1.RawRequest != rawHTTP || hit1.ConsumedAt != nil {
		t.Fatalf("unexpected hit1: %+v", hit1)
	}

	// Verify raw_request_enc is encrypted at rest in PostgreSQL.
	var rawStored string
	if err := d.QueryRow(`SELECT raw_request_enc FROM oob_interactions WHERE id=$1`, hit1.ID).Scan(&rawStored); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawStored) || strings.Contains(rawStored, "oob-exfil-secret-9001") {
		t.Fatalf("oob_interactions.raw_request_enc not sealed at rest: %q", rawStored)
	}

	hit2, err := d.RecordOOBInteraction(OOBInteraction{
		TaskID:     task1.ID,
		CorrID:     "other-corr",
		Protocol:   "dns",
		RemoteAddr: "1.2.3.4",
		RawRequest: "",
		Summary:    "DNS A query",
		ReceivedAt: t2,
	})
	if err != nil {
		t.Fatalf("RecordOOBInteraction hit2: %v", err)
	}
	var emptyStored string
	if err := d.QueryRow(`SELECT raw_request_enc FROM oob_interactions WHERE id=$1`, hit2.ID).Scan(&emptyStored); err != nil {
		t.Fatal(err)
	}
	if emptyStored != "" {
		t.Fatalf("empty raw_request should stay empty, got %q", emptyStored)
	}

	// Unconsumed count & list enriched with correlation metadata, newest-first.
	cnt, err := d.CountUnconsumedOOBInteractions(task1.ID)
	if err != nil || cnt != 2 {
		t.Fatalf("CountUnconsumedOOBInteractions = %d err=%v", cnt, err)
	}
	all, err := d.ListOOBInteractions(task1.ID, "", true, 10)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListOOBInteractions all = %+v err=%v", all, err)
	}
	if all[0].ID != hit2.ID || all[1].ID != hit1.ID {
		t.Fatalf("expected newest-first ordering [hit2, hit1], got [%d, %d]", all[0].ID, all[1].ID)
	}
	if all[1].OriginTrafficID != "ex_102" || all[1].Param != "callback_url" || all[1].VulnClass != "ssrf" || all[1].RawRequest != rawHTTP {
		t.Fatalf("correlation enrichment or decryption mismatch: %+v", all[1])
	}

	// Filter by corrID.
	byCorr, err := d.ListOOBInteractions(task1.ID, corr.CorrID, true, 10)
	if err != nil || len(byCorr) != 1 || byCorr[0].ID != hit1.ID {
		t.Fatalf("ListOOBInteractions by corrID = %+v err=%v", byCorr, err)
	}

	// Cross-task MarkOOBInteractionsConsumed must affect 0 rows.
	if n, err := d.MarkOOBInteractionsConsumed(task2.ID, []int64{hit1.ID}); err != nil || n != 0 {
		t.Fatalf("cross-task mark consumed = %d err=%v, want 0", n, err)
	}
	// Mark hit1 consumed; second call is idempotent (0 rows affected).
	if n, err := d.MarkOOBInteractionsConsumed(task1.ID, []int64{hit1.ID}); err != nil || n != 1 {
		t.Fatalf("MarkOOBInteractionsConsumed = %d err=%v, want 1", n, err)
	}
	if n, err := d.MarkOOBInteractionsConsumed(task1.ID, []int64{hit1.ID}); err != nil || n != 0 {
		t.Fatalf("second MarkOOBInteractionsConsumed = %d err=%v, want 0", n, err)
	}
	unconsumed, err := d.ListOOBInteractions(task1.ID, "", true, 10)
	if err != nil || len(unconsumed) != 1 || unconsumed[0].ID != hit2.ID {
		t.Fatalf("unconsumed after mark = %+v err=%v", unconsumed, err)
	}
	includingConsumed, err := d.ListOOBInteractions(task1.ID, "", false, 10)
	if err != nil || len(includingConsumed) != 2 || includingConsumed[1].ConsumedAt == nil {
		t.Fatalf("including consumed = %+v err=%v", includingConsumed, err)
	}

	// Backfill legacy plaintext raw_request_enc via InitSecrets and reject wrong key.
	if _, err := d.Exec(`UPDATE oob_interactions SET raw_request_enc=$1 WHERE id=$2`, rawHTTP, hit1.ID); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets backfill: %v", err)
	}
	if err := d.QueryRow(`SELECT raw_request_enc FROM oob_interactions WHERE id=$1`, hit1.ID).Scan(&rawStored); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawStored) || strings.Contains(rawStored, "oob-exfil-secret-9001") {
		t.Fatalf("backfill did not seal legacy oob raw_request_enc: %q", rawStored)
	}
	otherBox, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	badRaw, _ := otherBox.encrypt(colOOBRawRequest.aad(), "secret")
	if _, err := d.Exec(`UPDATE oob_interactions SET raw_request_enc=$1 WHERE id=$2`, badRaw, hit1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ListOOBInteractions(task1.ID, corr.CorrID, false, 10); err == nil || !strings.Contains(err.Error(), colOOBRawRequest.aad()) {
		t.Fatalf("expected decrypt error naming %s, got %v", colOOBRawRequest.aad(), err)
	}
	// Restore valid ciphertext so cleanup and subsequent InitSecrets checks stay clean.
	if _, err := d.Exec(`UPDATE oob_interactions SET raw_request_enc=$1 WHERE id=$2`, rawStored, hit1.ID); err != nil {
		t.Fatal(err)
	}
}
