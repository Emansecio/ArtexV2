package db

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTaskAuthProfilesCRUDSealedAndSummaries(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("traffic sessions test", "verify task_auth_profiles", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	const (
		cookieSecret = "sess-cookie-secret-9981"
		headerSecret = "Bearer jwt-header-secret-7742"
		recipeSecret = "refresh-recipe-secret-5519"
	)

	exp := time.Now().UTC().Add(30 * time.Minute).Truncate(time.Microsecond)
	created, err := d.UpsertTaskAuthProfile(TaskAuthProfile{
		TaskID:         task.ID,
		Name:           "user_a",
		Role:           "user",
		Domain:         "api.acme.test",
		Cookies:        map[string]string{"sid": cookieSecret},
		Headers:        map[string]string{"Authorization": headerSecret},
		ValidityOracle: json.RawMessage(`{"check_url":"https://api.acme.test/me","expect_status":[200]}`),
		RefreshRecipe:  json.RawMessage(`{"login_from_id":"ex_login_1","override_json":{"password":"` + recipeSecret + `"}}`),
		Status:         "valid",
		ExpiresAt:      &exp,
	})
	if err != nil {
		t.Fatalf("UpsertTaskAuthProfile: %v", err)
	}
	if created.ID == 0 || created.Name != "user_a" || created.Role != "user" || created.Status != "valid" {
		t.Fatalf("unexpected created profile: %+v", created)
	}
	if created.Cookies["sid"] != cookieSecret || created.Headers["Authorization"] != headerSecret {
		t.Fatalf("decrypted credentials mismatch: cookies=%v headers=%v", created.Cookies, created.Headers)
	}
	if !strings.Contains(string(created.RefreshRecipe), recipeSecret) {
		t.Fatalf("refresh recipe not decrypted: %s", created.RefreshRecipe)
	}

	// Verify all three secret columns are encrypted at rest in PostgreSQL.
	var rawCookies, rawHeaders, rawRecipe string
	if err := d.QueryRow(`SELECT cookies_enc, headers_enc, refresh_recipe_enc FROM task_auth_profiles WHERE id=$1`, created.ID).
		Scan(&rawCookies, &rawHeaders, &rawRecipe); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawCookies) || !isEncrypted(rawHeaders) || !isEncrypted(rawRecipe) {
		t.Fatalf("columns not encrypted at rest: cookies=%q headers=%q recipe=%q", rawCookies, rawHeaders, rawRecipe)
	}
	for _, secret := range []string{cookieSecret, headerSecret, recipeSecret} {
		if strings.Contains(rawCookies+rawHeaders+rawRecipe, secret) {
			t.Fatalf("plaintext secret %q leaked at rest", secret)
		}
	}

	// Also add an unauth profile with empty secrets; empty must stay empty.
	unauth, err := d.UpsertTaskAuthProfile(TaskAuthProfile{
		TaskID: task.ID,
		Name:   "unauth",
		Role:   "unauth",
		Domain: "api.acme.test",
	})
	if err != nil {
		t.Fatalf("UpsertTaskAuthProfile unauth: %v", err)
	}
	var eC, eH, eR string
	if err := d.QueryRow(`SELECT cookies_enc, headers_enc, refresh_recipe_enc FROM task_auth_profiles WHERE id=$1`, unauth.ID).
		Scan(&eC, &eH, &eR); err != nil {
		t.Fatal(err)
	}
	if eC != "" || eH != "" || eR != "" {
		t.Fatalf("empty secrets should remain empty, got %q %q %q", eC, eH, eR)
	}

	// Summaries MUST NEVER contain raw secrets and must report HasRefreshRecipe accurately.
	summaries, err := d.ListTaskAuthProfileSummaries(task.ID)
	if err != nil || len(summaries) != 2 {
		t.Fatalf("ListTaskAuthProfileSummaries = %+v, err=%v", summaries, err)
	}
	if summaries[0].Name != "user_a" || !summaries[0].HasRefreshRecipe {
		t.Fatalf("unexpected user_a summary: %+v", summaries[0])
	}
	if summaries[1].Name != "unauth" || summaries[1].HasRefreshRecipe {
		t.Fatalf("unexpected unauth summary: %+v", summaries[1])
	}
	summaryJSON, err := json.Marshal(summaries)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{cookieSecret, headerSecret, recipeSecret} {
		if strings.Contains(string(summaryJSON), secret) {
			t.Fatalf("ListTaskAuthProfileSummaries leaked secret %q: %s", secret, summaryJSON)
		}
	}

	// Status update and credential rotation.
	verifiedAt := time.Now().UTC().Truncate(time.Microsecond)
	if err := d.UpdateTaskAuthProfileStatus(task.ID, "user_a", "stale", &verifiedAt, nil); err != nil {
		t.Fatalf("UpdateTaskAuthProfileStatus: %v", err)
	}
	got, err := d.GetTaskAuthProfile(task.ID, "user_a")
	if err != nil || got.Status != "stale" || got.LastVerifiedAt == nil {
		t.Fatalf("GetTaskAuthProfile after status update: %+v err=%v", got, err)
	}

	const rotatedBearer = "Bearer jwt-rotated-1122"
	rotated, err := d.UpdateTaskAuthProfileCredentials(
		task.ID, "user_a",
		map[string]string{"sid": "sess-rotated-3344"},
		map[string]string{"Authorization": rotatedBearer},
		"valid", &verifiedAt, nil,
	)
	if err != nil || rotated.Status != "valid" || rotated.Headers["Authorization"] != rotatedBearer || !strings.Contains(string(rotated.RefreshRecipe), recipeSecret) {
		t.Fatalf("UpdateTaskAuthProfileCredentials = %+v err=%v", rotated, err)
	}

	// ListTaskAuthProfiles returns full decrypted rows.
	full, err := d.ListTaskAuthProfiles(task.ID)
	if err != nil || len(full) != 2 || full[0].Headers["Authorization"] != rotatedBearer {
		t.Fatalf("ListTaskAuthProfiles = %+v err=%v", full, err)
	}

	// Backfill legacy plaintext rows via InitSecrets and reject wrong key.
	if _, err := d.Exec(`UPDATE task_auth_profiles SET cookies_enc=$1, headers_enc=$2, refresh_recipe_enc=$3 WHERE id=$4`,
		`{"sid":"legacy-cookie"}`, `{"Authorization":"legacy-hdr"}`, `{"login_from_id":"legacy-rec"}`, created.ID); err != nil {
		t.Fatal(err)
	}
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets backfill: %v", err)
	}
	if err := d.QueryRow(`SELECT cookies_enc, headers_enc, refresh_recipe_enc FROM task_auth_profiles WHERE id=$1`, created.ID).
		Scan(&rawCookies, &rawHeaders, &rawRecipe); err != nil {
		t.Fatal(err)
	}
	if !isEncrypted(rawCookies) || !isEncrypted(rawHeaders) || !isEncrypted(rawRecipe) {
		t.Fatalf("backfill did not seal legacy profile secrets: %q %q %q", rawCookies, rawHeaders, rawRecipe)
	}
	// Wrong-key ciphertext fails GetTaskAuthProfile naming column AAD.
	otherBox, _ := newSecretBox([]byte("ffffffffffffffffffffffffffffffff"))
	badCookie, _ := otherBox.encrypt(colAuthCookies.aad(), `{"sid":"x"}`)
	if _, err := d.Exec(`UPDATE task_auth_profiles SET cookies_enc=$1 WHERE id=$2`, badCookie, created.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetTaskAuthProfile(task.ID, "user_a"); err == nil || !strings.Contains(err.Error(), colAuthCookies.aad()) {
		t.Fatalf("expected decrypt error naming %s, got %v", colAuthCookies.aad(), err)
	}
	// Restore valid ciphertext before deleting.
	if _, err := d.Exec(`UPDATE task_auth_profiles SET cookies_enc=$1 WHERE id=$2`, rawCookies, created.ID); err != nil {
		t.Fatal(err)
	}

	// Delete and verify sql.ErrNoRows.
	if err := d.DeleteTaskAuthProfile(task.ID, "user_a"); err != nil {
		t.Fatalf("DeleteTaskAuthProfile: %v", err)
	}
	if _, err := d.GetTaskAuthProfile(task.ID, "user_a"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("GetTaskAuthProfile after delete err=%v, want sql.ErrNoRows", err)
	}
	if err := d.DeleteTaskAuthProfile(task.ID, "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("DeleteTaskAuthProfile missing err=%v, want sql.ErrNoRows", err)
	}

	// Input validation.
	if _, err := d.UpsertTaskAuthProfile(TaskAuthProfile{TaskID: task.ID, Name: ""}); !errors.Is(err, ErrTaskAuthProfileInvalid) {
		t.Fatalf("expected ErrTaskAuthProfileInvalid, got %v", err)
	}
	if _, err := d.UpsertTaskAuthProfile(TaskAuthProfile{TaskID: task.ID, Name: "badrole", Role: "superroot"}); err == nil {
		t.Fatal("expected error for invalid role")
	}
	if err := d.UpdateTaskAuthProfileStatus(task.ID, "unauth", "bogus", nil, nil); err == nil {
		t.Fatal("expected error for invalid status")
	}
}
