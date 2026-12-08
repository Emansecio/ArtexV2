package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestProactiveRefreshRenewsBeforeExpiryAndStopsOnCancel(t *testing.T) {
	var hits atomic.Int32
	var failNext atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failNext.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "fresh-anthropic-access",
			"refresh_token": "fresh-anthropic-refresh",
			"scope":         chatGPTScope,
			"expires_in":    28800,
		})
	}))
	defer srv.Close()

	store := newMemStore()
	now := time.Now()
	// ChatGPT: expiring in 10m (within 20m proactive margin) -> must refresh.
	_ = store.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "cid",
		AccessToken:  "old-chatgpt-access",
		RefreshToken: "old-chatgpt-refresh",
		ExpiresAt:    now.Add(10 * time.Minute).Unix(),
	})
	// Removed ProviderAnthropic: even if present in DB, must NOT be refreshed proactively.
	_ = store.UpsertOAuthCredential(&Credential{
		Provider:     ProviderAnthropic,
		AccessToken:  "legacy-anthropic",
		RefreshToken: "legacy-refresh",
		ExpiresAt:    now.Add(5 * time.Minute).Unix(),
	})
	// Devin: non-refreshable (empty RefreshToken) -> must be ignored.
	_ = store.UpsertOAuthCredential(&Credential{
		Provider:    ProviderDevin,
		AccessToken: "devin-pat",
		ExpiresAt:   now.Add(5 * time.Minute).Unix(),
	})

	mgr := NewManager(store)
	mgr.chatGPTTokenURL = srv.URL

	mgr.refreshExpiringProviders(context.Background(), proactiveRefreshMargin)

	if hits.Load() != 1 {
		t.Fatalf("refresh endpoint hits = %d, want 1", hits.Load())
	}
	cred, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
	if err != nil || cred.AccessToken != "fresh-anthropic-access" {
		t.Fatalf("ChatGPT credential after proactive refresh = %+v, err=%v", cred, err)
	}
	if devinCred, err := store.GetOAuthCredential(ProviderDevin); err != nil || devinCred.AccessToken != "devin-pat" {
		t.Fatalf("Devin credential unexpectedly modified: %+v, err=%v", devinCred, err)
	}

	// Transient failure during proactive refresh must preserve an unexpired credential.
	_ = store.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "cid",
		AccessToken:  "still-valid-token",
		RefreshToken: "ref-2",
		ExpiresAt:    now.Add(10 * time.Minute).Unix(),
	})
	mgr2 := NewManager(store)
	mgr2.chatGPTTokenURL = srv.URL
	failNext.Store(true)
	mgr2.refreshExpiringProviders(context.Background(), proactiveRefreshMargin)

	kept, err := mgr2.Credential(context.Background(), ProviderChatGPT, false)
	if err != nil || kept.AccessToken != "still-valid-token" {
		t.Fatalf("transient proactive refresh failure must preserve unexpired token: %+v, err=%v", kept, err)
	}

	// StartProactiveRefresh starts once and stops cleanly when ctx is cancelled.
	ctx, cancel := context.WithCancel(context.Background())
	mgr.StartProactiveRefresh(ctx)
	mgr.StartProactiveRefresh(ctx) // idempotent via refreshOnce
	cancel()
}

// LLM-R2-09: SignOut during a proactive refresh that fails with a transient
// error must deliver ErrNotConnected (not the transient error) to piggybacking
// Credential() waiters.
func TestProactiveRefreshSignOutDuringTransientErrorReturnsNotConnected(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
	}))
	defer srv.Close()

	store := newMemStore()
	_ = store.UpsertOAuthCredential(&Credential{
		Provider:     ProviderChatGPT,
		ClientID:     "cid",
		AccessToken:  "expiring-access",
		RefreshToken: "expiring-refresh",
		ExpiresAt:    time.Now().Add(5 * time.Minute).Unix(),
	})
	mgr := NewManager(store)
	mgr.chatGPTTokenURL = srv.URL

	proactiveDone := make(chan struct{})
	go func() {
		defer close(proactiveDone)
		mgr.refreshIfExpiring(context.Background(), ProviderChatGPT, proactiveRefreshMargin)
	}()
	<-started

	// Launch a Credential() waiter that piggybacks on the active proactive flight.
	waiterErr := make(chan error, 1)
	go func() {
		_, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
		waiterErr <- err
	}()
	// Give the waiter a moment to attach to flight.done.
	time.Sleep(25 * time.Millisecond)

	if err := mgr.SignOut(ProviderChatGPT); err != nil {
		t.Fatalf("SignOut: %v", err)
	}
	close(release)
	<-proactiveDone

	if err := <-waiterErr; !errors.Is(err, ErrNotConnected) {
		t.Fatalf("piggybacking Credential() err = %v, want ErrNotConnected", err)
	}
}

// LLM-R6-02: Piggybacking waiters on a proactive refresh flight must only fall
// back to the unexpired token when forceRefresh=false AND the failure is
// transient; forceRefresh=true waiters must get the raw error, and
// ErrSessionRevoked must never be suppressed as a successful fallback.
func TestProactiveRefreshFlightWaiterSemantics(t *testing.T) {
	t.Run("transient_error_separates_force_and_non_force_waiters", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"temporarily_unavailable"}`))
		}))
		defer srv.Close()

		store := newMemStore()
		_ = store.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "expiring-access",
			RefreshToken: "expiring-refresh",
			ExpiresAt:    time.Now().Add(5 * time.Minute).Unix(),
		})
		mgr := NewManager(store)
		mgr.chatGPTTokenURL = srv.URL

		proactiveDone := make(chan struct{})
		go func() {
			defer close(proactiveDone)
			mgr.refreshIfExpiring(context.Background(), ProviderChatGPT, proactiveRefreshMargin)
		}()
		<-started

		type res struct {
			cred *Credential
			err  error
		}
		nfCh := make(chan res, 1)
		frCh := make(chan res, 1)
		go func() {
			c, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
			nfCh <- res{c, err}
		}()
		go func() {
			c, err := mgr.Credential(context.Background(), ProviderChatGPT, true)
			frCh <- res{c, err}
		}()
		time.Sleep(25 * time.Millisecond)
		close(release)
		<-proactiveDone

		nf := <-nfCh
		if nf.err != nil || nf.cred == nil || nf.cred.AccessToken != "expiring-access" {
			t.Fatalf("non-force waiter = (%+v, %v), want unexpired fallback", nf.cred, nf.err)
		}
		fr := <-frCh
		var te *TransientError
		if fr.cred != nil || !errors.As(fr.err, &te) {
			t.Fatalf("forceRefresh waiter = (%+v, %v), want (nil, *TransientError)", fr.cred, fr.err)
		}
	})

	t.Run("session_revoked_propagates_to_all_waiters", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token revoked"}`))
		}))
		defer srv.Close()

		store := newMemStore()
		_ = store.UpsertOAuthCredential(&Credential{
			Provider:     ProviderChatGPT,
			ClientID:     "cid",
			AccessToken:  "expiring-access",
			RefreshToken: "revoked-refresh",
			ExpiresAt:    time.Now().Add(5 * time.Minute).Unix(),
		})
		mgr := NewManager(store)
		mgr.chatGPTTokenURL = srv.URL

		proactiveDone := make(chan struct{})
		go func() {
			defer close(proactiveDone)
			mgr.refreshIfExpiring(context.Background(), ProviderChatGPT, proactiveRefreshMargin)
		}()
		<-started

		type res struct {
			cred *Credential
			err  error
		}
		nfCh := make(chan res, 1)
		frCh := make(chan res, 1)
		go func() {
			c, err := mgr.Credential(context.Background(), ProviderChatGPT, false)
			nfCh <- res{c, err}
		}()
		go func() {
			c, err := mgr.Credential(context.Background(), ProviderChatGPT, true)
			frCh <- res{c, err}
		}()
		time.Sleep(25 * time.Millisecond)
		close(release)
		<-proactiveDone

		nf := <-nfCh
		if nf.cred != nil || !errors.Is(nf.err, ErrSessionRevoked) {
			t.Fatalf("non-force waiter on ErrSessionRevoked = (%+v, %v), want (nil, ErrSessionRevoked)", nf.cred, nf.err)
		}
		fr := <-frCh
		if fr.cred != nil || !errors.Is(fr.err, ErrSessionRevoked) {
			t.Fatalf("forceRefresh waiter on ErrSessionRevoked = (%+v, %v), want (nil, ErrSessionRevoked)", fr.cred, fr.err)
		}
	})
}
