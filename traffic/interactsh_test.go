package traffic

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func encryptForInteractshTest(t *testing.T, pub *rsa.PublicKey, plaintext []byte) (aesKeyB64, msgB64 string) {
	t.Helper()
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatal(err)
	}
	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatal(err)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCFBEncrypter(block, iv).XORKeyStream(ciphertext, plaintext)
	full := append(iv, ciphertext...)
	return base64.StdEncoding.EncodeToString(encKey), base64.StdEncoding.EncodeToString(full)
}

func TestInteractshClientRoundTripCryptoAndLifecycle(t *testing.T) {
	var (
		mu             sync.Mutex
		registeredPub  *rsa.PublicKey
		registeredCorr string
		registeredSec  string
		deregistered   bool
		mintedCorr     string
		authSeen       string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authSeen = r.Header.Get("Authorization")
		mu.Unlock()

		switch r.URL.Path {
		case "/register":
			var body struct {
				PublicKey     string `json:"public-key"`
				SecretKey     string `json:"secret-key"`
				CorrelationID string `json:"correlation-id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			pemBytes, err := base64.StdEncoding.DecodeString(body.PublicKey)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			blk, _ := pem.Decode(pemBytes)
			if blk == nil {
				http.Error(w, "invalid pem", http.StatusBadRequest)
				return
			}
			pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			registeredPub = pubAny.(*rsa.PublicKey)
			registeredCorr = body.CorrelationID
			registeredSec = body.SecretKey
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))

		case "/poll":
			mu.Lock()
			pub := registeredPub
			corr := registeredCorr
			sec := registeredSec
			targetID := mintedCorr
			mu.Unlock()
			if r.URL.Query().Get("id") != corr || r.URL.Query().Get("secret") != sec {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			wire, _ := json.Marshal(map[string]string{
				"protocol":       "dns",
				"unique-id":      targetID,
				"full-id":        targetID,
				"q-type":         "A",
				"raw-request":    ";; QUESTION SECTION:\n" + targetID + ".oast.test. IN A",
				"remote-address": "203.0.113.42",
				"timestamp":      "2026-12-06T21:00:00Z",
			})
			aesKeyB64, msgB64 := encryptForInteractshTest(t, pub, wire)
			resp, _ := json.Marshal(map[string]any{
				"aes_key": aesKeyB64,
				"data":    []string{msgB64},
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(resp)

		case "/deregister":
			mu.Lock()
			deregistered = true
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := NewInteractshClient(srv.URL, "secret-token")
	if err != nil {
		t.Fatalf("NewInteractshClient: %v", err)
	}
	// Verify OOBBackend interface satisfaction.
	var backend OOBBackend = client

	// Poll before registration returns empty without error.
	if empty, err := backend.Poll(context.Background()); err != nil || len(empty) != 0 {
		t.Fatalf("pre-register Poll = (%v, %v), want empty nil", empty, err)
	}

	corrID, fqdn, err := backend.Mint(context.Background(), "ssrf-test")
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if len(corrID) != interactshCorrIDLen+interactshNonceLen || !strings.HasPrefix(fqdn, corrID+".") {
		t.Fatalf("unexpected Mint output: corrID=%q fqdn=%q", corrID, fqdn)
	}
	mu.Lock()
	mintedCorr = corrID
	mu.Unlock()

	hits, err := backend.Poll(context.Background())
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("Poll returned %d hits, want 1", len(hits))
	}
	h := hits[0]
	if h.CorrID != corrID || h.Protocol != "dns" || h.RemoteAddr != "203.0.113.42" || !strings.Contains(h.RawRequest, corrID) || !strings.Contains(h.Summary, "DNS A") {
		t.Fatalf("decrypted interaction mismatch: %+v", h)
	}
	if h.ReceivedAt.UTC() != time.Date(2026, 12, 6, 21, 0, 0, 0, time.UTC) {
		t.Fatalf("ReceivedAt = %v", h.ReceivedAt)
	}

	if err := backend.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	mu.Lock()
	gotDereg, gotAuth := deregistered, authSeen
	mu.Unlock()
	if !gotDereg || gotAuth != "secret-token" {
		t.Fatalf("deregistered=%v authSeen=%q", gotDereg, gotAuth)
	}
}

func TestInteractshClientRejectsBadURL(t *testing.T) {
	if _, err := NewInteractshClient("ftp://bad.example", ""); err == nil {
		t.Fatal("expected error for ftp scheme")
	}
}

func TestInteractshRegisterDoesNotBlockPollOrClose(t *testing.T) {
	regStarted := make(chan struct{})
	releaseReg := make(chan struct{})
	var closed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			select {
			case <-regStarted:
			default:
				close(regStarted)
			}
			select {
			case <-releaseReg:
			case <-time.After(3 * time.Second):
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(releaseReg)

	client, err := NewInteractshClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _, _ = client.Mint(context.Background(), "tag")
	}()
	<-regStarted

	start := time.Now()
	if _, err := client.Poll(context.Background()); err != nil {
		t.Fatalf("Poll while registering: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close while registering: %v", err)
	}
	closed.Store(true)
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("Poll+Close blocked %v on slow /register", elapsed)
	}
	_ = closed.Load()
}
