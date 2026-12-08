package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// RandomToken returns 32 cryptographically random bytes encoded as unpadded base64url.
func RandomToken() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// PKCEChallenge computes the RFC 7636 S256 challenge for verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func buildPKCEAuthURL(baseURL string, params url.Values, verifier string) string {
	params.Set("response_type", "code")
	params.Set("code_challenge", PKCEChallenge(verifier))
	params.Set("code_challenge_method", "S256")
	return baseURL + "?" + params.Encode()
}

// decodeJWTClaims parses display-only/expiry claims from an unverified JWT
// (optionally prefixed with "<prefix>$").
func decodeJWTClaims(token string) (email, sub string, exp int64, ok bool) {
	if idx := strings.LastIndexByte(token, '$'); idx >= 0 {
		token = token[idx+1:]
	}
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", "", 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", "", 0, false
	}
	var claims struct {
		Email string `json:"email"`
		Sub   string `json:"sub"`
		Exp   int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return "", "", 0, false
	}
	return strings.TrimSpace(claims.Email), strings.TrimSpace(claims.Sub), claims.Exp, true
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func truncateDetail(s string, maxRunes int) string {
	if runes := []rune(s); len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}
	return s
}

func stopProcess(cmd *exec.Cmd, stdin io.WriteCloser, stdinMu *sync.Mutex, waitDone <-chan struct{}) {
	if stdinMu != nil {
		stdinMu.Lock()
	}
	if stdin != nil {
		_ = stdin.Close()
	}
	if stdinMu != nil {
		stdinMu.Unlock()
	}
	if cmd != nil && cmd.Process != nil {
		select {
		case <-waitDone:
		default:
			_ = cmd.Process.Kill()
		}
	}
	if waitDone != nil {
		<-waitDone
	}
}

// LoopbackCallback is a one-shot HTTP listener on 127.0.0.1 that captures an
// OAuth redirect matching both path and state.
type LoopbackCallback struct {
	Port   int
	Path   string
	ln     net.Listener
	srv    *http.Server
	result chan url.Values
}

// OpenLoopback binds 127.0.0.1 on the first available preferred port, falling
// back to an OS-assigned ephemeral port (:0).
func OpenLoopback(path, expectedState string, preferredPorts []int) (*LoopbackCallback, error) {
	var (
		ln  net.Listener
		err error
	)
	for _, p := range preferredPorts {
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
			break
		}
	}
	if ln == nil {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, fmt.Errorf("open loopback listener: %w", err)
		}
	}
	cb := &LoopbackCallback{Port: ln.Addr().(*net.TCPAddr).Port, Path: path, ln: ln, result: make(chan url.Values, 1)}
	deliver := func(q url.Values) {
		select {
		case cb.result <- q:
		default:
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			writeHTML(w, http.StatusNotFound, "Not found", "This callback path does not exist.")
			return
		}
		q := r.URL.Query()
		switch {
		case q.Get("state") != expectedState:
			writeHTML(w, http.StatusBadRequest, "Invalid state", "This login callback does not match an active session. You can close this tab.")
		case q.Get("error") != "":
			writeHTML(w, http.StatusOK, "Sign-in cancelled", "Authorization was not granted. You can return to ARTEX and try again.")
			deliver(q)
		case q.Get("code") == "":
			writeHTML(w, http.StatusBadRequest, "Incomplete response", "No authorization code was returned. You can return to ARTEX and try again.")
		default:
			writeHTML(w, http.StatusOK, "Connected!", "Sign-in complete. You can close this tab and return to ARTEX.")
			deliver(q)
		}
	})
	cb.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = cb.srv.Serve(ln) }()
	return cb, nil
}

// Wait blocks until the matching callback arrives or ctx is cancelled.
func (cb *LoopbackCallback) Wait(ctx context.Context) (url.Values, error) {
	select {
	case q := <-cb.result:
		return q, nil
	case <-ctx.Done():
		return nil, errors.New("login timed out or was cancelled")
	}
}

// Close shuts down the temporary loopback listener.
func (cb *LoopbackCallback) Close() {
	if cb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = cb.srv.Shutdown(ctx)
	_ = cb.ln.Close()
}

func writeHTML(w http.ResponseWriter, status int, title, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w,
		`<!doctype html><html><body style="font-family:-apple-system,system-ui,sans-serif;background:#0a0a0a;color:#fafafa;text-align:center;padding-top:80px"><h2>%s</h2><p style="color:#a1a1aa">%s</p></body></html>`,
		title, msg)
}
