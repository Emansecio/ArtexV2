package traffic

import (
	"bytes"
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
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultInteractshServer = "https://oast.pro"
	interactshCorrIDLen     = 20
	interactshNonceLen      = 13
	interactshMaxRespBytes  = 4 * 1024 * 1024
	interactshHTTPTimeout   = 10 * time.Second
)

// RawOOBInteraction represents a single decrypted out-of-band callback received
// from an OAST / Interactsh server or local fallback listener.
type RawOOBInteraction struct {
	CorrID     string
	Protocol   string // "dns" | "http" | "smtp"
	RemoteAddr string
	RawRequest string
	Summary    string
	ReceivedAt time.Time
}

// OOBBackend abstracts an out-of-band callback service (Interactsh or local HTTP).
type OOBBackend interface {
	Mint(ctx context.Context, tag string) (corrID, fqdn string, err error)
	Poll(ctx context.Context) ([]RawOOBInteraction, error)
	Close() error
}

// InteractshClient is a pure-Go client for the ProjectDiscovery Interactsh protocol
// using RSA-2048 OAEP SHA-256 + AES-256-CFB end-to-end encryption.
type InteractshClient struct {
	serverURL     string
	serverHost    string
	token         string
	correlationID string
	secretKey     string
	privKey       *rsa.PrivateKey
	pubKeyPEM     string
	httpClient    *http.Client

	mu         sync.Mutex
	registered bool
	closed     bool
	regDone    chan struct{}
	regErr     error
}

// NewInteractshClient initializes a new Interactsh client with a fresh RSA-2048 keypair.
// When serverURL is empty, it defaults to https://oast.pro.
func NewInteractshClient(serverURL, token string) (*InteractshClient, error) {
	raw := strings.TrimSpace(serverURL)
	if raw == "" {
		raw = defaultInteractshServer
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid interactsh server URL %q", raw)
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate interactsh RSA key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal interactsh public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})

	corrID, err := randomLowerAlnum(interactshCorrIDLen)
	if err != nil {
		return nil, fmt.Errorf("generate interactsh correlation id: %w", err)
	}
	secretKey, err := randomLowerAlnum(32)
	if err != nil {
		return nil, fmt.Errorf("generate interactsh secret key: %w", err)
	}

	tr := &http.Transport{
		DialContext: (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
	}
	return &InteractshClient{
		serverURL:     raw,
		serverHost:    strings.ToLower(u.Hostname()),
		token:         strings.TrimSpace(token),
		correlationID: corrID,
		secretKey:     secretKey,
		privKey:       privKey,
		pubKeyPEM:     string(pubPEM),
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   interactshHTTPTimeout,
		},
	}, nil
}

// CorrelationID returns the client's 20-character registration correlation prefix.
func (c *InteractshClient) CorrelationID() string {
	if c == nil {
		return ""
	}
	return c.correlationID
}

// PublicKeyPEM returns the PEM-encoded RSA public key used for registration.
func (c *InteractshClient) PublicKeyPEM() string {
	if c == nil {
		return ""
	}
	return c.pubKeyPEM
}

func (c *InteractshClient) ensureRegistered(ctx context.Context) error {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return errors.New("interactsh client closed")
		}
		if c.registered {
			c.mu.Unlock()
			return nil
		}
		if c.regDone != nil {
			waitCh := c.regDone
			c.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		doneCh := make(chan struct{})
		c.regDone = doneCh
		c.mu.Unlock()

		regErr := c.doRegister(ctx)

		c.mu.Lock()
		c.regDone = nil
		if c.closed {
			regErr = errors.New("interactsh client closed")
		} else if regErr == nil {
			c.registered = true
		}
		c.regErr = regErr
		close(doneCh)
		c.mu.Unlock()
		return regErr
	}
}

func (c *InteractshClient) doRegister(ctx context.Context) error {
	payload := map[string]string{
		"public-key":     base64.StdEncoding.EncodeToString([]byte(c.pubKeyPEM)),
		"secret-key":     c.secretKey,
		"correlation-id": c.correlationID,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.serverURL+"/register", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("interactsh register: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("interactsh register failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// Mint registers lazily if needed and returns a unique correlation ID and FQDN
// routed to this Interactsh session.
func (c *InteractshClient) Mint(ctx context.Context, _ string) (corrID, fqdn string, err error) {
	if c == nil {
		return "", "", errors.New("interactsh client is nil")
	}
	if err := c.ensureRegistered(ctx); err != nil {
		return "", "", err
	}
	nonce, err := randomLowerAlnum(interactshNonceLen)
	if err != nil {
		return "", "", fmt.Errorf("generate interactsh nonce: %w", err)
	}
	corrID = c.correlationID + nonce
	fqdn = corrID + "." + c.serverHost
	return corrID, fqdn, nil
}

type interactshPollResponse struct {
	Data   []string `json:"data"`
	Extra  []string `json:"extra"`
	AESKey string   `json:"aes_key"`
}

type interactshWireInteraction struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique-id"`
	FullID        string `json:"full-id"`
	QType         string `json:"q-type"`
	RawRequest    string `json:"raw-request"`
	RemoteAddress string `json:"remote-address"`
	Timestamp     string `json:"timestamp"`
}

// Poll fetches and decrypts pending interactions from the Interactsh server.
func (c *InteractshClient) Poll(ctx context.Context) ([]RawOOBInteraction, error) {
	if c == nil {
		return nil, errors.New("interactsh client is nil")
	}
	c.mu.Lock()
	reg := c.registered
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, errors.New("interactsh client closed")
	}
	if !reg {
		return nil, nil
	}

	pollURL := fmt.Sprintf("%s/poll?id=%s&secret=%s", c.serverURL, url.QueryEscape(c.correlationID), url.QueryEscape(c.secretKey))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("interactsh poll: %w", err)
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, interactshMaxRespBytes))
	if err != nil {
		return nil, fmt.Errorf("interactsh poll read: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("interactsh poll failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(rawBody)))
	}

	var pr interactshPollResponse
	if err := json.Unmarshal(rawBody, &pr); err != nil {
		return nil, fmt.Errorf("interactsh poll decode: %w", err)
	}

	out := make([]RawOOBInteraction, 0, len(pr.Data)+len(pr.Extra))
	if len(pr.Data) > 0 {
		aesKey, err := decryptInteractshAESKey(c.privKey, pr.AESKey)
		if err != nil {
			return nil, fmt.Errorf("interactsh decrypt aes key: %w", err)
		}
		for _, encItem := range pr.Data {
			plain, err := decryptInteractshPayload(aesKey, encItem)
			if err != nil {
				continue
			}
			if item, ok := parseInteractshInteraction(plain); ok {
				out = append(out, item)
			}
		}
	}
	for _, rawExtra := range pr.Extra {
		if item, ok := parseInteractshInteraction([]byte(rawExtra)); ok {
			out = append(out, item)
		}
	}
	return out, nil
}

// Close deregisters the client from the Interactsh server (best-effort) and releases idle connections.
func (c *InteractshClient) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	wasRegistered := c.registered
	c.closed = true
	c.registered = false
	c.mu.Unlock()

	if tr, ok := c.httpClient.Transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	if !wasRegistered {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	body, _ := json.Marshal(map[string]string{
		"correlation-id": c.correlationID,
		"secret-key":     c.secretKey,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.serverURL+"/deregister", bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err == nil && resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
	}
	return nil
}

func decryptInteractshAESKey(privKey *rsa.PrivateKey, encKeyB64 string) ([]byte, error) {
	if privKey == nil {
		return nil, errors.New("missing RSA private key")
	}
	encKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encKeyB64))
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, encKey, nil)
}

func decryptInteractshPayload(aesKey []byte, encMsgB64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encMsgB64))
	if err != nil {
		return nil, err
	}
	if len(raw) <= aes.BlockSize {
		return nil, errors.New("ciphertext shorter than AES block size")
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	iv := raw[:aes.BlockSize]
	ciphertext := raw[aes.BlockSize:]
	plain := make([]byte, len(ciphertext))
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(plain, ciphertext) //nolint:staticcheck // Interactsh wire protocol mandates AES-256-CFB
	return plain, nil
}

func parseInteractshInteraction(raw []byte) (RawOOBInteraction, bool) {
	var wire interactshWireInteraction
	if err := json.Unmarshal(raw, &wire); err != nil {
		return RawOOBInteraction{}, false
	}
	proto := strings.ToLower(strings.TrimSpace(wire.Protocol))
	if proto == "" {
		proto = "http"
	}
	corrID := strings.ToLower(strings.TrimSpace(wire.UniqueID))
	if corrID == "" {
		corrID = strings.ToLower(strings.TrimSpace(wire.FullID))
	}
	if corrID == "" {
		return RawOOBInteraction{}, false
	}
	ts := time.Now().UTC()
	if wire.Timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, wire.Timestamp); err == nil {
			ts = parsed
		} else if parsed, err := time.Parse(time.RFC3339, wire.Timestamp); err == nil {
			ts = parsed
		}
	}
	summary := fmt.Sprintf("%s callback for %s from %s", strings.ToUpper(proto), corrID, wire.RemoteAddress)
	if proto == "dns" && wire.QType != "" {
		summary = fmt.Sprintf("DNS %s query for %s from %s", wire.QType, corrID, wire.RemoteAddress)
	}
	return RawOOBInteraction{
		CorrID:     corrID,
		Protocol:   proto,
		RemoteAddr: strings.TrimSpace(wire.RemoteAddress),
		RawRequest: wire.RawRequest,
		Summary:    summary,
		ReceivedAt: ts,
	}, true
}

const lowerAlnumChars = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomLowerAlnum(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = lowerAlnumChars[int(buf[i])%len(lowerAlnumChars)]
	}
	return string(buf), nil
}
