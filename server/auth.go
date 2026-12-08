package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/config"
)

const (
	jwtKeyFilename           = "jwt.key"
	authPassKey              = "auth.password_hash"
	authPwdVersionKey        = "auth.password_version"
	jwtTTL                   = 7 * 24 * time.Hour
	keyChars                 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	minPasswordRunes         = 12 // new passwords only; login stays unconstrained for legacy passwords
	maxPasswordBytes         = 72 // bcrypt hard limit
	pwdLimitTokenPrefix      = "tok:"
	errDataSourceUnavailable = "Data source temporarily unavailable, please retry later"
)

const (
	pwdUnread int32 = iota
	pwdReady
	pwdUnreadable
)

var jwtLegacyBaseDir = config.BaseDir // test hook for legacy executable-dir key location

func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("Password must be at least %d characters", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("Password must not exceed %d bytes", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey loads keyDir/jwt.key (never inside browsable dataDir), migrating legacy keys or generating a new 32-byte key.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jwt key dir: %w", err)
	}
	path := filepath.Join(keyDir, jwtKeyFilename)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		if err := migrateJWTKey(path, dataDir); err != nil {
			return nil, err
		}
	}
	if data, err := os.ReadFile(path); err == nil {
		if key := strings.TrimSpace(string(data)); len(key) < 32 {
			return nil, fmt.Errorf("jwt key %s is shorter than 32 bytes; fix or remove it (it is never overwritten)", path)
		} else {
			return []byte(key), nil
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read jwt key: %w", err)
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := writeNewJWTKey(path, buf); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] new JWT key written to %s", path)
	return buf, nil
}

func migrateJWTKey(dst, dataDir string) error {
	absDst, _ := filepath.Abs(dst)
	for _, src := range []string{filepath.Join(dataDir, jwtKeyFilename), filepath.Join(jwtLegacyBaseDir(), jwtKeyFilename)} {
		if absSrc, _ := filepath.Abs(src); absSrc == absDst {
			continue
		}
		data, err := os.ReadFile(src)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("[auth] cannot read legacy JWT key %s: %v", src, err)
			}
			continue
		}
		if err := writeNewJWTKey(dst, data); err != nil {
			return fmt.Errorf("migrate jwt key from %s: %w", src, err)
		}
		if err := os.Remove(src); err != nil {
			log.Printf("[auth] JWT key copied to %s but the old file %s could not be removed: %v", dst, src, err)
		}
		log.Printf("[auth] JWT key migrated from %s to %s", src, dst)
		return nil
	}
	return nil
}

func writeNewJWTKey(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	if cErr := f.Close(); wErr != nil || cErr != nil {
		_ = os.Remove(path)
		if wErr != nil {
			return wErr
		}
		return cErr
	}
	return nil
}

type sessionClaims struct {
	Pwd int64 `json:"pwd"`
	jwt.RegisteredClaims
}

func signJWT(key []byte) (string, error) { return signJWTVersion(key, 0) }
func signJWTVersion(key []byte, version int64) (string, error) {
	now := time.Now()
	return jwt.NewWithClaims(jwt.SigningMethodHS256, sessionClaims{
		Pwd:              version,
		RegisteredClaims: jwt.RegisteredClaims{Subject: "ARTEX", ExpiresAt: jwt.NewNumericDate(now.Add(jwtTTL)), IssuedAt: jwt.NewNumericDate(now)},
	}).SignedString(key)
}
func parseSessionJWT(tokenStr string, key []byte) (*sessionClaims, bool) {
	claims := &sessionClaims{}
	t, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	return claims, err == nil && t.Valid
}
func verifyJWT(tokenStr string, key []byte, version int64) bool {
	claims, ok := parseSessionJWT(tokenStr, key)
	return ok && (version <= 0 || claims.Pwd == version)
}
func jwtSubject(tokenStr string, key []byte) string {
	if claims, ok := parseSessionJWT(tokenStr, key); ok {
		return claims.Subject
	}
	return ""
}
func (s *Server) sessionOK(token string) bool {
	return s.pwdState.Load() != pwdUnreadable && verifyJWT(token, s.jwtKey, s.pwdVersion.Load())
}
func (s *Server) passwordHashKey() string {
	if s.authHashKey != "" {
		return s.authHashKey
	}
	return authPassKey
}
func (s *Server) passwordVersionKey() string {
	if s.authVersionKey != "" {
		return s.authVersionKey
	}
	return authPwdVersionKey
}
func (s *Server) applyPasswordVersion(n int64) { s.pwdVersion.Store(n); s.pwdState.Store(pwdReady) }
func (s *Server) approver(r *http.Request) string {
	if tok := extractToken(r); s.sessionOK(tok) {
		return jwtSubject(tok, s.jwtKey)
	}
	return ""
}
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("artex_token"); err == nil && c.Value != "" {
		return c.Value
	}
	return r.URL.Query().Get("token")
}

func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Path; strings.HasPrefix(p, "/api/auth/") || p == "/api/health" || p == "/api/ready" {
			h.ServeHTTP(w, r)
		} else if tok := extractToken(r); tok == "" {
			writeErr(w, 401, "Unauthorized")
		} else if !s.sessionOK(tok) {
			writeErr(w, 401, "token is invalid or expired")
		} else {
			h.ServeHTTP(w, r)
		}
	})
}

func isLoopbackIP(ip string) bool {
	ip = strings.TrimSpace(ip)
	return ip == "127.0.0.1" || ip == "::1" || ip == "localhost"
}
func hasProxyHeaders(r *http.Request, includeRealIP bool) bool {
	return strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" || strings.TrimSpace(r.Header.Get("Forwarded")) != "" || (includeRealIP && strings.TrimSpace(r.Header.Get("X-Real-IP")) != "")
}
func writeRateLimited(w http.ResponseWriter, wait time.Duration, action string) bool {
	if wait <= 0 {
		return false
	}
	secs := int((wait + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeErr(w, 429, fmt.Sprintf("Too many %s attempts, try again in %d seconds", action, secs))
	return true
}

func (s *Server) verifyStoredPassword(w http.ResponseWriter, getSetting func(string) (string, bool, error), pw, wrongMsg string) bool {
	hash, ok, err := getSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	if !ok || hash == "" {
		writeErr(w, 403, "Password not initialized; set a password first")
		return false
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) != nil {
		writeErr(w, 401, wrongMsg)
		return false
	}
	return true
}

func encryptNewPassword(w http.ResponseWriter, pw string) (string, bool) {
	if msg := validatePassword(pw); msg != "" {
		writeErr(w, 400, msg)
		return "", false
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return "", false
	}
	return string(hash), true
}

func (s *Server) issueSessionToken(w http.ResponseWriter, reloadIfUnreadable bool, version int64) {
	if reloadIfUnreadable {
		if s.pwdState.Load() == pwdUnreadable {
			s.loadPasswordVersion()
		}
		if s.pwdState.Load() == pwdUnreadable {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		version = s.pwdVersion.Load()
	}
	tok, err := signJWTVersion(s.jwtKey, version)
	if err != nil {
		writeErr(w, 500, "token generation failed")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

func (s *Server) getAuthSettingRetry(key, label string) (raw string, ok bool, err error) {
	for attempt := 1; attempt <= 3; attempt++ {
		if raw, ok, err = s.m.pg.GetSetting(key); err == nil {
			return raw, ok, nil
		}
		log.Printf("[auth] %s attempt %d/3: %v", label, attempt, err)
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
		}
	}
	return "", false, err
}

// GET /api/auth/status — returns 503 on DB error so outages never trigger /welcome.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(s.passwordHashKey())
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	localBypass := isLoopbackIP(clientIP(r, s.trustedProxies)) && isLoopbackHost(r.Host) &&
		!hasProxyHeaders(r, false) && (hash == "" || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_LOCAL_BYPASS")) == "1")
	writeJSON(w, 200, map[string]any{"initialized": hash != "", "local_bypass": localBypass})
}

func (s *Server) initSetupToken() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	hash, ok, err := s.getAuthSettingRetry(s.passwordHashKey(), "password lookup")
	if err != nil {
		log.Printf("[auth] password lookup failed; not issuing a setup token: %v", err)
		return
	}
	if ok && hash != "" {
		return
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("[auth] generate setup token: %v", err)
	}
	token := hex.EncodeToString(buf)
	s.setupMu.Lock()
	s.setupToken = token
	s.setupMu.Unlock()
	log.Printf("[auth] no admin password is set. Setup token for the /welcome page: %s", token)
}

func (s *Server) loadPasswordVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	raw, ok, err := s.getAuthSettingRetry(s.passwordVersionKey(), "password version")
	if err != nil {
		log.Printf("[auth] password version unreadable; rejecting sessions until login can read it: %v", err)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	if !ok || raw == "" {
		s.applyPasswordVersion(0)
		return
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		log.Printf("[auth] password version %q is not a counter; rejecting sessions until login can read it", raw)
		s.pwdState.Store(pwdUnreadable)
		return
	}
	s.applyPasswordVersion(n)
}

func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if existing, _, err := pg.GetSetting(s.passwordHashKey()); err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	} else if existing != "" {
		writeErr(w, 403, "Password is already set")
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(w, r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	s.setupMu.Lock()
	validToken := s.setupToken != "" && subtle.ConstantTimeCompare([]byte(req.SetupToken), []byte(s.setupToken)) == 1
	s.setupMu.Unlock()
	if !validToken { // 403 (not 401) so frontend doesn't treat it as an expired session
		writeErr(w, 403, "Invalid setup token. The server log prints it at startup while no password is set")
		return
	}
	hash, ok := encryptNewPassword(w, req.Password)
	if !ok {
		return
	}
	// Atomic ON CONFLICT DO NOTHING commit prevents race overwrite during bcrypt.
	version, inserted, err := pg.InsertPassword(s.passwordHashKey(), hash, s.passwordVersionKey())
	if err != nil {
		writeErr(w, 500, "Save failed: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "Password is already set")
		return
	}
	s.setupMu.Lock()
	s.setupToken = ""
	s.setupMu.Unlock()
	s.applyPasswordVersion(version)
	s.issueSessionToken(w, false, version)
}

func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.sessionOK(extractToken(r)) {
		writeErr(w, 401, "Unauthorized")
		return
	}
	if writeRateLimited(w, s.passwordChangeWait(r), "password change") {
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if !s.verifyStoredPassword(w, pg.GetSetting, req.OldPassword, "Current password is wrong") {
		return
	}
	newHash, ok := encryptNewPassword(w, req.NewPassword)
	if !ok {
		return
	}
	version, err := pg.RotatePassword(s.passwordHashKey(), newHash, s.passwordVersionKey())
	if err != nil {
		writeErr(w, 500, "Save failed: "+err.Error())
		return
	}
	s.passwordChangeReset(r)
	s.applyPasswordVersion(version)
	writeOK(w)
}

func (s *Server) passwordChangeWait(r *http.Request) time.Duration {
	if s.pwdLimit == nil {
		return 0
	}
	return max(s.pwdLimit.allow(clientIP(r, s.trustedProxies)), s.pwdLimit.allow(pwdLimitTokenPrefix+extractToken(r)))
}
func (s *Server) passwordChangeReset(r *http.Request) {
	if s.pwdLimit != nil {
		s.pwdLimit.reset(clientIP(r, s.trustedProxies))
		s.pwdLimit.reset(pwdLimitTokenPrefix + extractToken(r))
	}
}
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg != nil {
		s.login(w, r, pg.GetSetting)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, getSetting func(string) (string, bool, error)) {
	ip := clientIP(r, s.trustedProxies)
	if writeRateLimited(w, s.loginLimit.allow(ip), "login") {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Username != "ARTEX" {
		writeErr(w, 401, "Incorrect username or password")
		return
	}
	if !s.verifyStoredPassword(w, getSetting, req.Password, "Incorrect username or password") {
		return
	}
	s.loginLimit.reset(ip)
	s.issueSessionToken(w, true, 0)
}

func isLoopbackHost(host string) bool {
	if host = strings.TrimSpace(host); host == "" {
		return false
	}
	h := host
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		h = parsed
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		h = host[1 : len(host)-1]
	}
	h = strings.TrimSpace(h)
	return h == "127.0.0.1" || h == "::1" || strings.EqualFold(h, "localhost")
}

func (s *Server) localAuthDenyReason(r *http.Request) string {
	switch {
	case !isLoopbackHost(r.Host):
		return "Local sign-in requires a loopback Host header"
	case strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site"):
		return "Cross-site local sign-in is forbidden"
	case hasProxyHeaders(r, true):
		return "Proxied local sign-in is forbidden"
	case !isLoopbackIP(clientIP(r, s.trustedProxies)):
		return "Local passwordless sign-in is only allowed from localhost"
	}
	if orig := strings.TrimSpace(r.Header.Get("Origin")); orig != "" {
		if u, err := url.Parse(orig); err != nil || u.Host == "" || !isLoopbackHost(u.Host) || !strings.EqualFold(u.Host, strings.TrimSpace(r.Host)) {
			return "Origin not allowed for local sign-in"
		}
	}
	return ""
}

// POST /api/auth/local — passwordless session for direct same-origin loopback only.
func (s *Server) authLocal(w http.ResponseWriter, r *http.Request) {
	if msg := s.localAuthDenyReason(r); msg != "" {
		writeErr(w, 403, msg)
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if s.pwdState.Load() == pwdUnreadable {
		s.loadPasswordVersion()
	}
	if s.pwdState.Load() == pwdUnreadable {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if strings.TrimSpace(os.Getenv("ARTEX_ALLOW_LOCAL_BYPASS")) != "1" {
		if hash, ok, err := pg.GetSetting(s.passwordHashKey()); err != nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		} else if ok && strings.TrimSpace(hash) != "" {
			writeErr(w, 403, "Password is set; sign in with your password or set ARTEX_ALLOW_LOCAL_BYPASS=1")
			return
		}
	}
	s.issueSessionToken(w, false, s.pwdVersion.Load())
}
