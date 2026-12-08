package config

import (
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/quick"
)

// Property tests for historical bug fixes in config:
// - 7d28638: DSN password redaction across URL userinfo, query params, and keyword-value forms
// - a20628d: Strict config.json parsing (never silently fall back to defaults on malformed JSON)

func TestProperty_RedactDSNNeverLeaksPassword(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$^*-_."
	genSecret := func() string {
		n := 8 + rng.Intn(16)
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[rng.Intn(len(alpha))]
		}
		return "SEC_" + string(b)
	}
	for i := 0; i < 200; i++ {
		sec := genSecret()
		cases := []string{
			"postgres://user:" + url.UserPassword("user", sec).String()[5:] + "@db.internal:5432/artex?sslmode=disable",
			"postgres://user@db.internal:5432/artex?password=" + url.QueryEscape(sec) + "&sslmode=disable",
			"host=db.internal port=5432 user=artex password=" + sec + " dbname=artex",
			"host=db.internal user=artex password='" + strings.ReplaceAll(sec, "'", "") + "' dbname=artex",
		}
		for _, dsn := range cases {
			out := Redact(dsn)
			if strings.Contains(out, sec) {
				t.Fatalf("commit 7d28638 property violated: secret %q leaked in Redact(%q) = %q", sec, dsn, out)
			}
			if esc := url.QueryEscape(sec); len(esc) >= 8 && strings.Contains(out, esc) {
				t.Fatalf("commit 7d28638 property violated: escaped secret %q leaked in Redact(%q) = %q", esc, dsn, out)
			}
		}
	}
}

func TestProperty_MalformedConfigJSONAlwaysErrors(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", cfgPath)
	prop := func(raw string) bool {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
			return true
		}
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			return false
		}
		_, err := Load()
		return err != nil
	}
	if err := quick.Check(prop, &quick.Config{MaxCount: 100}); err != nil {
		t.Fatalf("commit a20628d property violated: %v", err)
	}
}

func FuzzRedactDSN(f *testing.F) {
	f.Add("postgres://u:secretpass@localhost:5432/db")
	f.Add("host=localhost password='my secret' dbname=db")
	f.Add("postgres://u@localhost/db?password=topsecret")
	f.Fuzz(func(t *testing.T, dsn string) {
		_ = Redact(dsn)
	})
}
