package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestBuildDSNFormatsIPv6Hosts(t *testing.T) {
	cases := []struct {
		name string
		db   Database
		want string
	}{
		{
			name: "loopback ipv6",
			db:   Database{Host: "::1", Port: 5432, User: "u", Password: "p", DBName: "artex"},
			want: "postgres://u:p@[::1]:5432/artex?sslmode=disable",
		},
		{
			name: "bracketed ipv6",
			db:   Database{Host: "[::1]", Port: 5433, User: "u", DBName: "artex", SSLMode: "require"},
			want: "postgres://u@[::1]:5433/artex?sslmode=require",
		},
		{
			name: "full ipv6",
			db:   Database{Host: "2001:db8::1", DBName: "artex"},
			want: "postgres://[2001:db8::1]:5432/artex?sslmode=disable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.db.buildDSN(); got != tc.want {
				t.Fatalf("buildDSN() = %q, want %q", got, tc.want)
			}
		})
	}
}

// A config file that exists but is not valid JSON must fail loudly, not run with
// defaults (or report "no database config") as if the file were absent.
func TestRedactMasksEveryDSNPasswordForm(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		secret string
	}{
		{"url_userinfo", "postgres://u:secret@localhost:5432/d?sslmode=require", "secret"},
		{"url_query_password", "postgresql://localhost/d?password=secret&sslmode=require", "secret"},
		{"url_query_password_mixed_case", "postgres://localhost/d?PassWord=secret&sslmode=require", "secret"},
		{"url_query_token", "postgres://localhost/d?token=tok_12345", "tok_12345"},
		{"url_query_TOKEN_upper", "postgres://localhost/d?TOKEN=tok_upper", "tok_upper"},
		{"url_query_api_key", "postgres://localhost/d?API_KEY=key_abc", "key_abc"},
		{"url_query_apikey", "postgres://localhost/d?ApiKey=key_def", "key_def"},
		{"url_query_secret", "postgres://localhost/d?Secret=sec_xyz", "sec_xyz"},
		{"url_query_access_token", "postgres://localhost/d?Access_Token=at_999", "at_999"},
		{"url_query_encoded_key", "postgres://localhost/d?%70assword=enc_secret", "enc_secret"},
		{"url_query_semicolon", "postgres://localhost/d?sslmode=require;token=semi_secret", "semi_secret"},
		{"url_userinfo_encoded_colon", "postgres://u%3Aencpass@localhost:5432/d", "encpass"},
		{"malformed_extra_at_in_password", "postgres://u:p@ssword@localhost:5432/d?token=tok1", "ssword"},
		{"malformed_extra_at_token_only", "postgres://toksecret@evil@localhost:5432/d", "toksecret"},
		{"malformed_split_at_in_path", "postgres://u:pwsecret@localhost:5432/d@extra", "pwsecret"},
		{"malformed_split_at_in_query", "postgres://u:pwsecret@localhost:5432/d?next=u2:pw2@evil", "pw2"},
		{"malformed_bad_port", "postgres://u:pwsecret@localhost:badport/d?api_key=k123", "pwsecret"},
		{"malformed_bad_port_query", "postgres://u:pwsecret@localhost:badport/d?api_key=k123", "k123"},
		{"malformed_unclosed_ipv6", "postgres://u:pwsecret@[::1:5432/d", "pwsecret"},
		{"malformed_bad_percent_escape", "postgres://u:pwsecret@localhost/d?x=%ZZ&Access_Token=tok_zz", "tok_zz"},
		{"malformed_control_char", "postgres://u:pwsecret\n@localhost/d", "pwsecret"},
		{"malformed_truncated_no_at", "postgres://u:pwsecret", "pwsecret"},
		{"opaque_scheme_no_slashes", "postgres:u:pwsecret@localhost:5432/d", "pwsecret"},
		{"schemeless_userinfo", "u:pwsecret@localhost:5432/d", "pwsecret"},
		{"libpq_password", "host=localhost user=u password=secret dbname=d", "secret"},
		{"libpq_quoted_password", "host=localhost password='p a ss' dbname=d", "p a ss"},
		{"libpq_token_and_apikey", "host=localhost token=tok_libpq api_key=\"k libpq\" secret=sec_libpq", "tok_libpq"},
		{"libpq_apikey_quoted", "host=localhost token=tok_libpq api_key=\"k libpq\" secret=sec_libpq", "k libpq"},
		{"libpq_secret", "host=localhost token=tok_libpq api_key=\"k libpq\" secret=sec_libpq", "sec_libpq"},
		{"unparseable_garbage_password", "not a dsn password=stillsecret", "stillsecret"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Redact(c.in)
			if strings.Contains(got, c.secret) {
				t.Errorf("Redact(%q)=%q still contains %q", c.in, got, c.secret)
			}
		})
	}
}

func TestRedactPreservesNonSecretValues(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"postgres://localhost:5432/artex?sslmode=require", "postgres://localhost:5432/artex?sslmode=require"},
		{"postgres://alice@localhost:5432/artex?sslmode=disable", "postgres://alice@localhost:5432/artex?sslmode=disable"},
		{"postgres://u:secret@localhost:5432/artex?email=alice@example.com&token=tok", "postgres://u:****@localhost:5432/artex?email=alice@example.com&token=****"},
	}
	for _, tc := range cases {
		if got := Redact(tc.in); got != tc.want {
			t.Errorf("Redact(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMalformedConfigIsAnError(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	// What install.sh used to write for a password containing a double quote.
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"h","password":"a"b","dbname":"d"},"skill_dir":"/s"}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_SKILL_DIR", "")

	if _, _, err := PostgresDSN(); err == nil || !strings.Contains(err.Error(), "parse config file") {
		t.Fatalf("PostgresDSN: want a parse error, got %v", err)
	}
	if d, err := SkillDir(); err == nil {
		t.Fatalf("SkillDir: want a parse error, got dir %q", d)
	}
	if _, err := Load(); err == nil {
		t.Fatal("Load: want a parse error")
	}
}
