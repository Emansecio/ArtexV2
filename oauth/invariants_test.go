package oauth

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

type flakyOAuthStore struct {
	calls int
	err   error
	cred  *Credential
}

func (s *flakyOAuthStore) GetOAuthCredential(provider string) (*Credential, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.cred, nil
}
func (s *flakyOAuthStore) UpsertOAuthCredential(c *Credential) error   { return nil }
func (s *flakyOAuthStore) DeleteOAuthCredential(provider string) error { return nil }
func (s *flakyOAuthStore) GetSetting(key string) (string, bool, error) { return "", false, nil }
func (s *flakyOAuthStore) SetSetting(key, val string) error            { return nil }

func TestLoadLockedDoesNotPinLoadedOnStoreError(t *testing.T) {
	st := &flakyOAuthStore{err: errors.New("transient db error")}
	m := NewManager(st)

	m.mu.Lock()
	if got := m.loadLocked(ProviderAnthropic); got != nil {
		m.mu.Unlock()
		t.Fatalf("expected nil on store error, got %+v", got)
	}
	if m.loaded[ProviderAnthropic] {
		m.mu.Unlock()
		t.Fatal("m.loaded[provider] must remain false when GetOAuthCredential returns an error")
	}

	st.err = nil
	st.cred = &Credential{Provider: ProviderAnthropic, AccessToken: "tok-ok"}
	got := m.loadLocked(ProviderAnthropic)
	loaded := m.loaded[ProviderAnthropic]
	m.mu.Unlock()

	if got == nil || got.AccessToken != "tok-ok" {
		t.Fatalf("expected recovery after transient error, got %+v", got)
	}
	if !loaded {
		t.Fatal("m.loaded[provider] should be true after successful load")
	}
	if st.calls != 2 {
		t.Fatalf("store calls = %d, want 2", st.calls)
	}
}

func TestPendingLoginCloseResourcesHandlesNilCallback(t *testing.T) {
	pl := &pendingLogin{provider: ProviderClaudeCLI}
	pl.closeResources()
}

func TestClaudeCLIDoesNotTouchKeychainOrCredentialsFile(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob oauth/*.go: %v", err)
	}
	fset := token.NewFileSet()
	forbidden := []string{".credentials.json", "find-generic-password", "seckeychain"}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			low := strings.ToLower(lit.Value)
			for _, pat := range forbidden {
				if strings.Contains(low, pat) {
					pos := fset.Position(lit.Pos())
					t.Errorf("%s:%d: oauth package must not reference %q", pos.Filename, pos.Line, pat)
				}
			}
			return true
		})
	}
}
