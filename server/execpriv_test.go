package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestResolveExecPrivilegeNegativeUIDDisables(t *testing.T) {
	p, err := ResolveExecPrivilege(-1, DefaultExecGID, true)
	if err != nil {
		t.Fatalf("explicit disable must not fail: %v", err)
	}
	if p.Enabled {
		t.Fatal("negative uid must disable the drop")
	}
}

func TestResolveExecPrivilegeRefusesRootIdentity(t *testing.T) {
	for _, c := range [][2]int{{0, DefaultExecGID}, {DefaultExecUID, 0}} {
		if _, err := ResolveExecPrivilege(c[0], c[1], true); err == nil {
			t.Fatalf("uid %d gid %d: root identity must be refused", c[0], c[1])
		}
	}
}

// Without root the drop cannot be applied: an explicit request is a startup error
// (fail closed), the default degrades to a disabled privilege.
func TestResolveExecPrivilegeWithoutRoot(t *testing.T) {
	if serverIsRoot() && execPrivilegeSupported() {
		t.Skip("needs a process that cannot switch identity")
	}
	p, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, false)
	if err != nil || p.Enabled {
		t.Fatalf("default request must degrade quietly: enabled=%v err=%v", p.Enabled, err)
	}
	if _, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, true); err == nil {
		t.Fatal("explicit request must fail closed")
	}
}

func TestResolveExecPrivilegeAsRoot(t *testing.T) {
	if !serverIsRoot() || !execPrivilegeSupported() {
		t.Skip("needs a root process on a platform with credentials")
	}
	p, err := ResolveExecPrivilege(DefaultExecUID, DefaultExecGID, true)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Enabled || p.UID != DefaultExecUID || p.GID != DefaultExecGID {
		t.Fatalf("got %+v", p)
	}
}

func TestExecDropCommandDisabledKeepsCommand(t *testing.T) {
	cmd, args, err := execDropCommand(ExecPrivilege{}, "npx", []string{"-y", "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd != "npx" || !reflect.DeepEqual(args, []string{"-y", "pkg"}) {
		t.Fatalf("disabled drop must not rewrite the command: %q %v", cmd, args)
	}
}

func TestExecDropCommandWrapsForShim(t *testing.T) {
	p := ExecPrivilege{Enabled: true, UID: 10001, GID: 10002}
	_, args, err := execDropCommand(p, "npx", []string{"-y", "pkg"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{execDropArg, "10001", "10002", "--", "npx", "-y", "pkg"}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("args = %v, want %v", args, want)
	}
}

func TestWithExecPrivilegeSetsServerField(t *testing.T) {
	s := &Server{}
	p := ExecPrivilege{Enabled: true, UID: 10001, GID: 10001}
	WithExecPrivilege(p)(s)
	if s.execPriv != p {
		t.Fatalf("execPriv = %+v, want %+v", s.execPriv, p)
	}
}

func TestSealedEnvRoundTripKeepsEmptyAndMultiline(t *testing.T) {
	in := []string{
		"ARTEX_PG_DSN=postgres://u:p@h/db?sslmode=disable\nsecond line\ttab",
		"ARTEX_SECRET_KEY=",
		"ANTHROPIC_API_KEY=sk-ant-test",
		"OPENAI_API_KEY==leading-equals",
	}
	out, err := decodeSealedEnv(encodeSealedEnv(in))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Fatalf("round trip changed the values:\n got %q\nwant %q", out, in)
	}
}

func TestSealedEnvRejectsForeignNames(t *testing.T) {
	if _, err := decodeSealedEnv([]byte("PATH=/bin\x00")); err == nil {
		t.Fatal("a name outside secretEnv must be rejected")
	}
	if _, err := decodeSealedEnv([]byte("ANTHROPIC_API_KEY=x")); err == nil {
		t.Fatal("an unterminated entry must be rejected")
	}
}

func TestWithoutSecretEnvDropsOnlySecrets(t *testing.T) {
	env := []string{"PATH=/bin", "ARTEX_PG_DSN=x", "HOME=/root", "OPENAI_API_KEY=", "ARTEX_SECRET_KEY=y"}
	got := withoutSecretEnv(env)
	want := []string{"PATH=/bin", "HOME=/root"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, kv := range got {
		if isSecretName(strings.SplitN(kv, "=", 2)[0]) {
			t.Fatalf("secret left in %q", kv)
		}
	}
}

func TestApplyExecCredentialScopesHomePerWorkDir(t *testing.T) {
	if !execPrivilegeSupported() {
		t.Skip("unix only")
	}
	t.Setenv("ARTEX_EXEC_HOME", "/data/exec-home")
	priv := ExecPrivilege{Enabled: true, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}

	workA := filepath.Join(t.TempDir(), "tasks", "1", "main")
	workB := filepath.Join(t.TempDir(), "tasks", "2", "main")
	for _, dir := range []string{workA, workB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cmdA := exec.Command("true")
	cmdA.Dir = workA
	cmdA.Env = []string{"HOME=/root"}
	applyExecCredential(cmdA, priv)

	cmdB := exec.Command("true")
	cmdB.Dir = workB
	cmdB.Env = []string{"HOME=/root"}
	applyExecCredential(cmdB, priv)

	lastEnv := func(env []string, key string) string {
		val := ""
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok && k == key {
				val = v
			}
		}
		return val
	}
	wantA := filepath.Join(workA, ".home")
	wantB := filepath.Join(workB, ".home")
	if got := lastEnv(cmdA.Env, "HOME"); got != wantA {
		t.Fatalf("cmdA HOME = %q, want %q", got, wantA)
	}
	if got := lastEnv(cmdB.Env, "HOME"); got != wantB {
		t.Fatalf("cmdB HOME = %q, want %q", got, wantB)
	}
	if fi, err := os.Lstat(wantA); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%s mode = %v, err=%v; want 0700", wantA, fi, err)
	}

	// Symlink planted at <workDir>/.home must not be followed.
	outside := t.TempDir()
	workTrap := filepath.Join(t.TempDir(), "tasks", "3", "main")
	if err := os.MkdirAll(workTrap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(workTrap, ".home")); err != nil {
		t.Fatal(err)
	}
	cmdTrap := exec.Command("true")
	cmdTrap.Dir = workTrap
	applyExecCredential(cmdTrap, priv)
	if got := lastEnv(cmdTrap.Env, "HOME"); got != "/data/exec-home" {
		t.Fatalf("expected symlinked .home to be rejected and fall back, got HOME=%q", got)
	}
}
