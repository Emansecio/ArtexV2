package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestBashConfineWorkdirRejectsEscapes(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "run")
	outside := filepath.Join(base, "outside")
	sub := filepath.Join(runDir, "sub")
	for _, d := range []string{runDir, outside, sub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outside, filepath.Join(runDir, "link_out")); err != nil {
			t.Fatal(err)
		}
	}

	bash := actool.NewBash()
	tc := &actool.ToolContext{WorkingDir: runDir, ConfineWorkdir: true}

	for _, bad := range []string{"../outside", outside, "link_out"} {
		if bad == "link_out" && runtime.GOOS == "windows" {
			continue
		}
		raw, _ := json.Marshal(map[string]any{"command": "pwd", "workdir": bad})
		res, err := bash.Call(context.Background(), raw, tc)
		if err != nil || !res.IsError {
			t.Fatalf("expected workdir %q to be rejected when ConfineWorkdir=true, got err=%v res=%q", bad, err, res.Flatten())
		}
	}

	rawOK, _ := json.Marshal(map[string]any{"command": "pwd", "workdir": "sub"})
	res, err := bash.Call(context.Background(), rawOK, tc)
	if err != nil || res.IsError {
		t.Fatalf("expected relative sub workdir to succeed: err=%v res=%q", err, res.Flatten())
	}
}

func TestSandboxPolicyGenerationAndEnvMode(t *testing.T) {
	// Test env mode toggling.
	t.Setenv(EnvBashSandbox, "off")
	if w := NewBashSandboxWrapper(SandboxConfig{RunDir: "/tmp/run"}); w != nil {
		t.Fatal("expected nil wrapper when ARTEX_BASH_SANDBOX=off")
	}

	// Test SBPL quoting for spaces, quotes, backslashes.
	specialDir := `/tmp/my "special"\dir`
	profile, err := buildSeatbeltProfile(SandboxConfig{
		DataDir:   "/opt/artex data",
		RunDir:    specialDir,
		DenyFiles: []string{`/opt/artex data/jwt.key`},
	}, specialDir)
	if err != nil {
		t.Fatalf("buildSeatbeltProfile failed: %v", err)
	}
	if !strings.Contains(profile, `"/tmp/my \"special\"\\dir"`) {
		t.Fatalf("expected properly escaped SBPL path, got:\n%s", profile)
	}
	if !strings.Contains(profile, `(deny file-write*)`) || !strings.Contains(profile, `(deny file-read*`) {
		t.Fatalf("missing expected SBPL directives:\n%s", profile)
	}

	// Test Linux Landlock policy construction cross-platform.
	t.Setenv("PATH", "/usr/bin:/bin")
	pol := buildLandlockPolicy(SandboxConfig{
		DataDir:       "/var/lib/artex",
		TaskDir:       "/var/lib/artex/tasks/12",
		RunDir:        "/var/lib/artex/tasks/12/i1",
		ReferenceDirs: []string{"/home/dev/repo"},
	}, "")
	hasPath := func(list []string, want string) bool {
		for _, p := range list {
			if p == want {
				return true
			}
		}
		return false
	}
	if !hasPath(pol.ReadOnlyDirs, "/home/dev/repo") || !hasPath(pol.ReadOnlyDirs, "/var/lib/artex/tasks/12") {
		t.Fatalf("expected refDir and taskDir in ReadOnlyDirs: %+v", pol.ReadOnlyDirs)
	}
	if !hasPath(pol.ReadWriteDirs, "/var/lib/artex/tasks/12/i1") || !hasPath(pol.ReadWriteDirs, "/tmp/norma") {
		t.Fatalf("expected runDir and /tmp/norma in ReadWriteDirs: %+v", pol.ReadWriteDirs)
	}
	if !hasPath(pol.ReadWriteDev, "/dev/null") || !hasPath(pol.ReadWriteDev, "/dev/ptmx") {
		t.Fatalf("expected /dev/null and /dev/ptmx in ReadWriteDev: %+v", pol.ReadWriteDev)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if hasPath(pol.ReadOnlyDirs, home) || hasPath(pol.ReadOnlyDirs, filepath.Join(home, ".ssh")) {
			t.Fatalf("home or ~/.ssh must never be in Landlock ReadOnlyDirs: %+v", pol.ReadOnlyDirs)
		}
	}
	if hasPath(pol.ReadOnlyDirs, "/proc") {
		t.Fatalf("blanket /proc must never be in Landlock ReadOnlyDirs: %+v", pol.ReadOnlyDirs)
	}
	if hasPath(pol.ReadOnlyDirs, fmt.Sprintf("/proc/%d", os.Getpid())) {
		t.Fatalf("server /proc/<pid> must never be in Landlock ReadOnlyDirs: %+v", pol.ReadOnlyDirs)
	}
	for _, wantProc := range []string{"/proc/cpuinfo", "/proc/meminfo", "/proc/stat", "/proc/uptime", "/proc/version", "/proc/loadavg", "/proc/self"} {
		if !hasPath(pol.ReadOnlyDirs, wantProc) {
			t.Fatalf("expected %s in Landlock ReadOnlyDirs: %+v", wantProc, pol.ReadOnlyDirs)
		}
	}
	if pol.HomeDir != filepath.Join("/var/lib/artex/tasks/12/i1", ".home") {
		t.Fatalf("expected task-scoped HomeDir, got %q", pol.HomeDir)
	}
}

func TestDarwinSeatbeltExecution(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin Seatbelt runtime test")
	}
	if !hasDarwinSandboxExec() {
		t.Skip("/usr/bin/sandbox-exec unavailable")
	}

	dataDir := t.TempDir()
	tmpDir := filepath.Join(dataDir, "tmp")
	runDir := filepath.Join(dataDir, "tasks", "10", "i1")
	refDir := filepath.Join(t.TempDir(), "ref with spaces")
	caDir := filepath.Join(dataDir, "traffic", "_ca")
	for _, d := range []string{tmpDir, runDir, refDir, caDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", tmpDir)
	refFile := filepath.Join(refDir, "source.txt")
	if err := os.WriteFile(refFile, []byte("REF_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	denySecret := filepath.Join(dataDir, "jwt.key")
	if err := os.WriteFile(denySecret, []byte("SECRET_JWT\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	caKey := filepath.Join(caDir, "ca.key")
	if err := os.WriteFile(caKey, []byte("SECRET_CA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ownFile := filepath.Join(runDir, "own.txt")
	if err := os.WriteFile(ownFile, []byte("OWN_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	taskNote := filepath.Join(dataDir, "tasks", "10", "task_note.txt")
	if err := os.WriteFile(taskNote, []byte("TASK10_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	siblingDir := filepath.Join(dataDir, "tasks", "11", "i1")
	if err := os.MkdirAll(siblingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	siblingFile := filepath.Join(siblingDir, "sibling.txt")
	if err := os.WriteFile(siblingFile, []byte("SECRET_SIBLING\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{filepath.Join(dataDir, "transcripts", "sess.jsonl"), "SECRET_TRANSCRIPT\n"},
		{filepath.Join(dataDir, "noa", "state.json"), "SECRET_NOA\n"},
		{filepath.Join(dataDir, "archives", "task-11.tar.gz"), "SECRET_ARCHIVE\n"},
	} {
		if err := os.MkdirAll(filepath.Dir(pair[0]), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pair[0], []byte(pair[1]), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv(EnvBashSandbox, "strict")
	wrapper := NewBashSandboxWrapper(SandboxConfig{
		DataDir:       dataDir,
		TaskDir:       filepath.Join(dataDir, "tasks", "10"),
		RunDir:        runDir,
		ReferenceDirs: []string{refDir},
		DenyFiles:     []string{denySecret},
	})
	if wrapper == nil {
		t.Fatal("expected non-nil Seatbelt wrapper in strict mode")
	}

	bash := actool.NewBash()
	tc := &actool.ToolContext{
		WorkingDir:     runDir,
		ConfineWorkdir: true,
		ShellWrapper:   wrapper,
	}
	runCmd := func(cmd string) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"command": cmd})
		res, err := bash.Call(context.Background(), raw, tc)
		if err != nil {
			t.Fatalf("Bash(%q): %v", cmd, err)
		}
		return res
	}

	// 1. Can read reference dir.
	if res := runCmd(`cat "` + refFile + `"`); res.IsError || !strings.Contains(res.Flatten(), "REF_OK") {
		t.Fatalf("expected Bash to read reference_dir, got err=%v out=%q", res.IsError, res.Flatten())
	}

	// 2. Can write in runDir.
	if res := runCmd(`echo "written" > out.txt && cat out.txt`); res.IsError || !strings.Contains(res.Flatten(), "written") {
		t.Fatalf("expected Bash to write in runDir, got err=%v out=%q", res.IsError, res.Flatten())
	}

	// 3. Denied writing to reference_dir (EPERM).
	if res := runCmd(`echo "hack" > "` + filepath.Join(refDir, "hack.txt") + `"`); !res.IsError {
		t.Fatalf("expected EPERM writing to reference_dir, got success: %q", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(refDir, "hack.txt")); err == nil {
		t.Fatal("hack.txt was created inside reference_dir despite sandbox")
	}

	// 4. Denied reading DenyFiles (jwt.key) and traffic/_ca.
	if res := runCmd(`cat "` + denySecret + `"`); !res.IsError || strings.Contains(res.Flatten(), "SECRET_JWT") {
		t.Fatalf("expected EPERM reading jwt.key, got err=%v out=%q", res.IsError, res.Flatten())
	}
	if res := runCmd(`cat "` + caKey + `"`); !res.IsError || strings.Contains(res.Flatten(), "SECRET_CA") {
		t.Fatalf("expected EPERM reading traffic/_ca, got err=%v out=%q", res.IsError, res.Flatten())
	}

	// 5. Can read own task and run dir, CANNOT read sibling task or data/{transcripts,noa,archives}.
	if res := runCmd(`cat "` + ownFile + `" && cat "` + taskNote + `"`); res.IsError || !strings.Contains(res.Flatten(), "OWN_OK") || !strings.Contains(res.Flatten(), "TASK10_OK") {
		t.Fatalf("expected Task A to read own task/run files, got err=%v out=%q", res.IsError, res.Flatten())
	}
	if res := runCmd(`cat "` + siblingFile + `"`); !res.IsError || strings.Contains(res.Flatten(), "SECRET_SIBLING") {
		t.Fatalf("expected EPERM reading sibling task file, got err=%v out=%q", res.IsError, res.Flatten())
	}
	if res := runCmd(`ls "` + filepath.Join(dataDir, "tasks") + `"`); !res.IsError {
		t.Fatalf("expected EPERM listing data/tasks, got err=%v out=%q", res.IsError, res.Flatten())
	}
	for _, p := range []struct {
		path   string
		secret string
	}{
		{filepath.Join(dataDir, "transcripts", "sess.jsonl"), "SECRET_TRANSCRIPT"},
		{filepath.Join(dataDir, "noa", "state.json"), "SECRET_NOA"},
		{filepath.Join(dataDir, "archives", "task-11.tar.gz"), "SECRET_ARCHIVE"},
	} {
		if res := runCmd(`cat "` + p.path + `"`); !res.IsError || strings.Contains(res.Flatten(), p.secret) {
			t.Fatalf("expected EPERM reading %s, got err=%v out=%q", p.path, res.IsError, res.Flatten())
		}
	}

	// 6. Task-scoped HOME is set to <runDir>/.home (0700) and writable.
	wantHome := filepath.Join(runDir, ".home")
	if res := runCmd(`printf '%s' "$HOME" && touch "$HOME/probe"`); res.IsError || strings.TrimSpace(res.Flatten()) != wantHome {
		t.Fatalf("expected scoped HOME=%q, got err=%v out=%q", wantHome, res.IsError, res.Flatten())
	}
	if fi, err := os.Lstat(wantHome); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected %s mode 0700, got %v err=%v", wantHome, fi, err)
	}

	// 7. When RunDir == DataDir (e.g. custom tool fallback) and TaskDir == "",
	// sensitive DataDir subdirectories and tasks/ remain denied.
	dataRootWrapper := NewBashSandboxWrapper(SandboxConfig{
		DataDir:   dataDir,
		RunDir:    dataDir,
		DenyFiles: []string{denySecret},
	})
	if dataRootWrapper == nil {
		t.Fatal("expected non-nil Seatbelt wrapper for RunDir==DataDir")
	}
	dataRootTC := &actool.ToolContext{
		WorkingDir:     dataDir,
		ConfineWorkdir: true,
		ShellWrapper:   dataRootWrapper,
	}
	for _, p := range []struct {
		path   string
		secret string
	}{
		{denySecret, "SECRET_JWT"},
		{caKey, "SECRET_CA"},
		{siblingFile, "SECRET_SIBLING"},
		{filepath.Join(dataDir, "transcripts", "sess.jsonl"), "SECRET_TRANSCRIPT"},
		{filepath.Join(dataDir, "noa", "state.json"), "SECRET_NOA"},
		{filepath.Join(dataDir, "archives", "task-11.tar.gz"), "SECRET_ARCHIVE"},
	} {
		raw, _ := json.Marshal(map[string]any{"command": `cat "` + p.path + `"`})
		res, err := bash.Call(context.Background(), raw, dataRootTC)
		if err != nil {
			t.Fatalf("Bash(%q): %v", p.path, err)
		}
		if !res.IsError || strings.Contains(res.Flatten(), p.secret) {
			t.Fatalf("expected EPERM reading %s with RunDir==DataDir, got err=%v out=%q", p.path, res.IsError, res.Flatten())
		}
	}
}

func TestDenyNetworkSeatbeltAndProxyEnvStripping(t *testing.T) {
	// 1. Seatbelt profile includes (deny network-outbound) only when DenyNetwork=true.
	withDeny, err := buildSeatbeltProfile(SandboxConfig{RunDir: "/tmp/run", DenyNetwork: true}, "/tmp/run")
	if err != nil {
		t.Fatalf("buildSeatbeltProfile(DenyNetwork=true): %v", err)
	}
	if !strings.Contains(withDeny, "(deny network-outbound)") {
		t.Fatalf("expected (deny network-outbound) in Seatbelt profile, got:\n%s", withDeny)
	}
	withoutDeny, err := buildSeatbeltProfile(SandboxConfig{RunDir: "/tmp/run", DenyNetwork: false}, "/tmp/run")
	if err != nil {
		t.Fatalf("buildSeatbeltProfile(DenyNetwork=false): %v", err)
	}
	if strings.Contains(withoutDeny, "(deny network-outbound)") {
		t.Fatalf("unexpected (deny network-outbound) when DenyNetwork=false:\n%s", withoutDeny)
	}

	// 2. StripProxyEnv removes proxy vars and sets NO_PROXY=*.
	stripped := StripProxyEnv([]string{
		"PATH=/usr/bin",
		"HTTP_PROXY=http://127.0.0.1:8788",
		"http_proxy=http://127.0.0.1:8788",
		"HTTPS_PROXY=http://127.0.0.1:8788",
		"https_proxy=http://127.0.0.1:8788",
		"ALL_PROXY=socks5://127.0.0.1:1080",
		"all_proxy=socks5://127.0.0.1:1080",
		"NODE_USE_ENV_PROXY=1",
		"HOME=/tmp/home",
	})
	joined := strings.Join(stripped, "\n")
	for _, forbidden := range []string{"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy=", "NODE_USE_ENV_PROXY="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("StripProxyEnv left %q in env:\n%s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "NO_PROXY=*") || !strings.Contains(joined, "PATH=/usr/bin") || !strings.Contains(joined, "HOME=/tmp/home") {
		t.Fatalf("StripProxyEnv missing expected vars:\n%s", joined)
	}

	// 3. ZeroEgressBashEnv blanks inherited proxy vars and sets NO_PROXY=* in Bash subprocess.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8788")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8788")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:8788")
	bash := actool.NewBash()
	runDir := t.TempDir()
	raw, _ := json.Marshal(map[string]any{
		"command": `printf 'hp=%s sp=%s ap=%s np=%s\n' "$HTTP_PROXY" "$HTTPS_PROXY" "$ALL_PROXY" "$NO_PROXY"`,
	})
	res, err := bash.Call(context.Background(), raw, &actool.ToolContext{
		WorkingDir:     runDir,
		ConfineWorkdir: true,
		Env:            ZeroEgressBashEnv(),
	})
	if err != nil || res.IsError {
		t.Fatalf("Bash ZeroEgressBashEnv check failed: err=%v out=%q", err, res.Flatten())
	}
	if got := strings.TrimSpace(res.Flatten()); got != "hp= sp= ap= np=*" {
		t.Fatalf("expected stripped proxy vars and NO_PROXY=*, got %q", got)
	}

	// 4. On macOS with sandbox-exec, DenyNetwork=true blocks outbound TCP connections.
	if runtime.GOOS == "darwin" && hasDarwinSandboxExec() {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()

		t.Setenv(EnvBashSandbox, "strict")
		wrapper := NewBashSandboxWrapper(SandboxConfig{
			RunDir:      runDir,
			DenyNetwork: true,
		})
		netRaw, _ := json.Marshal(map[string]any{
			"command": `python3 -c "import socket; s=socket.create_connection(('127.0.0.1', ` + strings.Split(ln.Addr().String(), ":")[1] + `), 2); s.close()" 2>&1 || nc -z 127.0.0.1 ` + strings.Split(ln.Addr().String(), ":")[1],
		})
		netRes, err := bash.Call(context.Background(), netRaw, &actool.ToolContext{
			WorkingDir:     runDir,
			ConfineWorkdir: true,
			Env:            ZeroEgressBashEnv(),
			ShellWrapper:   wrapper,
		})
		if err != nil {
			t.Fatalf("Bash call error: %v", err)
		}
		if !netRes.IsError {
			t.Fatalf("expected outbound network connection to be denied under Seatbelt DenyNetwork=true, got success: %q", netRes.Flatten())
		}
	}
}

func TestStaticAnalysisWorkerZeroEgress(t *testing.T) {
	prov := &captureReqProvider{}
	w := NewWorker(prov, "mock-model", t.TempDir(), nil, 100000, 3)
	w.SetProxy("127.0.0.1:8788", "/tmp/fake-ca.pem")
	w.SetWebSearch(WebSearchOpts{Enabled: true, Backend: "tavily", TavilyKey: "tvly-test"})

	// Verify baseOptions directly with DenyNetwork=true (no DB needed).
	opts := w.baseOptions(runnerOptSpec{
		WS:          w.webSearch,
		WorkDir:     t.TempDir(),
		DenyNetwork: true,
	})
	if opts.EnableWebSearch {
		t.Fatal("expected EnableWebSearch=false when DenyNetwork=true")
	}
	envJoined := strings.Join(opts.BashEnv, "\n")
	if !strings.Contains(envJoined, "HTTP_PROXY=") || strings.Contains(envJoined, "127.0.0.1:8788") || !strings.Contains(envJoined, "NO_PROXY=*") {
		t.Fatalf("expected zero-egress BashEnv without proxy address, got %v", opts.BashEnv)
	}

	// Verify end-to-end Worker.Execute in IntentModeStaticAnalysis strips WebFetch and proxy prompt while keeping Bash.
	ts, _ := openCleanSlateTestStore(t)
	staticID, err := ts.AddIntent(map[string]any{
		"summary": "Perform static analysis of source files",
		"mode":    IntentModeStaticAnalysis,
	}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	staticIntent, err := ts.GetNode(staticID)
	if err != nil || staticIntent == nil {
		t.Fatalf("GetNode(%d): %v", staticID, err)
	}
	if _, _, err := w.Execute(context.Background(), "w-static", 1, nil, ts, staticIntent, nil, nil, nil, nil); err != nil {
		t.Fatalf("Worker.Execute(static_analysis): %v", err)
	}
	req := prov.last()
	hasBash, hasWebFetch := false, false
	for _, tl := range req.Tools {
		switch tl.Name {
		case "Bash":
			hasBash = true
		case "WebFetch":
			hasWebFetch = true
		}
	}
	if !hasBash {
		t.Fatal("expected Bash tool to remain enabled in static_analysis mode")
	}
	if hasWebFetch {
		t.Fatal("expected WebFetch to be stripped in static_analysis mode")
	}
	if strings.Contains(strings.Join(req.System, "\n"), "127.0.0.1:8788") {
		t.Fatalf("expected proxyAddr to be omitted from static_analysis worker system prompt")
	}
	_ = db.KindIntent
}
