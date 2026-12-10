//go:build linux

package agent

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/sys/unix"
)

var (
	landlockABIOnce     sync.Once
	landlockABI         int
	landlockABIErr      error
	landlockWarnOnce    sync.Once
	landlockNetWarnOnce sync.Once
	landlockDenyWarn    sync.Once
	selfExeOnce         sync.Once
	selfExePath         string
	selfExeErr          error
)

func hasDarwinSandboxExec() bool { return false }

func detectLandlockABI() (int, error) {
	landlockABIOnce.Do(func() {
		r1, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
		if errno != 0 {
			landlockABIErr = errno
			return
		}
		landlockABI = int(r1)
	})
	return landlockABI, landlockABIErr
}

func resolveSelfExecutable() (string, error) {
	selfExeOnce.Do(func() {
		selfExePath, selfExeErr = os.Executable()
	})
	return selfExePath, selfExeErr
}

func newPlatformSandboxWrapper(cfg SandboxConfig, strict bool) actool.ShellCommandWrapper {
	abi, err := detectLandlockABI()
	if err != nil || abi < 1 {
		if strict {
			return func(_ string, _ []string, _ string) (string, []string, error) {
				return "", nil, fmt.Errorf("linux landlock unavailable (abi=%d err=%v) while %s=strict", abi, err, EnvBashSandbox)
			}
		}
		landlockWarnOnce.Do(func() {
			log.Printf("[sandbox] linux landlock unavailable (abi=%d err=%v); running shell commands without Landlock confinement", abi, err)
		})
		return nil
	}
	selfExe, err := resolveSelfExecutable()
	if err != nil || selfExe == "" {
		if strict {
			return func(_ string, _ []string, _ string) (string, []string, error) {
				return "", nil, fmt.Errorf("failed to resolve executable for sandbox shim: %w", err)
			}
		}
		return nil
	}

	if (cfg.DenyNetwork || cfg.ProxyOnlyPort > 0) && abi < 4 {
		if strict {
			return func(_ string, _ []string, _ string) (string, []string, error) {
				return "", nil, fmt.Errorf("linux landlock network confinement requires ABI>=4 (got abi=%d) while %s=strict", abi, EnvBashSandbox)
			}
		}
		landlockNetWarnOnce.Do(func() {
			log.Printf("[sandbox] linux landlock ABI=%d < 4; running with network confinement unenforced (upgrade kernel >=6.7 or run with %s=strict to fail closed)", abi, EnvBashSandbox)
		})
	}

	return func(shell string, args []string, workDir string) (string, []string, error) {
		pol := buildLandlockPolicy(cfg, workDir)
		if overlaps := findOverlappingDenyFiles(pol, cfg.DenyFiles); len(overlaps) > 0 {
			if strict {
				return "", nil, fmt.Errorf("linux landlock cannot carve out DenyFiles inside allowed directories (%v) while %s=strict; relocate data/run dirs or use -exec-uid user isolation", overlaps, EnvBashSandbox)
			}
			landlockDenyWarn.Do(func() {
				log.Printf("[sandbox] linux landlock cannot deny subpaths inside allowed dirs (%v); relocate data/run dirs or use -exec-uid for OS user separation", overlaps)
			})
		}
		raw, err := json.Marshal(pol)
		if err != nil {
			if strict {
				return "", nil, err
			}
			return shell, args, nil
		}
		encoded := base64.RawURLEncoding.EncodeToString(raw)
		wrappedArgs := make([]string, 0, 4+len(args))
		wrappedArgs = append(wrappedArgs, sandboxShimArg, encoded, "--", shell)
		wrappedArgs = append(wrappedArgs, args...)
		return selfExe, wrappedArgs, nil
	}
}

// RunSandboxShimIfRequested applies the Landlock ruleset and execs the target
// shell when invoked as `artex __artex-sandbox-exec <policy> -- <shell> ...`.
func RunSandboxShimIfRequested(argv []string) {
	if len(argv) < 5 || argv[1] != sandboxShimArg || argv[3] != "--" {
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(argv[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-exec: invalid policy encoding: %v\n", err)
		os.Exit(126)
	}
	var pol landlockPolicy
	if err := json.Unmarshal(raw, &pol); err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-exec: invalid policy json: %v\n", err)
		os.Exit(126)
	}
	if err := applyLandlockPolicy(pol); err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-exec: apply landlock: %v\n", err)
		os.Exit(126)
	}
	if pol.HomeDir != "" {
		if err := ensureScopedHomePath(pol.HomeDir); err == nil {
			_ = os.Setenv("HOME", pol.HomeDir)
			_ = os.Setenv("XDG_CACHE_HOME", filepath.Join(pol.HomeDir, ".cache"))
		}
	}
	shell := argv[4]
	shellPath, err := exec.LookPath(shell)
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-exec: lookpath %q: %v\n", shell, err)
		os.Exit(127)
	}
	if err := syscall.Exec(shellPath, argv[4:], os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "artex-sandbox-exec: exec %q: %v\n", shellPath, err)
		os.Exit(126)
	}
}

// Linux UAPI <linux/landlock.h> ABI v4 net-port rule constants/layout
// (kept inline so we do not require bumping golang.org/x/sys).
const landlockRuleNetPort = 2

type landlockNetPortAttr struct {
	AllowedAccess uint64
	Port          uint64
}

func applyLandlockPolicy(pol landlockPolicy) error {
	abi, err := detectLandlockABI()
	if err != nil || abi < 1 {
		return fmt.Errorf("landlock unsupported: abi=%d err=%v", abi, err)
	}

	handledFS := uint64(
		unix.LANDLOCK_ACCESS_FS_EXECUTE |
			unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
			unix.LANDLOCK_ACCESS_FS_READ_FILE |
			unix.LANDLOCK_ACCESS_FS_READ_DIR |
			unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
			unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
			unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
			unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
			unix.LANDLOCK_ACCESS_FS_MAKE_REG |
			unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
			unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
			unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
			unix.LANDLOCK_ACCESS_FS_MAKE_SYM,
	)
	if abi >= 2 {
		handledFS |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		handledFS |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}

	roDirAccess := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_READ_DIR)
	roFileAccess := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_READ_FILE)

	rwDirAccess := handledFS
	rwFileAccess := uint64(unix.LANDLOCK_ACCESS_FS_EXECUTE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_READ_FILE)
	if abi >= 3 {
		rwFileAccess |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}

	attr := unix.LandlockRulesetAttr{Handled_access_fs: handledFS}
	attrSize := unsafe.Sizeof(attr.Handled_access_fs)
	if abi >= 4 {
		switch {
		case pol.DenyNetwork:
			attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
			attrSize = unsafe.Sizeof(attr)
		case pol.ProxyOnlyPort > 0:
			attr.Handled_access_net = unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
			attrSize = unsafe.Sizeof(attr)
		}
	}
	// Pass only Handled_access_fs (8 bytes) on ABI v1-v3 so older kernels accept it;
	// pass the full struct when ABI>=4 network confinement is requested.
	r1, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		attrSize,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFd := int(r1)
	defer unix.Close(rulesetFd)

	// Landlock ABI v4 LANDLOCK_RULE_NET_PORT filters outbound TCP by remote port
	// only (not destination IP); unlike macOS Seatbelt's localhost:<port> rule,
	// this confines TCP egress to the proxy port number rather than loopback-only.
	if abi >= 4 && !pol.DenyNetwork && pol.ProxyOnlyPort > 0 {
		netRule := landlockNetPortAttr{
			AllowedAccess: unix.LANDLOCK_ACCESS_NET_CONNECT_TCP,
			Port:          uint64(pol.ProxyOnlyPort),
		}
		if _, _, errno := unix.Syscall6(
			unix.SYS_LANDLOCK_ADD_RULE,
			uintptr(rulesetFd),
			uintptr(landlockRuleNetPort),
			uintptr(unsafe.Pointer(&netRule)),
			0, 0, 0,
		); errno != 0 {
			return fmt.Errorf("landlock_add_rule net port %d: %w", pol.ProxyOnlyPort, errno)
		}
	}

	for _, p := range pol.ReadOnlyDirs {
		if err := addLandlockPathRule(rulesetFd, p, roDirAccess, roFileAccess); err != nil {
			return err
		}
	}
	for _, p := range pol.ReadWriteDirs {
		if err := addLandlockPathRule(rulesetFd, p, rwDirAccess, rwFileAccess); err != nil {
			return err
		}
	}
	for _, p := range pol.ReadWriteDev {
		if err := addLandlockPathRule(rulesetFd, p, rwDirAccess, rwFileAccess); err != nil {
			return err
		}
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return nil
}

func addLandlockPathRule(rulesetFd int, path string, dirAccess, fileAccess uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		if err == unix.ENOENT || err == unix.ENOTDIR || err == unix.EACCES {
			return nil
		}
		return fmt.Errorf("open %q: %w", path, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat %q: %w", path, err)
	}
	allowed := fileAccess
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		allowed = dirAccess
	}

	rule := unix.LandlockPathBeneathAttr{
		Allowed_access: allowed,
		Parent_fd:      int32(fd),
	}
	if _, _, errno := unix.Syscall6(
		unix.SYS_LANDLOCK_ADD_RULE,
		uintptr(rulesetFd),
		uintptr(unix.LANDLOCK_RULE_PATH_BENEATH),
		uintptr(unsafe.Pointer(&rule)),
		0, 0, 0,
	); errno != 0 {
		return fmt.Errorf("landlock_add_rule %q: %w", path, errno)
	}
	return nil
}
