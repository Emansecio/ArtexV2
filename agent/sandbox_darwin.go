//go:build darwin

package agent

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"

	actool "github.com/Autumn-27/norma/tool"
)

const darwinSandboxExecPath = "/usr/bin/sandbox-exec"

var (
	darwinSandboxCheckOnce sync.Once
	darwinSandboxAvailable bool
	darwinSandboxWarnOnce  sync.Once
)

func hasDarwinSandboxExec() bool {
	darwinSandboxCheckOnce.Do(func() {
		fi, err := os.Stat(darwinSandboxExecPath)
		darwinSandboxAvailable = err == nil && !fi.IsDir()
	})
	return darwinSandboxAvailable
}

// RunSandboxShimIfRequested is a no-op on macOS (Seatbelt uses /usr/bin/sandbox-exec).
func RunSandboxShimIfRequested(_ []string) {}

func newPlatformSandboxWrapper(cfg SandboxConfig, strict bool) actool.ShellCommandWrapper {
	if !hasDarwinSandboxExec() {
		if strict {
			return func(_ string, _ []string, _ string) (string, []string, error) {
				return "", nil, fmt.Errorf("sandbox-exec (%s) unavailable while %s=strict", darwinSandboxExecPath, EnvBashSandbox)
			}
		}
		darwinSandboxWarnOnce.Do(func() {
			log.Printf("[sandbox] %s not found; running shell commands without Seatbelt confinement", darwinSandboxExecPath)
		})
		return nil
	}

	return func(shell string, args []string, workDir string) (string, []string, error) {
		profile, err := buildSeatbeltProfile(cfg, workDir)
		if err != nil {
			if strict {
				return "", nil, err
			}
			log.Printf("[sandbox] seatbelt profile error (%v); failing open in auto mode", err)
			return shell, args, nil
		}
		var wrappedArgs []string
		if home := ensureScopedHomeDir(cfg, workDir); home != "" {
			wrappedArgs = make([]string, 0, 7+len(args))
			wrappedArgs = append(wrappedArgs, "-p", profile, "/usr/bin/env", "HOME="+home, "XDG_CACHE_HOME="+filepath.Join(home, ".cache"), shell)
		} else {
			wrappedArgs = make([]string, 0, 3+len(args))
			wrappedArgs = append(wrappedArgs, "-p", profile, shell)
		}
		wrappedArgs = append(wrappedArgs, args...)
		return darwinSandboxExecPath, wrappedArgs, nil
	}
}
