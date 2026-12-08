//go:build !darwin && !linux

package agent

import (
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
)

func hasDarwinSandboxExec() bool { return false }

// RunSandboxShimIfRequested is a no-op on unsupported platforms.
func RunSandboxShimIfRequested(_ []string) {}

func newPlatformSandboxWrapper(_ SandboxConfig, strict bool) actool.ShellCommandWrapper {
	if strict {
		return func(_ string, _ []string, _ string) (string, []string, error) {
			return "", nil, fmt.Errorf("shell sandbox unavailable on this platform while %s=strict", EnvBashSandbox)
		}
	}
	return nil
}
