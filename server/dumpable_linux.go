//go:build linux

package server

import (
	"log"

	"golang.org/x/sys/unix"
)

// HardenProcessDumpable disables core dumps and ptrace attachment by
// unprivileged processes on Linux via PR_SET_DUMPABLE=0.
func HardenProcessDumpable() {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		log.Printf("[security] prctl(PR_SET_DUMPABLE, 0) failed: %v", err)
	}
}
