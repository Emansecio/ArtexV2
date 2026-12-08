//go:build unix

package server

import (
	"os"
	"syscall"
)

func hasExtraHardLinks(st os.FileInfo) bool {
	if st == nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Nlink > 1
}
