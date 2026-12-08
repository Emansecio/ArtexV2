//go:build unix

package agent

import (
	"io/fs"
	"syscall"
)

const (
	openNonBlockFlag = syscall.O_NONBLOCK
	openNoFollowFlag = syscall.O_NOFOLLOW
)

// extraHardLinks reports a file that has a name besides the one being opened.
func extraHardLinks(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}
