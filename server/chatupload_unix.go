//go:build unix

package server

import (
	"os"
	"syscall"
)

func openUploadFileExcl(dest string) (*os.File, error) {
	return os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
}
