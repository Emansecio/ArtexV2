//go:build !unix

package server

import "os"

func openUploadFileExcl(dest string) (*os.File, error) {
	return os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
}
