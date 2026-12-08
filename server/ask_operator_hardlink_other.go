//go:build !unix

package server

import "os"

func hasExtraHardLinks(os.FileInfo) bool { return false }
