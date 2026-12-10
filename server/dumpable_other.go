//go:build !linux

package server

// HardenProcessDumpable is a no-op off Linux.
func HardenProcessDumpable() {}
