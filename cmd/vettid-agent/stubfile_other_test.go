//go:build !windows

package main

import (
	"path/filepath"
	"syscall"
	"testing"
)

// platformBundleCases are the paths refused elsewhere: a FIFO, which
// must not hold the open.
func platformBundleCases(dir string) []struct{ name, path, why string } {
	fifo := filepath.Join(dir, "fifo.bundle")
	if syscall.Mkfifo(fifo, 0o600) != nil {
		return nil
	}
	return []struct{ name, path, why string }{{"a FIFO", fifo, "not a regular file"}}
}

// quietMemberCheck: status has no member-check part here.
func quietMemberCheck(*testing.T) {}
