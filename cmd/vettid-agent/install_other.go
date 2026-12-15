//go:build !windows

package main

import (
	"fmt"
	"io"
)

// runInstall: the installer on Linux and macOS comes with their own rows
// (AGENT-PLAN A5.6).
func runInstall(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent install: not yet available on this system")
	return 2
}

// runUninstall: as runInstall.
func runUninstall(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent uninstall: not yet available on this system")
	return 2
}
