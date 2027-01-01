//go:build !windows && !(linux && linuxinstall)

package main

import (
	"fmt"
	"io"
)

// runInstall: the installer on Linux and macOS comes with their own rows
// (AGENT-PLAN A5.6). On Linux the checks are built behind the build tag
// linuxinstall (install_linux.go) and stay off in the released program
// until the units and the uninstaller are built (chosen; not in the spec).
func runInstall(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent install: not yet available on this system")
	return 2
}

// runUninstall: as runInstall.
func runUninstall(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent uninstall: not yet available on this system")
	return 2
}
