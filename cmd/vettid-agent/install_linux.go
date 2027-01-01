//go:build linux && linuxinstall

package main

import (
	"fmt"
	"io"
	"os"

	installer "github.com/vettid/vettid-agent/internal/install"
)

// installStdin is where install reads the person's answer; replaced by
// tests.
var installStdin io.Reader = os.Stdin

// installSystem is the computer the checks look at; replaced by tests.
var installSystem installer.LinuxSystem = installer.RealLinux{}

// runInstall checks that this computer can run the connector in its own
// account and asks the person to confirm it (AGENT-PLAN A5.6, part 1). It
// makes nothing: after the checks and the confirmation it says it is not
// yet available, as does --upgrade, until the parts that follow are built
// (chosen; not in the spec).
func runInstall(args []string, stdout, stderr io.Writer) int {
	plan, code := installer.CheckLinux(args, installSystem, installStdin, stdout, stderr)
	if plan == nil {
		return code
	}
	fmt.Fprintln(stderr, "vettid-agent install: not yet available on this system")
	return 2
}

// runUninstall: the uninstaller on Linux comes with its own row.
func runUninstall(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent uninstall: not yet available on this system")
	return 2
}
