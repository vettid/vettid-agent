//go:build !windows

package main

import "io"

// statusSweep is the elevated status's sweep of the runner processes,
// built on Windows only so far (AGENT-SEPARATE-ACCOUNT §3).
func statusSweep(n string, stdout, stderr io.Writer) int { return 0 }

// statusUpgradeHold is the status's look for an upgrade's hold, built on
// Windows only so far.
func statusUpgradeHold(n string, stdout, stderr io.Writer) int { return 0 }

// statusMissingGrant is the status's look for a start refused for want
// of the service's privilege, built on Windows only.
func statusMissingGrant(n string, stdout, stderr io.Writer) int { return 0 }
