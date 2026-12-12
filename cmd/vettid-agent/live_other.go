//go:build !windows

package main

import "io"

// statusSweep is the elevated status's sweep of the runner processes,
// built on Windows only so far (AGENT-SEPARATE-ACCOUNT §3).
func statusSweep(n string, stdout, stderr io.Writer) int { return 0 }
