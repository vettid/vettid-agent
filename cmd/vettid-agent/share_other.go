//go:build !windows

package main

import (
	"fmt"
	"io"
)

// shareFolder: shares are built for Windows only (AGENT-PLAN A5.5a;
// Linux comes with A5.6).
func shareFolder(_, _ string, _, _ bool, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent share: not yet available on this system")
	return 1
}
