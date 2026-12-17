//go:build !linux

package main

import (
	"fmt"
	"io"
)

// runStateWipe is Linux's (the elevated pair and forget of the
// separate-account mode).
func runStateWipe(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent state-wipe: only on Linux")
	return 2
}
