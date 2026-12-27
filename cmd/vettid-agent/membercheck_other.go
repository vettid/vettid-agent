//go:build !windows

package main

import (
	"fmt"
	"io"
)

// runMemberCheck: the check of a domain member's token is Windows' only.
func runMemberCheck(_ []string, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "vettid-agent member-check: Windows only")
	return 2
}
