//go:build !windows

// Command vettid-agent-launcher is Windows only.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "vettid-agent-launcher runs on Windows only")
	os.Exit(2)
}
