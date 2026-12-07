//go:build windows

// Command vettid-agent-launcher is the run starter of the separate-account
// mode on Windows (AGENT-SEPARATE-ACCOUNT §3 (b)–(f)). The service starts
// it as the runner; it is never run by hand. It must be built as a
// GUI-subsystem program, so that it has no console and no conhost:
//
//	go build -ldflags -H=windowsgui ./cmd/vettid-agent-launcher
//
// It writes nothing to its standard handles, which are the program's.
package main

import (
	"os"

	"github.com/vettid/vettid-agent/internal/launcher"
)

func main() {
	os.Exit(launcher.Run(os.Args[1:]))
}
