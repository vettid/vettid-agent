//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker"
)

// runChecker is `vettid-agent checker --name <n>` (the checker oneshot,
// root, started by vettid-checker-<n>.service when a request waits;
// AGENT-LINUX-CHECKER §3.2).
func runChecker(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("checker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	fs.Usage = func() { fmt.Fprintln(stderr, "Usage: vettid-agent checker --name NAME (started by systemd only)") }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 || !channel.ValidName(*name) {
		fs.Usage()
		return 2
	}
	return checker.Main(*name, stderr)
}
