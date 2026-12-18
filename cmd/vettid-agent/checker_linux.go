//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/checker/busask"
)

// runChecker is `vettid-agent checker --name <n>` (the checker oneshot,
// root, started by vettid-checker-<n>.service when a request waits;
// AGENT-LINUX-CHECKER §3.2).
func runChecker(args []string, _, stderr io.Writer) int {
	fs := flag.NewFlagSet("checker", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of the pairing")
	// The no-session subject's own program (AGENT-LINUX-RUNTIME §11.5): the
	// checker forks this program as the member, to wait; not for people.
	wait := fs.Bool("wait", false, "")
	fs.Usage = func() { fmt.Fprintln(stderr, "Usage: vettid-agent checker --name NAME (started by systemd only)") }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *wait && fs.NArg() == 0 && *name == "" {
		return busask.Wait(os.Stdout)
	}
	if fs.NArg() != 0 || !channel.ValidName(*name) {
		fs.Usage()
		return 2
	}
	return busask.Main(*name, stderr)
}
