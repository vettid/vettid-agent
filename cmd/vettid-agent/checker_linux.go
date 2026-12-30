//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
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
	// The hop to the member's service manager and the waiting unit it starts
	// (AGENT-LINUX-RUNTIME §11.4): the hop runs as the member under a
	// transient system unit of the checker's; neither is for people.
	hopUID := fs.Uint64("hop-uid", 0, "")
	hopID := fs.String("hop-id", "", "")
	hopWait := fs.Bool("hop-wait", false, "")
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
	if *hopWait && fs.NArg() == 0 && *name == "" && !*wait && *hopUID == 0 && *hopID == "" {
		return busask.WaitUnit()
	}
	if *hopUID != 0 && *hopUID <= math.MaxUint32 && fs.NArg() == 0 && *name == "" && !*wait && !*hopWait {
		return busask.HopMain(uint32(*hopUID), *hopID, os.Stdout)
	}
	if fs.NArg() != 0 || !channel.ValidName(*name) {
		fs.Usage()
		return 2
	}
	return busask.Main(*name, stderr)
}
