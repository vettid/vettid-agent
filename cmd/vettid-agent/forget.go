package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/vettid/vettid-agent/internal/channel"
)

const forgetUsage = `Usage: vettid-agent forget --name NAME

Deletes the keys and state of a pairing whose connector runs as a service
in an account of its own; it needs an administrator. For a connector
that runs in your own account, forget is not yet available.

Flags:
`

// forgetKeyStep, set on Linux, is the elevated forget (keysteps_linux.go):
// it replaces the service's own forget, which can not replace the sealed
// key. It reports whether it ran (it does not for a caller that is not
// root, whom the service refuses) and its exit code.
var forgetKeyStep func(name string, out, errOut io.Writer) (ran bool, rc int)

func runForget(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("forget", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "the `NAME` of a pairing whose connector runs as a service (needs an administrator)")
	wait := fs.Bool("wait-key", false, waitKeyUsage)
	fs.Usage = func() {
		fmt.Fprint(stderr, forgetUsage)
		fs.PrintDefaults()
	}
	if !nameGiven(args) {
		fmt.Fprintln(stderr, "vettid-agent forget: not yet available")
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	// With --wait-key the window stays open after a refusal too.
	if *wait && *name != "" {
		defer waitKey(stderr)
	}
	if *name != "" {
		dropSudoTicket()
		defer dropSudoTicket()
	}
	if rc := onlyName(fs, "forget", *name, stderr, 0, "wait-key"); rc != 0 {
		return rc
	}
	if forgetKeyStep != nil {
		if ran, rc := forgetKeyStep(*name, stdout, stderr); ran {
			return rc
		}
	}
	return runChannelCommand("forget", *name, channel.OpForget, noRequest, stdout, stderr)
}
