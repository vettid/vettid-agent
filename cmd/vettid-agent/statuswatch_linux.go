//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/share"
)

// statusWatchHost is the computer the elevated status asks about the policy
// check's watch units; tests replace it.
var statusWatchHost = install.Host{}

// statusWatchElevated says whether this process is root's; tests replace it.
var statusWatchElevated = func() bool { return os.Geteuid() == 0 }

// shellQuote is s in single quotes, for a command the status tells the
// administrator to run: a unit name made by `systemd-escape --path` holds
// backslashes (`\x2d`) that a shell would drop.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// statusPolicyWatch is the elevated status's look at the policy check's
// watch units (AGENT-LINUX-RUNTIME §2): each instance of
// vettid-policycheck-watch@.path, the request watch and the timer is asked
// whether it is active and whether it is enabled, and each one that is not is
// named, with exit status 1 (the wording is chosen; not in the spec, which
// names the recovery of a failed watch: `systemctl reset-failed` on the unit,
// then `systemctl start`). A unit that is not active gets that recovery, with
// its name in single quotes, as `reset-failed ...; start ...` (reset-failed
// fails for a unit that is not loaded, as an instance not yet started is), and then the pass is started by hand
// (`systemctl start vettid-policycheck.service`), since a change made while
// the watch was down started none; a unit that is not enabled gets
// `systemctl enable`. An error in one lookup is said and the others still
// are. Without the template's file nothing is installed and nothing is said;
// from an account that is not root's nothing can be asked.
func statusPolicyWatch(stdout, stderr io.Writer) int {
	if !statusWatchElevated() {
		return 0
	}
	code := 0
	if _, err := os.Lstat(statusWatchHost.Root + install.UnitDir + "/" + install.PolicyCheckWatchTemplate); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0 // not installed
		}
		// another error is no answer: it is said, and the units are still asked
		fmt.Fprintf(stderr, "vettid-agent status: the policy check's watch template could not be looked at: %v\n", err)
		code = 1
	}
	down, err := install.PolicyWatchInactive(statusWatchHost)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: the policy check's watch units could not all be looked at: %v\n", err)
		code = 1
	}
	off, err := install.PolicyWatchNotEnabled(statusWatchHost)
	if err != nil && code == 0 {
		fmt.Fprintf(stderr, "vettid-agent status: the policy check's watch units could not all be looked at: %v\n", err)
		code = 1
	}
	stdout = share.DisplayWriter(stdout)
	for _, u := range down {
		q := shellQuote(u)
		fmt.Fprintf(stdout, "The policy check's watch %s is not active; a change it watches may start no check. To start it again run `systemctl reset-failed %s; systemctl start %s` (the first fails for a unit that is not loaded, which is all right).\n", u, q, q)
		code = 1
	}
	for _, u := range off {
		fmt.Fprintf(stdout, "The policy check's watch %s is not enabled; it will not come up again at boot. To enable it run `systemctl enable %s`.\n", u, shellQuote(u))
		code = 1
	}
	if len(down) > 0 {
		fmt.Fprintf(stdout, "Changes made while a watch was down started no check. To check now run `systemctl start %s`.\n", install.PolicyCheckServiceUnit)
	}
	return code
}
