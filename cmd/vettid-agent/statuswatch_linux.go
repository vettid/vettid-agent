//go:build linux

package main

import (
	"fmt"
	"io"
	"os"

	"github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/share"
)

// statusWatchHost is the computer the elevated status asks about the policy
// check's watch units; tests replace it.
var statusWatchHost = install.Host{}

// statusWatchElevated says whether this process is root's; tests replace it.
var statusWatchElevated = func() bool { return os.Geteuid() == 0 }

// statusPolicyWatch is the elevated status's look at the policy check's
// watch units (AGENT-LINUX-RUNTIME §2): each instance of
// vettid-policycheck-watch@.path, the request watch and the timer is asked
// whether it is active, and each one that is not is named, with exit status 1
// (the wording is chosen; not in the spec, which names the recovery of a failed
// watch: `systemctl reset-failed` on the unit, then `systemctl start`). Without the template's file
// nothing is installed and nothing is said; from an account that is not root's
// nothing can be asked.
func statusPolicyWatch(stdout, stderr io.Writer) int {
	if !statusWatchElevated() {
		return 0
	}
	if _, err := os.Lstat(statusWatchHost.Root + install.UnitDir + "/" + install.PolicyCheckWatchTemplate); err != nil {
		return 0
	}
	down, err := install.PolicyWatchInactive(statusWatchHost)
	if err != nil {
		fmt.Fprintf(stderr, "vettid-agent status: the policy check's watch units could not be looked at: %v\n", err)
		return 1
	}
	if len(down) == 0 {
		return 0
	}
	stdout = share.DisplayWriter(stdout)
	for _, u := range down {
		fmt.Fprintf(stdout, "The policy check's watch %s is not active; a change it watches may start no check. To start it again run `systemctl reset-failed %s` and then `systemctl start %s`.\n", u, u, u)
	}
	return 1
}
