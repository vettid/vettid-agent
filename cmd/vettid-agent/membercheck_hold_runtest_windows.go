//go:build windows && runtest

package main

import "flag"

// The runtest build only: member-check --test-hold waits before checking,
// --test-start-hold before it reports running, and --test-limit sets its
// own time limit.
func init() {
	memberCheckTestFlags = func(fs *flag.FlagSet) *memberCheckTest {
		return &memberCheckTest{
			hold:      fs.Duration("test-hold", 0, "wait this long before the check (tests only)"),
			startHold: fs.Duration("test-start-hold", 0, "wait this long before reporting running (tests only)"),
			limit:     fs.Duration("test-limit", 0, "the check's own time limit (tests only)"),
		}
	}
}
