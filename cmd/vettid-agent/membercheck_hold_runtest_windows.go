//go:build windows && runtest

package main

import (
	"flag"
	"time"
)

// The runtest build only: member-check --test-hold waits before checking,
// --test-start-hold before it reports running.
func init() {
	memberCheckHoldFlags = func(fs *flag.FlagSet) (*time.Duration, *time.Duration) {
		return fs.Duration("test-hold", 0, "wait this long before the check (tests only)"),
			fs.Duration("test-start-hold", 0, "wait this long before reporting running (tests only)")
	}
}
