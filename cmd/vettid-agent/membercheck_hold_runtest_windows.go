//go:build windows && runtest

package main

import (
	"flag"
	"time"
)

// The runtest build only: member-check --test-hold waits before checking.
func init() {
	memberCheckHoldFlag = func(fs *flag.FlagSet) *time.Duration {
		return fs.Duration("test-hold", 0, "wait this long before the check (tests only)")
	}
}
