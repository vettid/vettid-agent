//go:build linux

package main

// A resume from sleep makes the stub's access session unknown until a
// vault.status answers (AGENT-PLAN A5.6; AGENT-SEPARATE-ACCOUNT §5). The
// service sees one without a D-Bus library by watching two clocks:
// CLOCK_MONOTONIC stops while the computer sleeps and CLOCK_BOOTTIME does
// not, so the gap between them grows by the length of each sleep
// (chosen; not in the spec: AGENT-LINUX-RUNTIME names no way).

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/sys/unix"
)

// resumeGap is the least growth of the gap that counts as a sleep. The
// two clocks are read together, so only a sleep makes them part.
const resumeGap = 500 * time.Millisecond

// bootAndMonotonic reads CLOCK_BOOTTIME and CLOCK_MONOTONIC.
func bootAndMonotonic() (boot, mono time.Duration, err error) {
	var b, m unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &b); err != nil {
		return 0, 0, err
	}
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &m); err != nil {
		return 0, 0, err
	}
	return time.Duration(b.Nano()), time.Duration(m.Nano()), nil
}

// followResume calls onResume each time the gap between the clocks has
// grown by resumeGap since it was last read (read every `every`), and
// logs it. It returns a function that stops it and waits. With no clock
// (nil) or no interval it does nothing.
func followResume(ctx context.Context, logger *slog.Logger, clocks func() (boot, mono time.Duration, err error), every time.Duration, onResume func()) (stop func()) {
	if clocks == nil || every <= 0 {
		return func() {}
	}
	b, m, err := clocks()
	if err != nil {
		logger.Warn("the clocks can't be read: a resume from sleep will not be noticed")
		return func() {}
	}
	gap := b - m
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			b, m, err := clocks()
			if err != nil {
				continue
			}
			if g := b - m; g-gap >= resumeGap {
				gap = g
				logger.Info("resumed from sleep: the access session is checked with the vault")
				onResume()
			} else if g < gap {
				gap = g
			}
		}
	}()
	return func() { cancel(); <-done }
}
