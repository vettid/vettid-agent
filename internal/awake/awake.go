// Package awake reads a clock that keeps counting while the computer
// sleeps, for bounds that must hold across a sleep (an approval's
// lifetime): Go's monotonic clock stops during a sleep on Linux and
// macOS.
package awake

import (
	"errors"
	"time"
)

// ErrNoClock: no clock that counts sleep can be read here.
var ErrNoClock = errors.New("awake: no clock that counts sleep")

// Now is a reading of a clock that counts the time the computer sleeps:
// CLOCK_BOOTTIME on Linux, CLOCK_MONOTONIC on macOS (which counts sleep
// there), Go's monotonic clock on Windows (which counts it there). Only
// the difference of two readings means anything.
func Now() (time.Duration, error) { return now() }
