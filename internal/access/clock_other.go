//go:build !windows

package access

import "time"

var monoStart = time.Now()

// ClockJump and clockEvery (access.go): a minute, looked at every 15 s.
// The monotonic clocks here stop for the whole of a sleep, so a sleep
// shows as its full length.
const (
	ClockJump  = time.Minute
	clockEvery = 15 * time.Second
)

// monoNow is Go's monotonic clock, which stops while the computer sleeps
// on Linux (CLOCK_MONOTONIC) and, as documented, on macOS
// (mach_absolute_time); not measured here.
func monoNow() time.Duration { return time.Since(monoStart) }
