package awake

import (
	"time"

	"golang.org/x/sys/unix"
)

// clockID is the clock read: on macOS CLOCK_MONOTONIC counts the time
// asleep (CLOCK_UPTIME_RAW does not).
var clockID int32 = unix.CLOCK_MONOTONIC

func now() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(clockID, &ts); err != nil {
		return 0, ErrNoClock
	}
	return time.Duration(ts.Nano()), nil
}
