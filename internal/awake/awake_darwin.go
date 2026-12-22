package awake

import (
	"time"

	"golang.org/x/sys/unix"
)

// On macOS CLOCK_MONOTONIC counts the time asleep (CLOCK_UPTIME_RAW does
// not).
func now() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, ErrNoClock
	}
	return time.Duration(ts.Nano()), nil
}
