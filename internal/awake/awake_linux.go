package awake

import (
	"time"

	"golang.org/x/sys/unix"
)

// clockID is the clock read: CLOCK_BOOTTIME counts the time asleep
// (CLOCK_MONOTONIC does not, on Linux).
var clockID int32 = unix.CLOCK_BOOTTIME

func now() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(clockID, &ts); err != nil {
		return 0, ErrNoClock
	}
	return time.Duration(ts.Nano()), nil
}
