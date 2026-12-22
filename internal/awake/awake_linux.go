package awake

import (
	"time"

	"golang.org/x/sys/unix"
)

func now() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, ErrNoClock
	}
	return time.Duration(ts.Nano()), nil
}
