//go:build linux

package checker

import "time"

// passReadClock is a clock for one bounded read of the pass (Digest), whose
// deadline is made from its first reading. It matches the bounded clock of the
// subgid reads: a clock that can't be read at the start gives an error, so the
// read is not made; one that fails during the read gives the start plus an
// hour, which ends the bound, where the pass's own now would repeat its last
// time and the bound would never end. Each read takes its own clock, so a
// failure in one read does not set the deadline of another.
func passReadClock(clock func() (int64, error)) (func() int64, error) {
	start, err := clock()
	if err != nil {
		return nil, err
	}
	first := true
	return func() int64 {
		if first { // the deadline is made from the start that was read
			first = false
			return start
		}
		if t, err := clock(); err == nil {
			return t
		}
		return start + int64(time.Hour) // past the deadline: the bound is over
	}, nil
}
