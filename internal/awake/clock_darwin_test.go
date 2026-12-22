package awake

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

// TestClockID: on macOS the clock read is CLOCK_MONOTONIC, which counts
// sleep there (CLOCK_UPTIME_RAW does not).
func TestClockID(t *testing.T) {
	if clockID != unix.CLOCK_MONOTONIC {
		t.Errorf("clock %d, want CLOCK_MONOTONIC (%d)", clockID, unix.CLOCK_MONOTONIC)
	}
	// The clock read is the one named: an id no clock has fails.
	t.Cleanup(func() { clockID = unix.CLOCK_MONOTONIC })
	clockID = 1000
	if _, err := Now(); !errors.Is(err, ErrNoClock) {
		t.Errorf("clock 1000: %v, want ErrNoClock", err)
	}
}
