package awake

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestClockID: on macOS the clock read is CLOCK_MONOTONIC, which counts
// sleep there (CLOCK_UPTIME_RAW does not).
func TestClockID(t *testing.T) {
	if clockID != unix.CLOCK_MONOTONIC {
		t.Errorf("clock %d, want CLOCK_MONOTONIC (%d)", clockID, unix.CLOCK_MONOTONIC)
	}
}
