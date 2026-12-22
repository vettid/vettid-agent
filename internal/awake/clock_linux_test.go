package awake

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestClockID: on Linux the clock read is CLOCK_BOOTTIME, which counts
// sleep (CLOCK_MONOTONIC does not; a machine that never sleeps cannot
// tell them apart by their readings).
func TestClockID(t *testing.T) {
	if clockID != unix.CLOCK_BOOTTIME {
		t.Errorf("clock %d, want CLOCK_BOOTTIME (%d)", clockID, unix.CLOCK_BOOTTIME)
	}
}
