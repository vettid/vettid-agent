//go:build linux

package busask

import "time"

// The bounds (chosen; not in the spec). The hop as a whole, from the
// request to the manager to a valid pid, takes at most HopBound; the hop
// gives the member's manager WaitStartBound to run the waiting unit. Each
// unit has a limit of its own, UnitRunMax, so that neither outlives the
// pass whatever happens to the checker or the hop: past the whole pass
// (20 s) and the waiting program's own WaitBound.
const (
	HopBound       = 10 * time.Second
	WaitStartBound = 5 * time.Second
	UnitRunMax     = 30 * time.Second
	// stopBound is how long ending the units may take, and goneBound how long
	// the checker waits to see them gone.
	stopBound = 3 * time.Second
	goneBound = 2 * time.Second
	// hopTasksMax and hopMemoryMax limit the hop unit: one Go program with
	// a few threads.
	hopTasksMax  = 64
	hopMemoryMax = 256 << 20
	// procsPoll is how often the waiting unit's cgroup.procs is read, and
	// hopLook how often the hop unit is looked at between reads (chosen; not
	// in the spec).
	procsPoll = 10 * time.Millisecond
	hopLook   = 100 * time.Millisecond
)

// hopPrefix and waitPrefix begin the names of the two units; the rest is 128
// random bits, hex.
const (
	hopPrefix  = "vettid-checker-hop-"
	waitPrefix = "vettid-checker-wait-"
)

// maxPid is the kernel's largest pid_max (2^22).
const maxPid = 1 << 22
