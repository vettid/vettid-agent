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
	// killGrace is how long the checker lets the waiting process end by the
	// hop's own stop before it kills it by the pidfd.
	killGrace = 500 * time.Millisecond
	// replyPoll is how often the reply is read between looks at the hop
	// unit.
	replyPoll = 100 * time.Millisecond
)

// hopPrefix and waitPrefix begin the names of the two units; the rest is 128
// random bits, hex.
const (
	hopPrefix  = "vettid-checker-hop-"
	waitPrefix = "vettid-checker-wait-"
)
