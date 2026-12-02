//go:build !windows && !linux

package pairing

// freeMemory cannot tell on this platform (macOS has no plain count of
// memory free for a process): the derivation runs, and the check is
// skipped, as AGENT-PLAN §4.3 allows ("as far as the platform allows").
func freeMemory() (uint64, bool) { return 0, false }
