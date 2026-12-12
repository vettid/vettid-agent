//go:build windows && runtest

package runslots

import "github.com/vettid/vettid-agent/internal/runstart"

// The run slots' test seam, built only with the runtest tag, which no
// release build uses (scripts/check-release-binaries refuses a tagged
// binary).

// SetJobProcesses makes Live read each run's job through f instead of
// runstart.Run.JobProcesses, until the returned restore is called. It is
// for the tests of the service's live query, which have no real run.
func SetJobProcesses(f func(*runstart.Run) ([]runstart.JobProcess, error)) (restore func()) {
	orig := jobProcessesOf
	jobProcessesOf = f
	return func() { jobProcessesOf = orig }
}
