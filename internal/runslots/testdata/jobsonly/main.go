//go:build windows

// jobsonly calls runslots.SetJobProcesses: it builds only with the
// runtest tag (runslots' TestSeamsOnlyWithTag).
package main

import "github.com/vettid/vettid-agent/internal/runslots"

func main() {
	runslots.SetJobProcesses(nil)()
}
