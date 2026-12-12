//go:build windows

// pendingonly calls runstart.PendingError: it builds only with the
// runtest tag (runslots' TestSeamsOnlyWithTag).
package main

import (
	"errors"

	"github.com/vettid/vettid-agent/internal/runstart"
)

func main() {
	runstart.PendingError(runstart.StepLauncherResume, errors.New("x"), nil)
}
