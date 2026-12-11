//go:build windows

// pendingonly calls runstart.PendingError outside a test binary, where
// it must panic (TestPendingErrorTestsOnly).
package main

import (
	"errors"

	"github.com/vettid/vettid-agent/internal/runstart"
)

func main() {
	runstart.PendingError(runstart.StepLauncherResume, errors.New("x"), nil)
}
