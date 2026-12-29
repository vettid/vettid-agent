//go:build linux && !runtest

package runhelper

import (
	"log/slog"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// startExternal is the polkit and logind half of the administrator check:
// a request to the checker oneshot, per call (AGENT-LINUX-CHECKER §3).
func startExternal(name string, memberUID uint32, log *slog.Logger) admincheck.External {
	return productionExternal(newCheckerClient(name, memberUID, log).External, memberUID, loggedScan(scanGroups(name), log))
}
