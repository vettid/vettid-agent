//go:build linux && !runtest

package runhelper

import (
	"log/slog"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// checkerExternalFor and groupScanFor are the two inputs of startExternal
// that a test replaces: the request to the checker oneshot and the helper's
// own scan.
var (
	checkerExternalFor = func(name string, memberUID uint32, log *slog.Logger) admincheck.External {
		return newCheckerClient(name, memberUID, log).External
	}
	groupScanFor = scanGroups
)

// startExternal is the polkit and logind half of the administrator check:
// a request to the checker oneshot, per call (AGENT-LINUX-CHECKER §3), with
// the helper's own scan and its own hold (productionExternal).
func startExternal(name string, memberUID uint32, log *slog.Logger) admincheck.External {
	return productionExternal(checkerExternalFor(name, memberUID, log), memberUID, loggedScan(groupScanFor(name), log), partCompareFor(name, memberUID))
}
