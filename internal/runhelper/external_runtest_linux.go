//go:build linux && runtest

package runhelper

import (
	"context"
	"log/slog"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// startExternal in a test build (-tags runtest): a policy checker's
// result that finds nothing, so the root tests can run the helper in its
// real unit while the polkit half is not built. A release is never built
// with this tag.
//
// The helper's own scan of the groups the member holds is the real one in
// this build too (it needs nothing the stand-in lacks); the stand-in has no
// user manager to name, so no "(sd-pam)" is exempt.
func startExternal(name string, memberUID uint32, log *slog.Logger) admincheck.External {
	return withGroupScan(func(context.Context) admincheck.ExternalResult {
		return admincheck.ExternalResult{Reported: []string{"external:runtest_standin"}}
	}, memberUID, loggedScan(scanGroups(name), log))
}
