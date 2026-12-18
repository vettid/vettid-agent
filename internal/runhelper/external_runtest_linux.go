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
func startExternal(string, uint32, *slog.Logger) admincheck.External {
	return func(context.Context) admincheck.ExternalResult {
		return admincheck.ExternalResult{Reported: []string{"external:runtest_standin"}}
	}
}
