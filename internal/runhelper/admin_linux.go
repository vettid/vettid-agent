//go:build linux

package runhelper

import (
	"time"

	"github.com/vettid/vettid-agent/internal/channel"
)

// AdminResult is what the administrator check of the member says
// (AGENT-LINUX-RUNTIME §11.3): admin, clear or not_checked, with fixed
// reason codes.
type AdminResult struct {
	Result   string
	Reasons  []string
	Reported []string
}

// GroupCheck is the checker this part of the helper has (AGENT-LINUX-RUNTIME
// §11.5; the rest of §11 is not built yet): the member is an
// administrator if it holds a refusing group (§11.1's group list) or uid 0;
// a group database that can't be read is "not checked". It does NOT look
// at sudo, doas, polkit, PAM or the services the member can command, so
// `clear` from it means "no refusing group" only. It is the seam
// (AdminCheck in Config) the full checker plugs into.
func GroupCheck(memberUID uint32) AdminResult {
	admin, err := channel.MemberHoldsAdminGroup(memberUID)
	switch {
	case err != nil:
		return AdminResult{Result: AdminNotChecked, Reasons: []string{"groups_unread"}}
	case admin:
		return AdminResult{Result: AdminAdmin, Reasons: []string{"admin_group"}}
	}
	return AdminResult{Result: AdminClear}
}

// now is the clock, replaced by tests.
var now = time.Now
