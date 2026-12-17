//go:build linux && !runtest

package runhelper

import "github.com/vettid/vettid-agent/internal/admincheck"

// startExternal is the polkit and logind half of the administrator check:
// the policy checker's result, which a later part reads from its root-only
// file (AGENT-LINUX-RUNTIME §11.4). None yet: every check then ends "not
// checked: external:polkit", so no run is made until that part lands
// (fail closed).
func startExternal() admincheck.External { return nil }
