package checker

import (
	"sort"

	"github.com/vettid/vettid-agent/internal/admincheck"
)

// HelperPrograms are the allowed helper programs of §11.4: each program on
// the `exec.path` allowlist, each allowed with an action's id, and the
// helpers allowed under a gate (the lists admincheck holds). Sorted.
func HelperPrograms() []string {
	set := map[string]bool{}
	for p := range admincheck.ExecPathAllow {
		set[p] = true
	}
	for _, p := range admincheck.ExecActionPaths() {
		set[p] = true
	}
	for p := range admincheck.ExecPathIf {
		set[p] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// AlternativesDir is the folder of Debian's update-alternatives links. A link
// in a polkit folder may lead through one link there (see judgeLinks), and the
// policy check's path unit watches the folder where it is present.
const AlternativesDir = "/etc/alternatives"

// PolicyWatchUnit is the file of the template of the policy check's watches,
// and AlternativesWatchLink the link that enables its instance for
// AlternativesDir (install's UnitDir, PolicyCheckWatchTemplate and
// PolicyCheckWatchUnit; a test keeps them equal). The package check reads them
// to know that the folder is watched.
const (
	PolicyWatchUnit       = "/etc/systemd/system/vettid-policycheck-watch@.path"
	AlternativesWatchLink = "/etc/systemd/system/paths.target.wants/vettid-policycheck-watch@etc-alternatives.path"
)
