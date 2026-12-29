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
