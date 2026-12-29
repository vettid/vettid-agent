package checker

import (
	"path"
	"sort"
	"strings"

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

// PolicyLinkTargets are the paths the policy check's path unit watches for
// the linked entries among the recorded files of a pairing's policy part
// (AGENT-LINUX-RUNTIME §2, "The policy check": the resolved targets of linked
// `.policy` files): every link of the chain the pass followed is recorded as
// its own entry with its target text, a relative one meaning the folder of the
// link. Sorted, one of each, absolute and clean; anything else is left out.
func PolicyLinkTargets(files ...[]FileDigest) []string {
	set := map[string]bool{}
	for _, fs := range files {
		for _, f := range fs {
			if f.Link == "" || !plainText(f.Link) {
				continue
			}
			t := f.Link
			if !strings.HasPrefix(t, "/") {
				t = path.Join(path.Dir(f.Path), t)
			}
			t = path.Clean(t)
			if path.IsAbs(t) && plainText(t) {
				set[t] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
