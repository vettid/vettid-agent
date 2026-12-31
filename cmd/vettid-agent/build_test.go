package main

import (
	"strings"
	"testing"
)

// The build the policy part records: version and commit, with the marks of a
// tree that is not a release; empty (so the part is not clear) for one the
// format would not take.
func TestBuildString(t *testing.T) {
	for name, c := range map[string]struct {
		v    versionInfo
		want string
	}{
		"a release":     {versionInfo{Version: "v0.1.2", Commit: strings.Repeat("a", 40)}, "v0.1.2/" + strings.Repeat("a", 40)},
		"a checkout":    {versionInfo{Version: "(devel)", Commit: "unknown"}, "(devel)/unknown"},
		"modified":      {versionInfo{Version: "v1", Commit: "c", Modified: true}, "v1/c/modified"},
		"devstack":      {versionInfo{Version: "v1", Commit: "c", Modified: true, Devstack: true}, "v1/c/modified/devstack"},
		"a control":     {versionInfo{Version: "v1\n", Commit: "c"}, ""},
		"not ASCII":     {versionInfo{Version: "v1é", Commit: "c"}, ""},
		"too long":      {versionInfo{Version: strings.Repeat("v", 100), Commit: strings.Repeat("c", 40)}, ""},
		"at the limit":  {versionInfo{Version: strings.Repeat("v", 126), Commit: "c"}, strings.Repeat("v", 126) + "/c"},
		"over by a one": {versionInfo{Version: strings.Repeat("v", 127), Commit: "c"}, ""},
	} {
		if got := buildString(c.v); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if buildString(readVersion()) == "" {
		t.Error("this binary's own build is not one the policy part takes")
	}
}
