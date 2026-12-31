package main

import (
	"strings"
	"testing"
)

// The build the policy part records: version and commit, "/devstack" for a
// build that is never a release; empty (so the part is not clear) for a
// build that can be two programs under one name (an unknown commit, a
// modified tree) and for text the format would not take.
func TestBuildString(t *testing.T) {
	c40 := strings.Repeat("a", 40)
	for name, c := range map[string]struct {
		v    versionInfo
		want string
	}{
		"a release":          {versionInfo{Version: "v0.1.2", Commit: c40}, "v0.1.2/" + c40},
		"a stamped checkout": {versionInfo{Version: "(devel)", Commit: c40}, "(devel)/" + c40},
		"devstack":           {versionInfo{Version: "v1", Commit: "c", Devstack: true}, "v1/c/devstack"},
		"an unknown commit":  {versionInfo{Version: "(devel)", Commit: "unknown"}, ""},
		"no commit":          {versionInfo{Version: "v1"}, ""},
		"a modified tree":    {versionInfo{Version: "v1", Commit: c40, Modified: true}, ""},
		"a control":          {versionInfo{Version: "v1\n", Commit: "c"}, ""},
		"not ASCII":          {versionInfo{Version: "v1é", Commit: "c"}, ""},
		"too long":           {versionInfo{Version: strings.Repeat("v", 100), Commit: c40}, ""},
		"at the limit":       {versionInfo{Version: strings.Repeat("v", 126), Commit: "c"}, strings.Repeat("v", 126) + "/c"},
		"over by one":        {versionInfo{Version: strings.Repeat("v", 127), Commit: "c"}, ""},
	} {
		if got := buildString(c.v); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// a stamped release gives a build, as the stamp is read
	v, commit, ok := parseReleaseStamp("vettid-agent-release/v0.1.2/" + c40)
	if !ok || buildString(versionInfo{Version: v, Commit: commit}) != "v0.1.2/"+c40 {
		t.Error("a stamped release has no build")
	}
}
