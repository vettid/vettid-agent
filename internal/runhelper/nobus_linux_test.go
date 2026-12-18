//go:build linux

package runhelper

import (
	"runtime/debug"
	"testing"
)

// The run helper never uses the bus (AGENT-LINUX-RUNTIME §11.4): the bus
// library must not be linked into it. A test binary lists the modules its
// package and its tests link, so a godbus import anywhere under the helper
// shows here. (internal/checker's own test has the same check, since the
// helper imports that package.)
func TestHelperDoesNotLinkTheBusLibrary(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok || len(info.Deps) == 0 {
		t.Skip("no build information in this binary")
	}
	sys := false
	for _, d := range info.Deps {
		if d.Path == "github.com/godbus/dbus/v5" {
			t.Errorf("the helper's dependencies include %s", d.Path)
		}
		sys = sys || d.Path == "golang.org/x/sys"
	}
	if !sys {
		t.Skip("the build information does not list the helper's modules")
	}
}
