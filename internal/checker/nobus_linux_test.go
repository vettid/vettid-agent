//go:build linux

package checker

import (
	"os/exec"
	"strings"
	"testing"
)

// The checker package (which the run helper imports) never uses the bus (AGENT-LINUX-RUNTIME §11.4): the bus
// library must not be among the packages it links. Skipped only where the go
// tool is not at hand (a cross-built test binary run on a machine without
// it); the package list is the same on every machine.
func TestHelperDoesNotLinkTheBusLibrary(t *testing.T) {
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool here")
	}
	out, err := exec.Command(goTool, "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	for _, p := range strings.Fields(string(out)) {
		if strings.HasPrefix(p, "github.com/godbus/") {
			t.Errorf("the helper links %s", p)
		}
	}
}
