//go:build linux

package install_test

import (
	"testing"

	"github.com/vettid/vettid-agent/internal/checker/busask"
	"github.com/vettid/vettid-agent/internal/install"
)

// install's polkit floor is a copy of the checker's (importing busask from
// install would be an import cycle, since busask's tests import install).
func TestPolkitFloorIsTheCheckers(t *testing.T) {
	if install.MinPolkit != busask.MinPolkit {
		t.Errorf("install's floor is %d, the checker's %d", install.MinPolkit, busask.MinPolkit)
	}
}
