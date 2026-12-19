//go:build linux && !runtest

package runhelper

import "testing"

// In the production build an absent varlink.json is always "not checked":
// there is no look at the unit, and no seam that turns it off
// (AGENT-LINUX-CHECKER §8).
func TestProductionAbsentVarlinkIsNotChecked(t *testing.T) {
	if !absentVarlinkIsMissing {
		t.Fatal("the production default lets runs through when varlink.json is absent")
	}
	const name = "vtnofile"
	if _, st := ReadVarlinkFile(name); st != VarlinkAbsent {
		t.Skip("this computer has a file for the test pairing")
	}
	if _, st := readVarlinkState(name); st != VarlinkMissing {
		t.Errorf("no file: state %v, want VarlinkMissing", st)
	}
}
