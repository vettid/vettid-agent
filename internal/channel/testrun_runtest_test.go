//go:build runtest

package channel

import "testing"

// In a runtest build the test operation is an elevated administrator's
// only: the member, an administrator not elevated and anyone else are
// refused it.
func TestTestRunAdmit(t *testing.T) {
	if !OpTestRun.valid() {
		t.Fatal("testrun is not an operation in a runtest build")
	}
	for _, c := range []struct {
		name string
		id   Identity
		ok   bool
	}{
		{"the member", Identity{Member: true}, false},
		{"the member, an administrator", Identity{Member: true, HoldsAdmins: true}, false},
		{"an administrator not elevated", Identity{HoldsAdmins: true}, false},
		{"an elevated administrator", Identity{ElevatedAdmin: true, HoldsAdmins: true}, true},
		{"nobody", Identity{}, false},
	} {
		if err := Admit(OpTestRun, c.id); (err == nil) != c.ok {
			t.Errorf("%s: %v, admitted want %v", c.name, err, c.ok)
		}
	}
}
