//go:build linux

package main

import (
	"bytes"
	"testing"
)

// The subcommand takes no arguments: systemd starts it with none.
func TestPolicyCheckTakesNoArguments(t *testing.T) {
	var out, errb bytes.Buffer
	if got := run([]string{"policycheck", "x"}, &out, &errb); got != 2 || errb.Len() == 0 {
		t.Errorf("exit %d, %q", got, errb.String())
	}
	var found bool
	for _, c := range commands {
		found = found || c.name == "policycheck" && c.run != nil
	}
	if !found {
		t.Error("policycheck is not a command")
	}
}
