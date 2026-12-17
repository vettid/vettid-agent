//go:build linux

package main

import (
	"io"
	"os"
	"testing"
)

// The elevated key steps run for root only; from any other account the
// hooks do nothing and the service refuses the request, with the text for
// it (the sudo wrapper and the administrator checks come later).
func TestKeyStepsAreForRootOnly(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("run as root: the root tests cover the steps")
	}
	if runningAsRoot() {
		t.Fatal("runningAsRoot is true for a user who is not root")
	}
	if ran, rc := pairKeyStep("work", true, io.Discard); ran || rc != 0 {
		t.Errorf("pair's key step ran: %v %d", ran, rc)
	}
	if ran, rc := forgetKeyStep("work", io.Discard, io.Discard); ran || rc != 0 {
		t.Errorf("forget's key step ran: %v %d", ran, rc)
	}
}
