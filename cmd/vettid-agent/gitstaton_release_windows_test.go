//go:build windows && !runtest

package main

import "testing"

// TestGitStatEntriesFollowTheSwitch: in a release build the runners'
// stat entries are given only with git transfers switched on, and both
// are off. Switching transfers on changes this test with the switch.
func TestGitStatEntriesFollowTheSwitch(t *testing.T) {
	if gitStatEntries != gitTransfersOn {
		t.Fatalf("gitStatEntries %v, gitTransfersOn %v", gitStatEntries, gitTransfersOn)
	}
	if gitStatEntries {
		t.Fatal("the stat entries are on in a release build")
	}
}
