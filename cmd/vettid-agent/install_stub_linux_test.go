//go:build linux && !linuxinstall

package main

import (
	"bytes"
	"testing"
)

// The released program answers as it always did, on every argument: the
// checks of the installer are built only with the tag linuxinstall.
func TestInstallStubInReleasedBuild(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--name", "work", "--member", "alice", "--yes"},
		{"--upgrade", "--name", "work"},
		{"--bogus"},
	} {
		var out, errOut bytes.Buffer
		if code := runInstall(args, &out, &errOut); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
		if out.Len() != 0 || errOut.String() != "vettid-agent install: not yet available on this system\n" {
			t.Errorf("%v: stdout %q stderr %q", args, out.String(), errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := runUninstall(nil, &out, &errOut); code != 2 || errOut.String() != "vettid-agent uninstall: not yet available on this system\n" {
		t.Errorf("uninstall: %d %q", code, errOut.String())
	}
}
