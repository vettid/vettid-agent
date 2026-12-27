//go:build windows && !runtest

package main

import (
	"bytes"
	"strings"
	"testing"
)

// A release build has no --test-hold or --test-start-hold: refused as
// unknown flags.
func TestMemberCheckReleaseNoHold(t *testing.T) {
	for _, flag := range []string{"--test-hold", "--test-start-hold"} {
		var out, errOut bytes.Buffer
		code := runMemberCheck([]string{"--sid", "S-1-5-21-1-2-3-1001", flag, "1m"}, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "flag provided but not defined") {
			t.Errorf("%s: %d, %q", flag, code, errOut.String())
		}
	}
}
