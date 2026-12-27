//go:build windows

package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// status names each member-check service there, and says what removes
// it; none says nothing; a list that can't be read is an error.
func TestStatusMemberCheckLeft(t *testing.T) {
	old := memberCheckServicesLeft
	t.Cleanup(func() { memberCheckServicesLeft = old })
	for _, c := range []struct {
		left           []string
		err            error
		code           int
		stdout, stderr string
	}{
		{nil, nil, 0, "", ""},
		{[]string{"vettid-agent-member-check-0123456789abcdef"}, nil, 1,
			"Install's member-check service vettid-agent-member-check-0123456789abcdef is there: an install is running, or one stopped part way. If none is running, the next install or an uninstall removes it.\n", ""},
		{nil, errors.New("access denied"), 1, "", "vettid-agent status: whether a member-check service of install's (vettid-agent-member-check-...) is there could not be read: access denied\n"},
	} {
		memberCheckServicesLeft = func() ([]string, error) { return c.left, c.err }
		var out, errOut bytes.Buffer
		if code := statusMemberCheckLeft(&out, &errOut); code != c.code || out.String() != c.stdout || errOut.String() != c.stderr {
			t.Errorf("%v %v: %d, %q, %q", c.left, c.err, code, out.String(), errOut.String())
		}
	}
}

// member-check does nothing unless the service manager started it, and
// refuses a missing or bad SID and any other argument.
func TestMemberCheckNotAService(t *testing.T) {
	for _, args := range [][]string{
		{"--sid", "S-1-5-21-1-2-3-1001"},
		{},
		{"--sid", "x"},
		{"--sid", "S-1-5-21-1-2-3-1001", "more"},
	} {
		var out, errOut bytes.Buffer
		if code := runMemberCheck(args, &out, &errOut); code != 2 || out.Len() != 0 {
			t.Errorf("%q: %d, %q", args, code, out.String())
		}
	}
	var errOut bytes.Buffer
	runMemberCheck([]string{"--sid", "S-1-5-21-1-2-3-1001"}, nil, &errOut)
	if !strings.Contains(errOut.String(), "install starts this as a service; it does nothing on its own") {
		t.Errorf("not a service: %q", errOut.String())
	}
}
