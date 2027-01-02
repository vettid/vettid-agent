//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// quietMemberCheck makes status's member-check part say nothing, as for
// an elevated caller with none there, so that a test of another part of
// status sees only that part, elevated or not.
func quietMemberCheck(t *testing.T) {
	old, oldElevated := memberCheckServicesLeft, statusElevated
	memberCheckServicesLeft = func() ([]string, error) { return nil, nil }
	statusElevated = func() bool { return true }
	t.Cleanup(func() { memberCheckServicesLeft, statusElevated = old, oldElevated })
}

// status names each member-check service there, and says what removes
// it; none says nothing; a list that can't be read is an error. Not
// elevated, none found and access denied say it wasn't checked: such a
// caller can't see the service.
func TestStatusMemberCheckLeft(t *testing.T) {
	old, oldElevated := memberCheckServicesLeft, statusElevated
	t.Cleanup(func() { memberCheckServicesLeft, statusElevated = old, oldElevated })
	denied := fmt.Errorf("listing the services: %w", windows.ERROR_ACCESS_DENIED)
	notChecked := "Not checked: whether install's member-check service (vettid-agent-member-check-...) is there. Only an administrator can see it: run `vettid-agent status --name <n>` as an administrator.\n"
	for _, c := range []struct {
		left           []string
		err            error
		elevated       bool
		code           int
		stdout, stderr string
	}{
		{nil, nil, true, 0, "", ""},
		{nil, nil, false, 0, notChecked, ""},
		{[]string{"vettid-agent-member-check-0123456789abcdef"}, nil, true, 1,
			"Install's member-check service vettid-agent-member-check-0123456789abcdef is there: an install is running, or one stopped part way. If none is running, the next install or an uninstall removes it.\n", ""},
		{[]string{"vettid-agent-member-check-0123456789abcdef"}, nil, false, 1,
			"Install's member-check service vettid-agent-member-check-0123456789abcdef is there: an install is running, or one stopped part way. If none is running, the next install or an uninstall removes it.\n", ""},
		{nil, errors.New("access denied"), false, 1, "", "vettid-agent status: whether a member-check service of install's (vettid-agent-member-check-...) is there could not be read: access denied\n"},
		{nil, denied, false, 0, notChecked, ""},
		{nil, denied, true, 1, "", "vettid-agent status: whether a member-check service of install's (vettid-agent-member-check-...) is there could not be read: " + denied.Error() + "\n"},
		{nil, fmt.Errorf("the service manager: %w", windows.ERROR_INVALID_PARAMETER), false, 1, "", "vettid-agent status: whether a member-check service of install's (vettid-agent-member-check-...) is there could not be read: the service manager: " + windows.ERROR_INVALID_PARAMETER.Error() + "\n"},
	} {
		memberCheckServicesLeft = func() ([]string, error) { return c.left, c.err }
		statusElevated = func() bool { return c.elevated }
		var out, errOut bytes.Buffer
		if code := statusMemberCheckLeft(&out, &errOut); code != c.code || out.String() != c.stdout || errOut.String() != c.stderr {
			t.Errorf("%v %v elevated %v: %d, %q, %q", c.left, c.err, c.elevated, code, out.String(), errOut.String())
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
