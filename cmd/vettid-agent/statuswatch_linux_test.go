//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/install"
)

// The elevated status names each watch unit that is not active, and says
// nothing where the policy check is not installed or the account is not root's.
func TestStatusPolicyWatch(t *testing.T) {
	root := t.TempDir()
	oldHost, oldElev := statusWatchHost, statusWatchElevated
	t.Cleanup(func() { statusWatchHost, statusWatchElevated = oldHost, oldElev })
	var down string
	statusWatchHost = install.Host{Root: root, Run: func(name string, args ...string) error {
		if args[len(args)-1] == down {
			return errors.New("inactive")
		}
		return nil
	}}
	statusWatchElevated = func() bool { return true }
	units, err := install.PolicyCheckWatchUnits()
	if err != nil {
		t.Fatal(err)
	}
	down = units[2]

	var out, errOut bytes.Buffer
	if c := statusPolicyWatch(&out, &errOut); c != 0 || out.Len() != 0 {
		t.Errorf("not installed: %d %q", c, out.String())
	}
	tmpl := filepath.Join(root, install.UnitDir, install.PolicyCheckWatchTemplate)
	if err := os.MkdirAll(filepath.Dir(tmpl), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpl, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if c := statusPolicyWatch(&out, &errOut); c != 1 || strings.Count(out.String(), "is not active") != 1 || !strings.Contains(out.String(), units[2]) {
		t.Errorf("one unit down: %d %q", c, out.String())
	}
	down = ""
	out.Reset()
	if c := statusPolicyWatch(&out, &errOut); c != 0 || out.Len() != 0 {
		t.Errorf("all active: %d %q", c, out.String())
	}
	down = units[0]
	statusWatchElevated = func() bool { return false }
	if c := statusPolicyWatch(&out, &errOut); c != 0 || out.Len() != 0 {
		t.Errorf("not root: %d %q", c, out.String())
	}
}

// The recovery text names each unit in single quotes, so a shell hands the
// name on as it is: 23 of the 39 watches have a backslash in their names
// (`\x2d`), which a shell without quotes drops, and `start` would then start
// another path's watch. The text is checked exactly for each one, and a shell
// is asked what the quoted name is.
func TestStatusPolicyWatchRecoveryQuotesEveryName(t *testing.T) {
	units, err := install.PolicyCheckWatchUnits()
	if err != nil {
		t.Fatal(err)
	}
	escaped := 0
	for _, u := range units {
		if strings.Contains(u, `\`) {
			escaped++
		}
		out, err := exec.Command("/bin/sh", "-c", "printf %s "+shellQuote(u)).Output()
		if err != nil || string(out) != u {
			t.Errorf("%q through a shell: %q %v", u, out, err)
		}
	}
	if escaped != 23 {
		t.Errorf("%d names with a backslash", escaped)
	}

	root := t.TempDir()
	oldHost, oldElev := statusWatchHost, statusWatchElevated
	t.Cleanup(func() { statusWatchHost, statusWatchElevated = oldHost, oldElev })
	tmpl := filepath.Join(root, install.UnitDir, install.PolicyCheckWatchTemplate)
	if err := os.MkdirAll(filepath.Dir(tmpl), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmpl, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	statusWatchElevated = func() bool { return true }
	var inactive, disabled string
	statusWatchHost = install.Host{Root: root, Run: func(name string, args ...string) error {
		switch {
		case args[0] == "is-active" && args[len(args)-1] == inactive,
			args[0] == "is-enabled" && args[len(args)-1] == disabled:
			return errors.New("no")
		}
		return nil
	}}
	for _, u := range units {
		if !strings.Contains(u, `\`) {
			continue
		}
		inactive, disabled = u, ""
		var out, errOut bytes.Buffer
		c := statusPolicyWatch(&out, &errOut)
		want := "The policy check's watch " + u + " is not active; a change it watches may start no check. To start it again run `systemctl reset-failed '" + u + "'; systemctl start '" + u + "'` (the first fails for a unit that is not loaded, which is all right).\n" +
			"Changes made while a watch was down started no check. To check now run `systemctl start vettid-policycheck.service`.\n"
		if c != 1 || out.String() != want {
			t.Fatalf("%d\n%q\nwant\n%q", c, out.String(), want)
		}
	}
	// active and not enabled, said on its own
	inactive, disabled = "", units[1]
	var out, errOut bytes.Buffer
	c := statusPolicyWatch(&out, &errOut)
	want := "The policy check's watch " + units[1] + " is not enabled; it will not come up again at boot. To enable it run `systemctl enable '" + units[1] + "'`.\n"
	if c != 1 || out.String() != want {
		t.Errorf("%d %q", c, out.String())
	}
}

// A template that can't be looked at for another reason than its not being
// there is not "not installed": it is said, and the status does not succeed.
func TestStatusPolicyWatchTemplateLookupError(t *testing.T) {
	root := t.TempDir()
	oldHost, oldElev := statusWatchHost, statusWatchElevated
	t.Cleanup(func() { statusWatchHost, statusWatchElevated = oldHost, oldElev })
	statusWatchElevated = func() bool { return true }
	statusWatchHost = install.Host{Root: root, Run: func(string, ...string) error { return errors.New("inactive") }}
	// a file where the unit folder should be: Lstat of the template is ENOTDIR
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/systemd"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	c := statusPolicyWatch(&out, &errOut)
	if c != 1 || !strings.Contains(errOut.String(), "could not be looked at") || !strings.Contains(out.String(), "is not active") {
		t.Errorf("%d %q %q", c, out.String(), errOut.String())
	}
}
