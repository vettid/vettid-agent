//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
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
