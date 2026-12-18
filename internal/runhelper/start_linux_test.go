//go:build linux

package runhelper

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"testing"

	"github.com/vettid/vettid-agent/internal/channel"
)

// A kernel older than 5.14 (or one whose release can't be read) is refused
// by the start itself, with the kernel's exit code and a word for the
// connector, before the accounts or anything else is looked at.
func TestStartRefusesAnOldKernel(t *testing.T) {
	old := kernelRelease
	t.Cleanup(func() { kernelRelease = old })
	for _, rel := range []string{"5.10.0", "4.19", "", "junk"} {
		kernelRelease = func() string { return rel }
		l := listenUnix(t)
		h, _, code, err := startWith("t", l, channel.ServiceConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		var nr *NotReady
		if h != nil || code != ExitKernel || !errors.As(err, &nr) || nr.Code != CodeHelperNotReady {
			t.Errorf("%q: %v %d %v", rel, h, code, err)
		}
	}
}

// The cgroup of a helper on a kernel with no cgroup.kill is refused when
// the cgroups are opened.
func TestOpenCgroupsRefusesNoCgroupKill(t *testing.T) {
	b, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Skip(err)
	}
	var rel string
	for _, l := range splitLines(string(b)) {
		if len(l) > 3 && l[:3] == "0::" {
			rel = l[3:]
		}
	}
	if rel == "" {
		t.Skip("no unified hierarchy")
	}
	root := t.TempDir()
	base := root + rel
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCgroups(root); err == nil {
		t.Fatal("a cgroup with no cgroup.kill was opened")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("not the missing cgroup.kill: %v", err)
	}
}

func splitLines(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == '\n' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	return append(out, cur)
}

// The helper's view of its unit: the link-resolved forms of what it hides,
// and the member's home; a member that can't be looked up hides everything.
func TestUnitSystem(t *testing.T) {
	sy := unitSystem(uint32(os.Getuid()))
	if sy.AllHidden {
		t.Error("the current user is not in the user database")
	}
	if sy := unitSystem(4000000123); !sy.AllHidden {
		t.Error("an unknown member's home left readable on a guess")
	}
}

// The member's home is hidden by its name and by its link-resolved form.
func TestHomeHiddenIncludesTheResolvedForm(t *testing.T) {
	eval := func(p string) (string, error) {
		switch p {
		case "/home/m":
			return "/var/home/m", nil
		case "/home/plain":
			return "/home/plain", nil
		}
		return "", os.ErrNotExist
	}
	for in, want := range map[string][]string{
		"/home/m":     {"/home/m", "/var/home/m"},
		"/home/plain": {"/home/plain"},
		"/home/gone":  {"/home/gone"},
		"":            nil,
	} {
		if got := homeHidden(in, eval); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}
