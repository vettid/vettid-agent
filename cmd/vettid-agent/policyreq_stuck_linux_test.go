//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/checker"
	"github.com/vettid/vettid-agent/internal/install"
)

// stuckEnv is a pass that finds no pairing, a policy-check folder in a
// temporary folder, and the pass's wait recorded, not made.
func stuckEnv(t *testing.T) (dir string, waits *[]time.Duration, env func() *checker.PassEnv) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"", "pc", "pc/tmp", "pc/req"} { // no quarantine/: an entry that can't be removed stays
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(filepath.Join(root, d), 0o700)
	}
	oldChain, oldSleep := policyChain, policyStuckSleep
	t.Cleanup(func() { policyChain, policyStuckSleep = oldChain, oldSleep })
	policyChain = func() checker.Chain {
		return checker.Chain{Start: root, Rel: []string{"pc"}, Owner: uint32(os.Geteuid())}
	}
	oldWait, oldStep := policyStuckWait, policyStuckStep
	t.Cleanup(func() { policyStuckWait, policyStuckStep = oldWait, oldStep })
	policyStuckWait, policyStuckStep = 3*time.Second, time.Second
	waits = new([]time.Duration)
	policyStuckSleep = func(d time.Duration) { *waits = append(*waits, d) }
	missing := checker.Chain{Start: t.TempDir(), Rel: []string{"nothing-here"}}
	return filepath.Join(root, "pc"), waits, func() *checker.PassEnv {
		return &checker.PassEnv{
			State: &checker.PassState{Chain: missing}, Root: missing,
			PairingChain: func(string) checker.Chain { return missing },
			Boot:         func() (string, error) { return "", errors.New("no boot id") },
			BootNow:      func() (int64, error) { return 0, errors.New("no clock") },
			Round:        func(context.Context) *checker.PkgRound { return nil },
			Logf:         func(string, ...any) {},
		}
	}
}

// An entry that can be neither removed nor moved to quarantine makes the pass
// say so once, and wait before it ends, so that the path unit does not start
// it again at once; with nothing stuck it does not wait.
func TestPolicyCheckWaitsWhenItCannotEmptyTheFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	dir, waits, env := stuckEnv(t)
	bad := filepath.Join(dir, "req", strings.Repeat("7", 32))
	if err := os.MkdirAll(filepath.Join(bad, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bad, "sub"), 0o500); err != nil { // f can't be unlinked
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(bad, "sub"), 0o700) })
	var errb bytes.Buffer
	if got := policyCheckWith(nil, &errb, env); got != 0 {
		t.Errorf("exit %d", got)
	}
	if len(*waits) != 3 {
		t.Errorf("waits %v, want three steps of %v", *waits, policyStuckStep)
	}
	if n := strings.Count(errb.String(), "can be neither removed nor moved"); n != 1 || !strings.Contains(errb.String(), "req_stuck:"+strings.Repeat("7", 32)) {
		t.Errorf("log %q", errb.String())
	}
	// emptied: no wait
	_ = os.Chmod(filepath.Join(bad, "sub"), 0o700)
	*waits = nil
	if got := policyCheckWith(nil, &errb, env); got != 0 || len(*waits) != 0 {
		t.Errorf("exit %d, waits %v", got, *waits)
	}
}

// A request that comes while the pass waits ends the wait, so that the next
// pass, started at once, serves it.
func TestPolicyCheckWaitEndsWhenAnotherRequestComes(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	dir, waits, env := stuckEnv(t)
	bad := filepath.Join(dir, "req", strings.Repeat("7", 32))
	if err := os.MkdirAll(filepath.Join(bad, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bad, "sub"), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(bad, "sub"), 0o700) })
	policyStuckWait = time.Minute
	policyStuckSleep = func(d time.Duration) {
		*waits = append(*waits, d)
		if len(*waits) == 2 {
			id := strings.Repeat("9", 32)
			if err := os.WriteFile(filepath.Join(dir, "req", id), checker.RequestBody(id), 0o600); err != nil {
				t.Error(err)
			}
		}
	}
	var errb bytes.Buffer
	if got := policyCheckWith(nil, &errb, env); got != 0 || len(*waits) != 2 {
		t.Errorf("exit %d, waits %v", got, *waits)
	}
}

// The elevated status names an entry the pass could not empty, with the folder
// and the fix, and says nothing without it or from an account that is not
// root's.
func TestStatusPolicyReq(t *testing.T) {
	root := t.TempDir()
	oldHost, oldElev := statusWatchHost, statusWatchElevated
	t.Cleanup(func() { statusWatchHost, statusWatchElevated = oldHost, oldElev })
	statusWatchHost = install.Host{Root: root}
	statusWatchElevated = func() bool { return true }
	write := func(codes ...string) {
		t.Helper()
		pol := checker.NotCheckedPolicy("policycheck:deadline")
		pol.NotChecked = codes
		f := checker.AdminFile{V: 1, Made: 1, Policy: pol}
		for _, np := range f.Parts.Named() {
			*np.Part = checker.UnbuiltPart(np.Name, 1)
		}
		f.Result = f.Canon().Merge()
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		d := filepath.Join(root, "etc", "vettid-agent", "alpha")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, checker.AdminName), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if c := statusPolicyReq("alpha", &out); c != 0 || out.Len() != 0 {
		t.Errorf("no admin.json: %d %q", c, out.String())
	}
	write("pkg_locked")
	if c := statusPolicyReq("alpha", &out); c != 0 || out.Len() != 0 {
		t.Errorf("another reason: %d %q", c, out.String())
	}
	id := strings.Repeat("a", 32)
	write("req_stuck:"+id, "req_stuck:other")
	c := statusPolicyReq("alpha", &out)
	for _, want := range []string{
		fmt.Sprintf("the entry %s of /run/vettid-policycheck/req", id),
		"Remove it as root: `rm -rf '/run/vettid-policycheck/req/" + id + "'`",
		"an entry of /run/vettid-policycheck/req",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
	if c != 1 || strings.Count(out.String(), "\n") != 2 {
		t.Errorf("%d %q", c, out.String())
	}
	out.Reset()
	statusWatchElevated = func() bool { return false }
	if c := statusPolicyReq("alpha", &out); c != 0 || out.Len() != 0 {
		t.Errorf("not root: %d %q", c, out.String())
	}
}
