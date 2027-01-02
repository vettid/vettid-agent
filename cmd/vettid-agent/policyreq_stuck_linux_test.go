//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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
	oldChain, oldSleep, oldNow := policyChain, policyStuckSleep, policyStuckNow
	t.Cleanup(func() { policyChain, policyStuckSleep, policyStuckNow = oldChain, oldSleep, oldNow })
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
			Base: func(*checker.Pairing) func(context.Context) checker.AdminPolicy {
				return func(context.Context) checker.AdminPolicy { return checker.AdminPolicy{} }
			},
			Round: func(context.Context) *checker.PkgRound { return nil },
			Logf:  func(string, ...any) {},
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
	var pe *checker.PassEnv
	if got := policyCheckWith(nil, &errb, func() *checker.PassEnv { pe = env(); return pe }); got != 0 {
		t.Errorf("exit %d", got)
	}
	// the codes are in the pass's own base, which makes each pairing's part
	want := []string{"req_stuck:" + strings.Repeat("7", 32)}
	if got := pe.Base(&checker.Pairing{Name: "alpha"})(context.Background()).NotChecked; !slices.Equal(got, want) {
		t.Errorf("the pass's base: %v, want %v", got, want)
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
	if got := policyCheckWith(nil, &errb, func() *checker.PassEnv { pe = env(); return pe }); got != 0 || len(*waits) != 0 {
		t.Errorf("exit %d, waits %v", got, *waits)
	}
	if got := pe.Base(&checker.Pairing{Name: "alpha"})(context.Background()).NotChecked; len(got) != 0 {
		t.Errorf("the pass's base with nothing stuck: %v", got)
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

// stuckEntry puts into req/ an entry that a non-root pass can neither remove
// nor move (a folder with a file in a folder it can't write), and returns a
// function that lets it go and removes it.
func stuckEntry(t *testing.T, dir string) (name string, release func()) {
	t.Helper()
	name = strings.Repeat("7", 32)
	bad := filepath.Join(dir, "req", name)
	if err := os.MkdirAll(filepath.Join(bad, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bad, "sub"), 0o500); err != nil {
		t.Fatal(err)
	}
	release = func() {
		_ = os.Chmod(filepath.Join(bad, "sub"), 0o700)
		_ = os.RemoveAll(bad)
	}
	t.Cleanup(release)
	return name, release
}

// onlyRequest is the one request in req/, which the pass's reader takes.
func onlyRequest(t *testing.T, dir string) {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(dir, "req"))
	if err != nil || len(es) != 1 {
		t.Fatalf("req/: %v %v", es, err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "req", es[0].Name()))
	if err != nil || !checker.RequestOK(es[0].Name(), b) {
		t.Errorf("not a request: %q %v", b, err)
	}
}

// When the stuck entry is removed during the wait, nothing would start the
// next pass (req/ is empty, and admin.json keeps the req_stuck code), so the
// pass writes a request and ends at once.
func TestPolicyCheckWaitWritesARequestWhenTheEntryIsGone(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	dir, waits, env := stuckEnv(t)
	_, release := stuckEntry(t, dir)
	policyStuckWait = time.Minute
	policyStuckSleep = func(d time.Duration) {
		*waits = append(*waits, d)
		if len(*waits) == 2 {
			release()
		}
	}
	var errb bytes.Buffer
	if got := policyCheckWith(nil, &errb, env); got != 0 || len(*waits) != 2 {
		t.Errorf("exit %d, waits %v", got, *waits)
	}
	onlyRequest(t, dir)
}

// The wait looks before its first step: an entry that is gone by then, or a
// request that came by then, ends it with no sleep at all.
func TestPolicyCheckWaitLooksBeforeItsFirstStep(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	for _, c := range []string{"the entry is gone", "another request came"} {
		t.Run(c, func(t *testing.T) {
			dir, waits, env := stuckEnv(t)
			_, release := stuckEntry(t, dir)
			policyStuckWait = time.Minute
			// the pass's own work, between the emptying and the wait
			inner := env
			env = func() *checker.PassEnv {
				e := inner()
				e.Boot = func() (string, error) {
					if c == "the entry is gone" {
						release()
					} else {
						id := strings.Repeat("9", 32)
						_ = os.WriteFile(filepath.Join(dir, "req", id), checker.RequestBody(id), 0o600)
					}
					return "", errors.New("no boot id")
				}
				return e
			}
			var errb bytes.Buffer
			if got := policyCheckWith(nil, &errb, env); got != 0 || len(*waits) != 0 {
				t.Errorf("exit %d, waits %v", got, *waits)
			}
			if c == "the entry is gone" {
				onlyRequest(t, dir)
			}
		})
	}
}

// The wait ends at the pass's start plus the service's TimeoutStartSec less
// the margin, whichever comes first: a pass that lasted 660 seconds (the most
// it may) leaves only 30 seconds of a wait, and a wait that would run on is
// cut at the same time.
func TestPolicyCheckWaitEndsBeforeTheServiceLimit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	if !strings.Contains(install.PolicyCheckServiceText(), fmt.Sprintf("TimeoutStartSec=%d\n", int(policyServiceLimit/time.Second))) {
		t.Fatal("the service's TimeoutStartSec is not the limit the wait keeps to")
	}
	t0 := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		passTook time.Duration // before the wait
		wait     time.Duration
		want     time.Duration // the wait made
	}{
		{"a pass that took 660 seconds", 660 * time.Second, time.Hour, 30 * time.Second},
		{"a quick pass and a long wait", 0, time.Hour, 690 * time.Second},
		{"the wait of the product", 5 * time.Second, time.Minute, time.Minute},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, waits, env := stuckEnv(t)
			stuckEntry(t, dir)
			now := t0
			policyStuckNow = func() time.Time { return now }
			policyStuckWait, policyStuckStep = c.wait, 10*time.Second
			policyStuckSleep = func(d time.Duration) { *waits = append(*waits, d); now = now.Add(d) }
			inner := env
			env = func() *checker.PassEnv {
				e := inner()
				e.Boot = func() (string, error) { now = now.Add(c.passTook); return "", errors.New("no boot id") }
				return e
			}
			var errb bytes.Buffer
			if got := policyCheckWith(nil, &errb, env); got != 0 {
				t.Errorf("exit %d", got)
			}
			var total time.Duration
			for _, w := range *waits {
				total += w
			}
			if total != c.want {
				t.Errorf("waited %v, want %v (%v)", total, c.want, *waits)
			}
			if end := now.Sub(t0); end > 690*time.Second+10*time.Second {
				t.Errorf("the pass and its wait last %v", end)
			}
		})
	}
}

// The elevated status names an entry the pass could not empty, with the folder
// and the fix, and says nothing without it or from an account that is not
// root's.
func TestStatusPolicyReq(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil { // the walk starts here
		t.Fatal(err)
	}
	oldHost, oldElev, oldOwner := statusWatchHost, statusWatchElevated, statusReqOwner
	t.Cleanup(func() { statusWatchHost, statusWatchElevated, statusReqOwner = oldHost, oldElev, oldOwner })
	statusWatchHost = install.Host{Root: root}
	statusReqOwner = uint32(os.Geteuid())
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
	entry := filepath.Join(root, install.PolicyCheckDir, "req", id)
	if err := os.MkdirAll(filepath.Dir(entry), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, checker.RequestBody(id), 0o600); err != nil {
		t.Fatal(err)
	}
	write("req_stuck:"+id, "req_stuck:other")
	c := statusPolicyReq("alpha", &out)
	for _, want := range []string{
		fmt.Sprintf("the entry %s of /run/vettid-policycheck/req", id),
		"Remove it as root: `rm -rf '/run/vettid-policycheck/req/" + id + "'`",
		"if that is refused, run `chattr -R -i -a '/run/vettid-policycheck/req/" + id + "'` first.",
		"If removal is still refused, look at `lsattr -d '/run/vettid-policycheck/req'` and at the mounts with `findmnt -T '/run/vettid-policycheck/req/" + id + "'`.",
		"an entry of /run/vettid-policycheck/req, or move it to /run/vettid-policycheck/quarantine",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
	if c != 1 || strings.Count(out.String(), "\n") != 2 {
		t.Errorf("%d %q", c, out.String())
	}
	// a code with a name that is not an id (no pass writes one) names no
	// file: the text for "other", and no path that ends in ".." or a
	// lowercased name
	for _, name := range []string{"...so", "..", "abc.so"} {
		out.Reset()
		write("req_stuck:" + name)
		if c := statusPolicyReq("alpha", &out); c != 1 || !strings.Contains(out.String(), "remove the entry as root") || !strings.Contains(out.String(), "look at `lsattr -d '/run/vettid-policycheck/req'` and, for the entry you found with `ls -la`, at the mounts with `findmnt -T` on its path.") || strings.Contains(out.String(), "/req/") {
			t.Errorf("%s: %d %q", name, c, out.String())
		}
	}
	// the entry is gone: a new check is due, and no removal is asked for
	out.Reset()
	if err := os.Remove(entry); err != nil {
		t.Fatal(err)
	}
	write("req_stuck:" + id)
	want := "The entry " + id + " of /run/vettid-policycheck/req, which the policy check could not remove, is gone now, so a new check is due; the result stays not checked until it has run.\n"
	if c := statusPolicyReq("alpha", &out); c != 1 || out.String() != want {
		t.Errorf("%d %q", c, out.String())
	}
	// a look at the entry that fails for another reason than its absence
	// does not say it is gone
	out.Reset()
	oldLstat := statusLstat
	t.Cleanup(func() { statusLstat = oldLstat })
	statusLstat = func(string) (os.FileInfo, error) { return nil, syscall.EACCES }
	if c := statusPolicyReq("alpha", &out); c != 1 || strings.Contains(out.String(), "is gone now") || !strings.Contains(out.String(), "Remove it as root") {
		t.Errorf("unreadable entry: %d %q", c, out.String())
	}
	statusLstat = oldLstat
	out.Reset()
	statusWatchElevated = func() bool { return false }
	if c := statusPolicyReq("alpha", &out); c != 0 || out.Len() != 0 {
		t.Errorf("not root: %d %q", c, out.String())
	}
}
