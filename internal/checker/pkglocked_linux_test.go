package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// lockedFile is the file a PkgLockedError names, "-" when the error is
// not one that names a file.
func lockedFile(err error) string {
	var le *PkgLockedError
	if !errors.As(err, &le) {
		return "-"
	}
	return le.File
}

// partOf is the policy part of a round that ends in err.
func partOf(t *testing.T, c *PkgChecker, base func(context.Context) AdminPolicy) AdminPolicy {
	t.Helper()
	return c.PackagePolicy(base, InputsUnder(""), nil)(context.Background())
}

func wantLocked(t *testing.T, what string, p AdminPolicy, detail string) {
	t.Helper()
	if p.Result != ResultNotChecked || !slicesHas(p.NotChecked, CodePkgLocked) || p.Detail != detail {
		t.Errorf("%s: want pkg_locked with detail %q: %+v", what, detail, p)
	}
	af := AdminFile{V: 1, Result: p.Result, Policy: p}
	af.Parts = AdminParts{Groups: UnbuiltPart("groups", 0), Kubernetes: UnbuiltPart("kubernetes", 0), Pam: UnbuiltPart("pam", 0), Snapd: UnbuiltPart("snapd", 0), Sudo: UnbuiltPart("sudo", 0)}
	if _, err := af.Canon().Marshal(); err != nil {
		t.Errorf("%s: admin.json refuses the part: %v", what, err)
	}
}

func TestDpkgLockedNamesTheLockHeld(t *testing.T) {
	for _, name := range []string{"lock-frontend", "lock"} {
		f := newFakeSys(t)
		f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
		c := f.checker()
		release := holdLockOn(t, f, name)
		want := "/var/lib/dpkg/" + name
		d := f.dpkg()
		if err := d.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || lockedFile(err) != want {
			t.Errorf("%s wait: %v %q", name, err, lockedFile(err))
		}
		if err := d.LockFree(); !errors.Is(err, ErrPkgLocked) || lockedFile(err) != want {
			t.Errorf("%s probe: %v %q", name, err, lockedFile(err))
		}
		wantLocked(t, name, partOf(t, c, stubBase), want)
		release()
	}
}

func TestDpkgNoClockHasNoFile(t *testing.T) {
	f := newFakeSys(t)
	d := f.dpkg()
	d.Now = func() (int64, error) { return 0, errors.New("no clock") }
	err := d.WaitLock(context.Background())
	if !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "-" || pkgErrCode(err) != CodePkgLocked {
		t.Fatalf("%v", err)
	}
	c := f.checker()
	c.Backends = []PkgBackend{d}
	wantLocked(t, "no clock", partOf(t, c, stubBase), "")
}

func TestRpmLockedNamesTheLockHeld(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("polkit", polkitdPath, "polkitd")
	rp := a.rpm()
	release := holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
	defer release()
	if err := rp.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "/var/lib/rpm/.rpm.lock" {
		t.Errorf("wait: %v", err)
	}
	if err := rp.LockFree(); !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "/var/lib/rpm/.rpm.lock" {
		t.Errorf("probe: %v", err)
	}
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{rp}, Polkitd: []string{polkitdPath}}
	wantLocked(t, "rpm", partOf(t, c, stubBase), "/var/lib/rpm/.rpm.lock")
}

// A lock path that rpm printed and that is not on the fixed list is in the
// error but is no detail.
func TestRpmLockOutsideTheListGivesNoDetail(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("polkit", polkitdPath, "polkitd")
	r := "/var/lib/rpm\n/var/lib/rpm/other.lock\n"
	a.evalOut = &r
	a.fs.write("/var/lib/rpm/other.lock", "")
	rp := a.rpm()
	release := holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/other.lock"))
	defer release()
	err := rp.WaitLock(context.Background())
	if !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "/var/lib/rpm/other.lock" {
		t.Fatalf("%v", err)
	}
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{rp}, Polkitd: []string{polkitdPath}}
	wantLocked(t, "rpm other", partOf(t, c, stubBase), "")
}

// The records that changed during the read are plain ErrPkgLocked: the
// error names no file (the part's detail for it is tested with the clock).
func TestPacmanChangedDuringTheReadHasNoFile(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	local := filepath.Join(a.fs.root, a.dbRel, "local")
	a.onRun = func(n int) {
		if n == 5 {
			time.Sleep(30 * time.Millisecond)
			os.Mkdir(filepath.Join(local, "tmp-1"), 0o755)
			os.Remove(filepath.Join(local, "tmp-1"))
		}
	}
	_, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "-" {
		t.Fatalf("%v", err)
	}
}

func TestPacmanLockedNamesTheLockHeld(t *testing.T) {
	a := newFakeArch(t)
	a.install("polkit", polkitdPath, "polkitd")
	p := a.pacman()
	put(t, filepath.Join(a.fs.root, a.dbRel, "db.lck"), "")
	if err := p.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "/var/lib/pacman/db.lck" {
		t.Errorf("wait: %v", err)
	}
	if err := p.LockFree(); !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "/var/lib/pacman/db.lck" {
		t.Errorf("probe: %v", err)
	}
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{p}, Polkitd: []string{polkitdPath}}
	wantLocked(t, "pacman", partOf(t, c, stubBase), "/var/lib/pacman/db.lck")
}

// A database folder from pacman's configuration that is not the standard one
// names a lock file that is not on the list: the error has it, the part not.
func TestPacmanLockOutsideTheListGivesNoDetail(t *testing.T) {
	a := newFakeArch(t)
	a.install("polkit", polkitdPath, "polkitd")
	if err := os.MkdirAll(filepath.Join(a.fs.root, "var/lib/pacman2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(a.fs.root, "var/lib/pacman/local"), filepath.Join(a.fs.root, "var/lib/pacman2/local")); err != nil {
		t.Fatal(err)
	}
	s := "/var/lib/pacman2/\n"
	a.confOut = &s
	p := a.pacman()
	put(t, filepath.Join(a.fs.root, "var/lib/pacman2/db.lck"), "")
	err := p.WaitLock(context.Background())
	if !errors.Is(err, ErrPkgLocked) || lockedFile(err) != "/var/lib/pacman2/db.lck" {
		t.Fatalf("%v", err)
	}
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{p}, Polkitd: []string{polkitdPath}}
	wantLocked(t, "pacman2", partOf(t, c, stubBase), "")
}

// The rule-reach detail is the part's one and keeps its place; the lock
// file is not put beside it, with or without that detail.
func TestPkgLockedDetailYieldsToTheRuleReachDetail(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	c := f.checker()
	release := holdLockOn(t, f, "lock-frontend")
	defer release()
	for _, detail := range []string{"/etc/polkit-1/rules.d/a.rules:3", ""} {
		base := func(ctx context.Context) AdminPolicy {
			p := stubBase(ctx)
			p.NotChecked, p.Detail = []string{CodePolicyRuleReachesProcess}, detail
			return p
		}
		p := partOf(t, c, base)
		if p.Detail != detail || !slicesHas(p.NotChecked, CodePkgLocked) || !slicesHas(p.NotChecked, CodePolicyRuleReachesProcess) {
			t.Errorf("detail %q: %+v", detail, p)
		}
	}
	// a detail that came with another code is not kept beside pkg_locked
	base := func(ctx context.Context) AdminPolicy {
		p := stubBase(ctx)
		p.Detail = "/etc/a.rules:1"
		return p
	}
	wantLocked(t, "foreign detail", partOf(t, c, base), "/var/lib/dpkg/lock-frontend")
}
