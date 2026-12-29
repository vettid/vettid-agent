//go:build linux

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPkgStatusWordsAreDpkgsOwn(t *testing.T) {
	for _, line := range []string{"install ok ok", "install ok garbage", "install bogus installed", "bogus ok installed", "install ok Installed", "install ok installed extra"} {
		f := newFakeSys(t)
		f.install("gnome", "/usr/libexec/h", "AAAA")
		f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
		c := f.checker()
		f.status["gnome"] = line
		f.flush()
		if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}}); err == nil {
			t.Errorf("%q passed", line)
		}
		if p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background()); !slicesHas(p.NotChecked, CodePkgDatabase) {
			t.Errorf("%q: %+v", line, p)
		}
	}
	// the words that are dpkg's, in any mix, are states and not an error
	for _, line := range []string{"unknown ok installed", "install reinstreq half-installed", "purge ok config-files"} {
		f := newFakeSys(t)
		f.install("gnome", "/usr/libexec/h", "AAAA")
		f.status["gnome"] = line
		f.flush()
		if got := one(f, "/usr/libexec/h"); got.Status == PkgOK {
			t.Errorf("%q passed", line)
		}
	}
}

func TestPkgMd5sumsPaths(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/libexec/a", "a")
	f.own("p", "/usr/libexec/a", "", false)
	sum := func(s string) string { return strings.Repeat("0", 32) + "  " + s }
	f.sums["p"] = []string{sum("./usr/libexec/a")}
	f.flush()
	if got := one(f, "/usr/libexec/a"); got.Status != PkgChanged { // the sum is 000..., so a change, but read
		t.Fatalf("./ prefix: %+v", got)
	}
	// a leading "/" is taken off too, as dpkg does
	f.sums["p"] = []string{sum("/usr/libexec/a")}
	f.flush()
	if got := one(f, "/usr/libexec/a"); got.Status != PkgChanged {
		t.Fatalf("/ prefix: %+v", got)
	}
	// anything else that isn't clean makes that package's paths a doubt, and
	// nothing else
	for _, bad := range []string{"usr/../etc/x", "//usr/libexec/a", "usr//libexec/a", "usr/libexec/a/", "../x", ".", "./", "./../x"} {
		f.sums["p"] = []string{sum(bad)}
		f.flush()
		if got := one(f, "/usr/libexec/a"); got.Status != PkgStatus(StateDatabase) {
			t.Errorf("%q was read: %+v", bad, got)
		}
	}
}

// One package's odd md5sums file fails that package's paths and no others.
func TestPkgOddMd5sumsIsScopedToItsPackage(t *testing.T) {
	cases := map[string]func(f *fakeSys){
		"not in the format": func(f *fakeSys) { put(t, filepath.Join(f.root, "var/lib/dpkg/info/bad.md5sums"), "garbage\n") },
		"another mode":      func(f *fakeSys) { os.Chmod(filepath.Join(f.root, "var/lib/dpkg/info/bad.md5sums"), 0o666) },
		"a folder": func(f *fakeSys) {
			os.Remove(filepath.Join(f.root, "var/lib/dpkg/info/bad.md5sums"))
			os.Mkdir(filepath.Join(f.root, "var/lib/dpkg/info/bad.md5sums"), 0o755)
		},
	}
	for name, mutate := range cases {
		f := newFakeSys(t)
		f.install("bad", "/usr/libexec/b", "bb")
		f.install("good", "/usr/libexec/g", "gg")
		f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
		f.install("bad", actionsDir+"/bad.policy", policyXML("bad.act", "no", "no", "yes"))
		c := f.checker()
		mutate(f)
		_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/b"}, {Path: "/usr/libexec/g"}})
		if err != nil || files[0].Status != PkgStatus(StateDatabase) || files[0].Records != nil || files[1].Status != PkgOK {
			t.Errorf("%s: %v %+v", name, err, files)
		}
		p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
		if !slicesHas(p.NotChecked, "pkg_database:bad.policy") || len(p.Files) != 1 || p.Files[0].Path != actionsDir+"/ok.policy" {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestPackagePolicyActionsFolderThatCannotBeListed(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	c := f.checker()
	// a file where the folder should be
	if err := os.RemoveAll(filepath.Join(f.root, actionsDir)); err != nil {
		t.Fatal(err)
	}
	f.write(actionsDir, "not a folder")
	p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgFolder) {
		t.Fatalf("%+v", p)
	}
	// a folder that is not there is nothing
	os.Remove(filepath.Join(f.root, actionsDir))
	p = c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if slicesHas(p.NotChecked, CodePkgFolder) {
		t.Fatalf("%+v", p)
	}
}

func TestPkgResolveErrorIsNotGone(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/libexec/afile", "x")
	if got := one(f, "/usr/libexec/afile/below"); got.Status != PkgUnreadable { // ENOTDIR
		t.Fatalf("%+v", got)
	}
	if got := one(f, "/usr/libexec/nothing/below"); got.Status != PkgAbsent {
		t.Fatalf("%+v", got)
	}
}

func TestPkgClockErrorIsNotFree(t *testing.T) {
	f := newFakeSys(t)
	d := f.dpkg()
	d.Now = func() (int64, error) { return 0, errors.New("no clock") }
	if err := d.WaitLock(context.Background()); err == nil {
		t.Fatal("a clock that failed was a free lock")
	}
	// even when the lock is free, as it is here
	if err := f.dpkg().WaitLock(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPkgUpdatesFolderNotEmpty(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	c := f.checker()
	f.mkdir("var/lib/dpkg/updates")
	if p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background()); slicesHas(p.NotChecked, CodePkgUpdates) || len(p.Files) != 1 {
		t.Fatalf("empty: %+v", p)
	}
	// names that aren't digits alone are ignored, as dpkg ignores them
	put(t, filepath.Join(f.root, "var/lib/dpkg/updates/tmp.i"), "x")
	put(t, filepath.Join(f.root, "var/lib/dpkg/updates/00a1"), "x")
	if p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background()); slicesHas(p.NotChecked, CodePkgUpdates) || len(p.Files) != 1 {
		t.Fatalf("other names: %+v", p)
	}
	// a digits-only name that isn't a regular file is a doubt
	f.mkdir("var/lib/dpkg/updates/0002")
	p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgDatabase) || slicesHas(p.NotChecked, CodePkgUpdates) || len(p.Files) != 0 {
		t.Fatalf("a folder: %+v", p)
	}
	os.Remove(filepath.Join(f.root, "var/lib/dpkg/updates/0002"))
	put(t, filepath.Join(f.root, "var/lib/dpkg/updates/0001"), "x")
	p = c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgUpdates) || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestPkgDatabaseLockToo(t *testing.T) {
	f := newFakeSys(t)
	holdLockOn(t, f, "lock")
	d := f.dpkg()
	if err := d.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("lock: %v", err)
	}
	if err := d.LockFree(); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("probe: %v", err)
	}
}

// The locks are probed again after the reading: held then, it's locked.
func TestPkgLockTakenDuringTheReading(t *testing.T) {
	f := newFakeSys(t)
	f.write(polkitdPath, "polkitd")
	f.write("/usr/libexec/h", "AAAA")
	e := PkgEntry{Owners: []string{"p"}, Algo: "sha256", Sum: sha("AAAA"), Size: 4}
	be := &fakeBackend{name: "fake", entries: map[string]PkgEntry{polkitdPath: {Owners: []string{"p"}, Algo: "sha256", Sum: sha("polkitd"), Size: 7}, "/usr/libexec/h": e}}
	c := &PkgChecker{Root: f.root, Backends: []PkgBackend{be}, Polkitd: []string{polkitdPath}}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}}); err != nil {
		t.Fatal(err)
	}
	be.lockAfter = ErrPkgLocked
	if _, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}}); !errors.Is(err, ErrPkgLocked) || files != nil {
		t.Fatalf("%v %v", err, files)
	}
	p := c.PackagePolicy(stubBase, InputsUnder(""), []string{"/usr/libexec/h"})(context.Background())
	if !slicesHas(p.NotChecked, CodePkgLocked) || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestPkgListWithNoStanzaForItsArchitecture(t *testing.T) {
	f := newFakeSys(t)
	f.install("foo:i386", "/usr/libexec/h", "AAAA")
	f.flush()
	f.checker()
	// the stanza written for foo:i386 says i386; make it say amd64 only
	p := filepath.Join(f.root, "var/lib/dpkg/status")
	b, _ := os.ReadFile(p)
	put(t, p, strings.ReplaceAll(string(b), "Architecture: i386", "Architecture: amd64"))
	if got := one(f, "/usr/libexec/h"); got.Status != "no_status" {
		t.Fatalf("%+v", got)
	}
}

func TestPkgEveryOwnersStateCounts(t *testing.T) {
	f := newFakeSys(t)
	f.install("a", "/usr/libexec/h", "AAAA")
	f.own("b", "/usr/libexec/h", "AAAA", true)
	f.status["b"] = "install ok half-installed" // the second owner
	f.flush()
	if got := one(f, "/usr/libexec/h"); got.Status != "half_installed" {
		t.Fatalf("%+v", got)
	}
}

func TestPkgDivertedPathsAreNotJudged(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/libexec/h", "AAAA")
	f.install("p", "/usr/libexec/h.distrib", "AAAA")
	f.install("p", "/usr/libexec/other", "BBBB")
	if got := one(f, "/usr/libexec/h"); got.Status != PkgOK {
		t.Fatalf("before: %+v", got)
	}
	put(t, filepath.Join(f.root, "var/lib/dpkg/diversions"), "/usr/libexec/h\n/usr/libexec/h.distrib\nsomepkg\n")
	for _, p := range []string{"/usr/libexec/h", "/usr/libexec/h.distrib"} {
		if got := one(f, p); got.Status != "diverted" {
			t.Errorf("%s: %+v", p, got)
		}
	}
	if got := one(f, "/usr/libexec/other"); got.Status != PkgOK {
		t.Errorf("other: %+v", got)
	}
	// a diverted path nobody owns is diverted, not unowned
	f.write("/usr/libexec/new", "x")
	put(t, filepath.Join(f.root, "var/lib/dpkg/diversions"), "/usr/libexec/new\n/usr/libexec/new.d\nlocal diversion\n")
	if got := one(f, "/usr/libexec/new"); got.Status != "diverted" {
		t.Errorf("unowned: %+v", got)
	}
	// not in groups of three
	put(t, filepath.Join(f.root, "var/lib/dpkg/diversions"), "/a\n/b\n")
	c := f.checker()
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}}); err == nil {
		t.Error("a diversions file that is not in threes was read")
	}
}

func TestPackagePolicyEmptyUnownedPolicyIsNotAGrant(t *testing.T) {
	f := newFakeSys(t)
	f.write(actionsDir+"/empty.policy", "")
	f.write(actionsDir+"/blank.policy", "  \n")
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if len(p.Admin) != 0 || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestPkgDigestFileRefusesALinkAndANonFile(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/libexec/real", "x")
	f.link("/usr/libexec/l", "real")
	if _, _, _, _, err := digestFile(context.Background(), filepath.Join(f.root, "usr/libexec/l"), "md5", false); err == nil {
		t.Error("digested a link")
	}
	f.mkdir("usr/libexec/dir")
	if _, _, _, _, err := digestFile(context.Background(), filepath.Join(f.root, "usr/libexec/dir"), "md5", false); err == nil {
		t.Error("digested a folder")
	}
	_ = time.Second
}

// The lock is held, and the clock fails on the second reading: an error,
// never free.
func TestPkgClockFailsWhileTheLockIsHeld(t *testing.T) {
	f := newFakeSys(t)
	holdLock(t, f)
	d := f.dpkg()
	calls := 0
	d.Now = func() (int64, error) {
		calls++
		if calls >= 2 {
			return 0, errors.New("no clock")
		}
		return Boottime()
	}
	d.LockWait = time.Hour
	if err := d.WaitLock(context.Background()); err == nil {
		t.Fatal("a held lock with a clock that failed was free")
	}
	if calls < 2 {
		t.Fatal("the second reading was not made")
	}
}

// A control byte in a path or a link's target can't be held by admin.json: a
// doubt, never recorded.
func TestPkgControlBytesInAPathOrATarget(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/libexec/ctl\x01name", "x")
	if got := one(f, "/usr/libexec/ctl\x01name"); got.Status != PkgUnreadable || got.Records != nil {
		t.Errorf("path: %+v", got)
	}
	f.install("p", "/usr/real/x", "x")
	f.link("/usr/libexec/l", "../real/x\x02")
	os.Rename(filepath.Join(f.root, "usr/real/x"), filepath.Join(f.root, "usr/real/x\x02"))
	f.install("p", "/usr/real/x\x02", "x")
	f.own("p", "/usr/libexec/l", "", false)
	if got := one(f, "/usr/libexec/l"); got.Status != PkgUnreadable || got.Records != nil {
		t.Errorf("target: %+v", got)
	}
	// an unknown state is unreadable, never a status of its own
	if stateStatus("half_installed") != "half_installed" || stateStatus("bogus") != PkgUnreadable || stateStatus("ok") != PkgUnreadable {
		t.Error("stateStatus")
	}
}

// The link-step guard itself: the file the links lead to has a plain name, so
// the only control byte is in a link's target (met through a folder with one
// in its name) or in a link's own path, and the step is unreadable and
// records nothing.
func TestPkgControlByteInALinkStepOnly(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/libexec/x", "x")
	f.mkdir("usr/libexec/d\x01")
	f.link("/usr/libexec/l", "d\x01/../x")
	f.own("p", "/usr/libexec/l", "", false)
	got := one(f, "/usr/libexec/l")
	if got.Final != "/usr/libexec/x" {
		t.Fatalf("the test no longer reaches the link step alone: %+v", got)
	}
	if got.Status != PkgUnreadable || got.Records != nil {
		t.Errorf("target: %+v", got)
	}
	f.link("/usr/libexec/m\x02", "x")
	f.own("p", "/usr/libexec/m\x02", "", false)
	got = one(f, "/usr/libexec/m\x02")
	if got.Final != "/usr/libexec/x" || got.Status != PkgUnreadable || got.Records != nil {
		t.Errorf("link path: %+v", got)
	}
	// the same links with plain names pass
	f.link("/usr/libexec/n", "x")
	f.own("p", "/usr/libexec/n", "", false)
	if got := one(f, "/usr/libexec/n"); got.Status != PkgOK {
		t.Errorf("plain: %+v", got)
	}
}
