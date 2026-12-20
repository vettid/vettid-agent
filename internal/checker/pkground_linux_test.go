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
	for _, bad := range []string{"usr/../etc/x", "/usr/libexec/a", "usr//libexec/a", "usr/libexec/a/", "../x", "."} {
		f.sums["p"] = []string{sum(bad)}
		f.flush()
		c := f.checker()
		if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/a"}}); err == nil {
			t.Errorf("%q was read", bad)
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
	put(t, filepath.Join(f.root, "var/lib/dpkg/updates/0001"), "x")
	p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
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
	if _, _, _, _, err := digestFile(filepath.Join(f.root, "usr/libexec/l"), "md5", false); err == nil {
		t.Error("digested a link")
	}
	f.mkdir("usr/libexec/dir")
	if _, _, _, _, err := digestFile(filepath.Join(f.root, "usr/libexec/dir"), "md5", false); err == nil {
		t.Error("digested a folder")
	}
	_ = time.Second
}
