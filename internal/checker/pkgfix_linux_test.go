//go:build linux

package checker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A link listed by two packages passes as a step, with its target compared
// (a manager that records one) and recorded (dpkg).
func TestPkgLinkListedTwiceStillHasItsTargetComparedAndRecorded(t *testing.T) {
	f := newFakeSys(t)
	f.write(polkitdPath, "polkitd")
	f.write("/usr/libexec/h", "AAAA")
	f.link("/usr/libexec/l", "h")
	f.link("/usr/libexec/m", "other")
	f.write("/usr/libexec/other", "AAAA")
	tgt := "h"
	be := &fakeBackend{name: "fake", entries: map[string]PkgEntry{
		polkitdPath:          {Owners: []string{"p"}, Algo: "sha256", Sum: sha("polkitd"), Size: 7},
		"/usr/libexec/h":     {Owners: []string{"p"}, Algo: "sha256", Sum: sha("AAAA"), Size: 4},
		"/usr/libexec/l":     {Owners: []string{"p", "q"}, Target: &tgt},
		"/usr/libexec/m":     {Owners: []string{"p", "q"}, Target: &tgt},                              // the link now leads elsewhere
		"/usr/libexec/other": {Owners: []string{"p", "q"}, Algo: "sha256", Sum: sha("AAAA"), Size: 4}, // a regular file listed twice
	}}
	c := &PkgChecker{Root: f.root, Backends: []PkgBackend{be}, Polkitd: []string{polkitdPath}}
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/l"}, {Path: "/usr/libexec/m"}, {Path: "/usr/libexec/other"}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []PkgStatus{PkgOK, PkgChanged, PkgMultiple} {
		if files[i].Status != want {
			t.Errorf("%s: %s, want %s", files[i].Path, files[i].Status, want)
		}
	}
}

func TestPkgDpkgLinkListedTwiceRecordsItsTarget(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/real/a", "x")
	f.install("p", "/usr/real/b", "x")
	f.link("/usr/l", "real/a")
	f.own("p", "/usr/l", "", false)
	f.withSums("q")
	f.own("q", "/usr/l", "", false)
	a := one(f, "/usr/l")
	os.Remove(filepath.Join(f.root, "usr/l"))
	f.link("/usr/l", "real/b")
	b := one(f, "/usr/l")
	if a.Status != PkgOK || b.Status != PkgOK || a.Records[0].Link != "real/a" || b.Records[0].Link != "real/b" || a.Records[0].Digest == b.Records[0].Digest {
		t.Fatalf("%+v %+v", a, b)
	}
}

func TestPkgLockProbeErrorIsNeverAPass(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	f.mkdir("var/lib/dpkg/lock-frontend") // not a file
	c := f.checker()
	if err := c.Backends[0].WaitLock(context.Background()); err == nil {
		t.Fatal("a lock file that is a folder passed")
	}
	p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgDatabase) || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
	// A clock that can't be read is a lock that can't be waited for.
	f2 := newFakeSys(t)
	c2 := f2.checker()
	c2.Backends[0].(*Dpkg).Now = func() (int64, error) { return 0, errors.New("no clock") }
	p = c2.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgLocked) {
		t.Fatalf("%+v", p)
	}
}

// High 1: a packaged regular file replaced by a link to another packaged
// file is a change.
func TestPkgRegularFileReplacedByLinkIsChanged(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/bin/bash", "bash")
	f.install("p", "/usr/libexec/gsd-backlight-helper", "helper")
	if got := one(f, "/usr/libexec/gsd-backlight-helper"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	os.Remove(filepath.Join(f.root, "usr/libexec/gsd-backlight-helper"))
	f.link("/usr/libexec/gsd-backlight-helper", "/usr/bin/bash")
	if got := one(f, "/usr/libexec/gsd-backlight-helper"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
}

// A packaged folder replaced by a link is a change; the merged-/usr aliases
// are links with exactly their target.
func TestPkgFolderReplacedByLinkIsChanged(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/a.policy", "a")
	f.own("polkit", actionsDir, "", false)
	if got := one(f, actionsDir+"/a.policy"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	// moved: the same files under another folder, all packaged
	f.install("polkit", "/usr/share/polkit-1/moved/a.policy", "a")
	if err := os.RemoveAll(filepath.Join(f.root, actionsDir)); err != nil {
		t.Fatal(err)
	}
	f.link(actionsDir, "moved")
	if got := one(f, actionsDir+"/a.policy"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
}

func TestPkgMergedUsrAliases(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/lib/x", "x")
	f.install("p", "/usr/elsewhere/y", "y")
	f.link("/lib", "usr/lib")
	f.link("/lib64", "usr/elsewhere") // another target
	f.own("base", "/lib", "", false)
	f.own("lib", "/lib", "", false) // listed twice, as on Ubuntu
	f.own("p", "/lib/x", "", false)
	f.own("base", "/lib64", "", false)
	f.own("p", "/lib64/y", "", false)
	if got := one(f, "/lib/x"); got.Status != PkgOK {
		t.Errorf("/lib: %+v", got)
	}
	if got := one(f, "/lib64/y"); got.Status != PkgChanged {
		t.Errorf("/lib64: %+v", got)
	}
}

func TestPackagePolicySnapFileIsNotAGrant(t *testing.T) {
	f := newFakeSys(t)
	f.write(actionsDir+"/snap.foo.bar.policy", policyXML("snap.foo.bar", "no", "no", "yes"))
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgSnap+":snap.foo.bar.policy") || len(p.Admin) != 0 || p.Result != ResultNotChecked {
		t.Fatalf("%v %v", p.NotChecked, p.Admin)
	}
}

func TestPackagePolicyDanglingLinks(t *testing.T) {
	f := newFakeSys(t)
	f.link(actionsDir+"/d.policy", "nowhere")
	f.link(actionsDir+"/listed.policy", "nowhere")
	f.own("polkit", actionsDir+"/listed.policy", "", false)
	f.withSums("polkit")
	f.link("/usr/libexec/gsd-backlight-helper", "nowhere")
	f.link("/usr/libexec/gsd-wacom-oled-helper", "nowhere")
	f.own("polkit", "/usr/libexec/gsd-wacom-oled-helper", "", false)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if strings.Join(p.Admin, " ") != "polkit_unowned:d.policy" || strings.Join(p.Reported, " ") != "pkg_helper:gsd-backlight-helper" {
		t.Fatalf("%v %v", p.Admin, p.Reported)
	}
}

// Admin only where the format can hold it.
func TestPackagePolicyAdminNeedsEveryDigest(t *testing.T) {
	for name, blank := range map[string]func(*AdminPolicy){
		"no D":        func(p *AdminPolicy) { p.D = "" },
		"no M":        func(p *AdminPolicy) { p.M = "" },
		"no subgid":   func(p *AdminPolicy) { p.Subgid = "" },
		"no nsswitch": func(p *AdminPolicy) { p.Nsswitch = "" },
	} {
		f := newFakeSys(t)
		f.write(actionsDir+"/u.policy", policyXML("u.a", "no", "no", "yes"))
		base := func(ctx context.Context) AdminPolicy { p := stubBase(ctx); blank(&p); return p }
		p := f.checker().PackagePolicy(base, InputsUnder(""), nil)(context.Background())
		if p.Result != ResultNotChecked || len(p.Admin) != 0 || !slicesHas(p.NotChecked, CodePolicyUnrecordable) {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// One package for two architectures: equal sums are one owner.
func TestPkgMultiArchSamePackage(t *testing.T) {
	f := newFakeSys(t)
	f.install("foo:amd64", "/usr/libexec/h", "same")
	f.own("foo:i386", "/usr/libexec/h", "same", true)
	if got := one(f, "/usr/libexec/h"); got.Status != PkgOK {
		t.Fatalf("equal: %+v", got)
	}
	f.sums["foo:i386"] = []string{strings.Repeat("0", 32) + "  usr/libexec/h"}
	f.flush()
	if got := one(f, "/usr/libexec/h"); got.Status != PkgMultiple {
		t.Fatalf("differ: %+v", got)
	}
	f.sums["foo:i386"] = nil
	f.flush()
	os.Remove(filepath.Join(f.root, "var/lib/dpkg/info/foo:i386.md5sums"))
	if got := one(f, "/usr/libexec/h"); got.Status != PkgMultiple {
		t.Fatalf("no sum: %+v", got)
	}
	// Two packages of other names are two owners whatever their sums.
	g := newFakeSys(t)
	g.install("foo", "/usr/libexec/h", "same")
	g.own("bar", "/usr/libexec/h", "same", true)
	if got := one(g, "/usr/libexec/h"); got.Status != PkgMultiple {
		t.Fatalf("other names: %+v", got)
	}
}

func TestPkgAmbiguousMd5sumsLine(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/libexec/a", "a")
	f.own("p", "/usr/libexec/a", "a", false)
	f.sums["p"] = []string{strings.Repeat("0", 32) + "  usr/libexec/a", strings.Repeat("1", 32) + "  usr/libexec/a", strings.Repeat("1", 32) + "  usr/libexec/a"}
	f.flush()
	if got := one(f, "/usr/libexec/a"); got.Status != PkgNoDigest {
		t.Fatalf("%+v", got)
	}
}

// A `.policy` file over the 1 MiB kept for parsing is checked all the same.
func TestPackagePolicyBigPolicyFile(t *testing.T) {
	big := policyXML("big.a", "no", "no", "yes") + "<!--" + strings.Repeat("x", MaxPkgKeep) + "-->"
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/big.policy", big)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if len(p.Files) != 1 || len(p.Admin) != 0 {
		t.Fatalf("owned: %+v", p)
	}
	f.write(actionsDir+"/big.policy", big+" ")
	p = f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if strings.Join(p.Admin, " ") != "polkit_changed:big.policy" {
		t.Fatalf("changed: %+v", p)
	}
}
