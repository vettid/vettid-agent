//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	rulesDirT = "/usr/share/polkit-1/rules.d"
	altDir    = "/etc/alternatives"
)

var linkDirsT = []string{actionsDir}

// altFixture is firewalld's layout on Debian: a link in the actions folder,
// to a link in /etc/alternatives, to a file in the actions folder.
func altFixture(t *testing.T) (*fakeSys, *PkgChecker) {
	t.Helper()
	f := newFakeSys(t)
	f.install("fw", actionsDir+"/x.server.choice", policyXML("x.act", "no", "no", "yes"))
	f.install("fw", actionsDir+"/x.desktop.choice", policyXML("x.act", "no", "no", "yes"))
	f.link(altDir+"/x.policy", actionsDir+"/x.server.choice")
	f.link(actionsDir+"/x.policy", altDir+"/x.policy")
	// no package lists either link: update-alternatives made both
	return f, f.checker()
}

func checkLink(t *testing.T, c *PkgChecker, p string) PkgFile {
	t.Helper()
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: p, Kind: PkgPolicy, Keep: true, LinkDirs: linkDirsT}})
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	return files[0]
}

func wantOutside(t *testing.T, f PkgFile, place string) {
	t.Helper()
	if f.Status != PkgLinkOutside || f.Detail != place || len(f.Records) != 0 {
		t.Errorf("status %q detail %q records %v, want link_outside at %q", f.Status, f.Detail, f.Records, place)
	}
}

// Firewalld's real chain counts, and the link in /etc/alternatives is
// recorded though no package lists it.
func TestJudgeLinksAlternativesChainCounts(t *testing.T) {
	_, c := altFixture(t)
	f := checkLink(t, c, actionsDir+"/x.policy")
	if f.Status != PkgOK || f.Detail != "" {
		t.Fatalf("%q %q", f.Status, f.Detail)
	}
	var got []string
	for _, r := range f.Records {
		got = append(got, r.Path)
	}
	if strings.Join(got, " ") != actionsDir+"/x.policy "+altDir+"/x.policy "+actionsDir+"/x.server.choice" {
		t.Errorf("records %v", got)
	}
	// the same through the whole round
	p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if len(p.Admin) != 0 || slicesHas(p.NotChecked, CodePkgLinkOutside) || p.Detail != "" {
		t.Errorf("%+v", p)
	}
}

// A step in a folder that is not watched.
func TestJudgeLinksOutside(t *testing.T) {
	f := newFakeSys(t)
	f.install("fw", "/usr/share/other/y.policy", policyXML("y.act", "no", "no", "yes"))
	f.link(actionsDir+"/y.policy", "/usr/share/other/y.policy")
	f.own("fw", actionsDir+"/y.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/y.policy"), "/usr/share/other/y.policy")
	// a step in another folder, then back in a watched one
	f.link("/usr/share/other/z.policy", actionsDir+"/x.server.choice")
	f.install("fw", actionsDir+"/x.server.choice", "c")
	f.link(actionsDir+"/z.policy", "/usr/share/other/z.policy")
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/z.policy"), "/usr/share/other/z.policy")
	// a link that is a regular file in a watched folder is fine
	f.install("fw", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	if g := checkLink(t, f.checker(), actionsDir+"/ok.policy"); g.Status != PkgOK {
		t.Errorf("%q", g.Status)
	}
	// a rules.d folder does not count: only the actions folders do
	f.link(rulesDirT+"/r.policy", actionsDir+"/ok.policy")
	f.own("fw", rulesDirT+"/r.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), rulesDirT+"/r.policy"), rulesDirT+"/r.policy")
	f.link(actionsDir+"/torules.policy", rulesDirT+"/r.policy")
	f.own("fw", actionsDir+"/torules.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/torules.policy"), rulesDirT+"/r.policy")
}

// Two steps in /etc/alternatives never count.
func TestJudgeLinksTwoAlternativesSteps(t *testing.T) {
	f, c := altFixture(t)
	f.link(altDir+"/b", actionsDir+"/x.server.choice")
	if err := os.Remove(filepath.Join(f.root, altDir, "x.policy")); err != nil {
		t.Fatal(err)
	}
	f.link(altDir+"/x.policy", altDir+"/b")
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/b")
}

// The link in /etc/alternatives must be the user's root's, in folders that
// group and others can't write (here "root" is the test's own uid).
func TestJudgeLinksAlternativesTrust(t *testing.T) {
	f, c := altFixture(t)
	c.AltOwner++ // not its owner
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	c.AltOwner--
	if g := checkLink(t, c, actionsDir+"/x.policy"); g.Status != PkgOK {
		t.Fatalf("%q", g.Status)
	}
	for _, d := range []string{"etc/alternatives", "etc"} {
		for _, m := range []os.FileMode{0o775, 0o757} {
			if err := os.Chmod(filepath.Join(f.root, d), m); err != nil {
				t.Fatal(err)
			}
			wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
		}
		if err := os.Chmod(filepath.Join(f.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// /etc a link: not followed
	if err := os.Rename(filepath.Join(f.root, "etc"), filepath.Join(f.root, "etc2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("etc2", filepath.Join(f.root, "etc")); err != nil {
		t.Fatal(err)
	}
	if g := checkLink(t, c, actionsDir+"/x.policy"); g.Status == PkgOK {
		t.Error("a link at /etc counted")
	}
}

// The path unit must watch the folder, or the step doesn't count.
func TestJudgeLinksAlternativesNeedTheWatch(t *testing.T) {
	_, c := altFixture(t)
	c.AltWatched = func() bool { return false }
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	// by default the unit's file says
	c.AltWatched = nil
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	unit := filepath.Join(c.Root, PolicyWatchUnit)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	enableAltWatch(t, c)
	for text, want := range map[string]bool{
		"[Path]\nPathChanged=/etc/subgid\n":                              false,
		"[Path]\nPathChanged=%f\n":                        true,
		"[Path]\nPathChanged=%f2\n":                       false,
		"[Path]\nPathChanged=%f/x\n":                      false,
		"[Path]\n#PathChanged=%f\n":                       false,
		"[Path]\nPathChanged=/etc/subgid\nPathChanged=%f": true,
	} {
		if err := os.WriteFile(unit, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := checkLink(t, c, actionsDir+"/x.policy").Status == PkgOK; got != want {
			t.Errorf("%q: counted %v", text, got)
		}
	}
	// a unit file that group or others can write, or that is a link
	if err := os.WriteFile(unit, []byte("[Path]\nPathChanged=%f\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unit, 0o664); err != nil {
		t.Fatal(err)
	}
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	if err := os.Chmod(unit, 0o646); err != nil { // others can write it
		t.Fatal(err)
	}
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	// a unit file that is a link is not followed
	if err := os.Chmod(unit, 0o644); err != nil {
		t.Fatal(err)
	}
	if g := checkLink(t, c, actionsDir+"/x.policy"); g.Status != PkgOK {
		t.Fatalf("%q", g.Status)
	}
	real := unit + ".real"
	if err := os.Rename(unit, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(real), unit); err != nil {
		t.Fatal(err)
	}
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
}

// The line may be the last one of the file with no newline after it (systemd
// reads it), and only the whole line counts.
func TestJudgeLinksAlternativesWatchLineWithoutNewline(t *testing.T) {
	_, c := altFixture(t)
	c.AltWatched = nil
	unit := filepath.Join(c.Root, PolicyWatchUnit)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	enableAltWatch(t, c)
	for text, want := range map[string]bool{
		"[Path]\nPathChanged=%f":                          true,
		"PathChanged=%f":                                  true,
		"[Path]\nPathChanged=/etc/subgid\nPathChanged=%f": true,
		"[Path]\nPathChanged=%f2":                         false,
		"[Path]\nPathChanged=%f/x":                        false,
		"[Path]\nXPathChanged=%f":                         false,
		"":                                                               false,
	} {
		if err := os.WriteFile(unit, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := c.altWatched(); got != want {
			t.Errorf("%q: watched %v, want %v", text, got, want)
		}
		if got := checkLink(t, c, actionsDir+"/x.policy").Status == PkgOK; got != want {
			t.Errorf("%q: counted %v, want %v", text, got, want)
		}
	}
}

// The file that is read is never in /etc/alternatives.
func TestJudgeLinksFinalInAlternatives(t *testing.T) {
	f := newFakeSys(t)
	f.write(altDir+"/plain", policyXML("a.act", "no", "no", "yes"))
	f.link(actionsDir+"/a.policy", altDir+"/plain")
	f.own("fw", actionsDir+"/a.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/a.policy"), altDir+"/plain")
}

// The next step after /etc/alternatives must be in a watched folder.
func TestJudgeLinksAlternativesLeadingOut(t *testing.T) {
	f, c := altFixture(t)
	f.install("fw", "/usr/lib/else/t.choice", "c")
	if err := os.Remove(filepath.Join(f.root, altDir, "x.policy")); err != nil {
		t.Fatal(err)
	}
	f.link(altDir+"/x.policy", "/usr/lib/else/t.choice")
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), "/usr/lib/else/t.choice")
}

// A relative link counts where it leads to a watched folder, ".." or not
// (its place is worked out as the walk of the path did); one that leads to
// other folders does not, and a relative link that reaches /etc/alternatives
// counts under the same rules as an absolute one.
func TestJudgeLinksRelative(t *testing.T) {
	f := newFakeSys(t)
	f.install("fw", actionsDir+"/t.choice", policyXML("t.act", "no", "no", "yes"))
	f.link(actionsDir+"/rel.policy", "t.choice")
	f.own("fw", actionsDir+"/rel.policy", "", false)
	if g := checkLink(t, f.checker(), actionsDir+"/rel.policy"); g.Status != PkgOK {
		t.Errorf("relative inside: %q %q", g.Status, g.Detail)
	}
	f.install("fw", "/usr/share/other/o.choice", "c")
	f.link(actionsDir+"/out.policy", "../../other/o.choice")
	f.own("fw", actionsDir+"/out.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/out.policy"), "/usr/share/other/o.choice")
	f.link(altDir+"/rl", actionsDir+"/t.choice")
	f.link(actionsDir+"/viaalt.policy", "../../../../etc/alternatives/rl")
	f.own("fw", actionsDir+"/viaalt.policy", "", false)
	if g := checkLink(t, f.checker(), actionsDir+"/viaalt.policy"); g.Status != PkgOK {
		t.Errorf("a relative link through alternatives: %q %q", g.Status, g.Detail)
	}
	// a ".." after a name is refused, even where it would clean to a place
	// that counts
	f.link(actionsDir+"/viaalt2.policy", "../../../../etc/alternatives/../alternatives/rl")
	f.own("fw", actionsDir+"/viaalt2.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/viaalt2.policy"), actionsDir+"/viaalt2.policy")
	// a relative link in /etc/alternatives (a relative step there) is
	// compared as it is written
	f.link(actionsDir+"/r2.policy", altDir+"/rl2")
	f.link(altDir+"/rl2", "../../usr/share/polkit-1/actions/t.choice")
	f.own("fw", actionsDir+"/r2.policy", "", false)
	if g := checkLink(t, f.checker(), actionsDir+"/r2.policy"); g.Status != PkgOK {
		t.Errorf("a relative step in /etc/alternatives: %q %q", g.Status, g.Detail)
	}
}

// A ".." after a name in a link's target is refused: with a folder on the way
// that is not there yet, the text and the disk disagree, and a folder made
// later would lead to a file nothing watched.
func TestJudgeLinksDotDotAfterName(t *testing.T) {
	f, c := altFixture(t)
	f.install("fw", "/home/m/keep", "c")
	// the attack: an alternatives link whose target climbs out of a folder
	// that does not exist, to a place in a watched folder that no package owns
	if err := os.Remove(filepath.Join(f.root, altDir, "x.policy")); err != nil {
		t.Fatal(err)
	}
	f.link(altDir+"/x.policy", "/home/m/foo/../../../usr/share/polkit-1/actions/x.choice")
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	// a folder that does exist does not change that (a ".." after a name)
	if err := os.MkdirAll(filepath.Join(f.root, "home/m/foo"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/x.policy")
	// in an absolute target in a watched folder, and a relative one
	f.install("fw", actionsDir+"/t.choice", policyXML("t.act", "no", "no", "yes"))
	f.link(actionsDir+"/a.policy", "/usr/share/polkit-1/actions/../actions/t.choice")
	f.own("fw", actionsDir+"/a.policy", "", false)
	wantOutside(t, checkLink(t, c, actionsDir+"/a.policy"), actionsDir+"/a.policy")
	f.link(actionsDir+"/b.policy", "sub/../t.choice")
	f.own("fw", actionsDir+"/b.policy", "", false)
	wantOutside(t, checkLink(t, c, actionsDir+"/b.policy"), actionsDir+"/b.policy")
	// a target that only climbs, or has a ".", is as before
	f.link(actionsDir+"/d.policy", "./t.choice")
	f.own("fw", actionsDir+"/d.policy", "", false)
	if g := checkLink(t, c, actionsDir+"/d.policy"); g.Status != PkgOK {
		t.Errorf("dot: %q %q", g.Status, g.Detail)
	}
}

// Where the walk stopped at something missing must be the place the check
// worked out: a folder on the way that is missing is outside.
func TestJudgeLinksMissingFolderOnTheWay(t *testing.T) {
	f := newFakeSys(t)
	f.link(actionsDir+"/m.policy", "/usr/share/polkit-1/actions/nodir/x.choice")
	f.own("fw", actionsDir+"/m.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/m.policy"), "/usr/share/polkit-1/actions/nodir/x.choice")
	// the target itself missing, in the watched folder, is dangling as ever
	f.link(actionsDir+"/n.policy", actionsDir+"/missing.choice")
	f.own("fw", actionsDir+"/n.policy", "", false)
	if g := checkLink(t, f.checker(), actionsDir+"/n.policy"); g.Status == PkgLinkOutside {
		t.Errorf("%q", g.Status)
	}
}

// A loop is a loop, as before; and a link that is dangling in a watched
// folder is "absent", while one dangling outside is outside.
func TestJudgeLinksLoopAndDangling(t *testing.T) {
	f := newFakeSys(t)
	f.link(actionsDir+"/a.policy", actionsDir+"/b.policy")
	f.link(actionsDir+"/b.policy", actionsDir+"/a.policy")
	if g := checkLink(t, f.checker(), actionsDir+"/a.policy"); g.Status != PkgLoop {
		t.Errorf("loop: %q", g.Status)
	}
	f.link(actionsDir+"/d.policy", actionsDir+"/missing.policy")
	f.own("fw", actionsDir+"/d.policy", "", false)
	if g := checkLink(t, f.checker(), actionsDir+"/d.policy"); g.Status == PkgLinkOutside || g.Status == PkgLoop {
		t.Errorf("dangling inside: %q", g.Status)
	}
	f.link(actionsDir+"/e.policy", "/usr/share/other/missing")
	f.own("fw", actionsDir+"/e.policy", "", false)
	wantOutside(t, checkLink(t, f.checker(), actionsDir+"/e.policy"), "/usr/share/other/missing")
}

// A link through a link on a folder of the path is not one line of links.
func TestJudgeLinksFolderLink(t *testing.T) {
	f := newFakeSys(t)
	f.install("fw", actionsDir+"/t.choice", "c")
	f.link("/usr/share/polkit-1/alias", "actions")
	c := f.checker()
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/share/polkit-1/alias/t.choice", Kind: PkgPolicy, LinkDirs: append(linkDirsT, "/usr/share/polkit-1/alias")}})
	if err != nil {
		t.Fatal(err)
	}
	wantOutside(t, files[0], "/usr/share/polkit-1/alias")
}

// The round gives the code with the place in the detail, the format holds
// it, and an admin result takes it away with the other not-checked codes.
func TestPackagePolicyLinkOutsideCodeAndDetail(t *testing.T) {
	f := newFakeSys(t)
	f.install("fw", "/usr/share/other/y.policy", policyXML("y.act", "no", "no", "yes"))
	f.link(actionsDir+"/y.policy", "/usr/share/other/y.policy")
	f.own("fw", actionsDir+"/y.policy", "", false)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if p.Result != ResultNotChecked || !slicesHas(p.NotChecked, CodePkgLinkOutside) || p.Detail != "/usr/share/other/y.policy" || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
	af := AdminFile{V: 1, Result: ResultNotChecked, Policy: p}
	af.Parts = AdminParts{Groups: UnbuiltPart("groups", 0), Kubernetes: UnbuiltPart("kubernetes", 0), Pam: UnbuiltPart("pam", 0), Snapd: UnbuiltPart("snapd", 0), Sudo: UnbuiltPart("sudo", 0)}
	if _, err := af.Canon().Marshal(); err != nil {
		t.Errorf("not in the format: %v", err)
	}
	// the detail goes with its code only
	bad := af
	bad.Policy.Detail = "/x"
	bad.Policy.NotChecked = []string{CodePolicyCheck}
	if _, err := bad.Canon().Marshal(); err == nil {
		t.Error("a detail without its code was accepted")
	}
	// with an unowned file in the same round the result is admin, with no
	// code and no detail
	f.write(actionsDir+"/u.policy", policyXML("u.act", "no", "no", "yes"))
	p = f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if p.Result != ResultAdmin || len(p.NotChecked) != 0 || p.Detail != "" {
		t.Errorf("%+v", p)
	}
	af = AdminFile{V: 1, Result: ResultAdmin, Policy: p, Parts: af.Parts}
	if _, err := af.Canon().Marshal(); err != nil {
		t.Errorf("admin result: %v", err)
	}
}

// Neither link of the alternatives chain is asked for an owner, but the file
// the chain ends at is: not owned, changed or listed by two packages, it is
// judged as ever. A link into a watched folder that does not lead through
// /etc/alternatives still needs its owner.
func TestJudgeLinksAlternativesJudgeTheFinalFile(t *testing.T) {
	f := newFakeSys(t)
	f.write(actionsDir+"/x.server.choice", policyXML("x.act", "no", "no", "yes")) // no package lists it
	f.link(altDir+"/x.policy", actionsDir+"/x.server.choice")
	f.link(actionsDir+"/x.policy", altDir+"/x.policy")
	c := f.checker()
	if g := checkLink(t, c, actionsDir+"/x.policy"); g.Status != PkgUnowned {
		t.Errorf("final file with no owner: %q", g.Status)
	}
	f2, c2 := altFixture(t)
	if err := os.WriteFile(filepath.Join(f2.root, actionsDir, "x.server.choice"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if g := checkLink(t, c2, actionsDir+"/x.policy"); g.Status != PkgChanged {
		t.Errorf("final file changed: %q", g.Status)
	}
	f3 := newFakeSys(t)
	f3.install("fw", actionsDir+"/y.choice", policyXML("y.act", "no", "no", "yes"))
	f3.link(actionsDir+"/y.policy", actionsDir+"/y.choice") // nobody lists it
	if g := checkLink(t, f3.checker(), actionsDir+"/y.policy"); g.Status != PkgUnowned {
		t.Errorf("an unlisted link not through /etc/alternatives: %q", g.Status)
	}
	f3.link(actionsDir+"/z.policy", actionsDir+"/z.mid")
	f3.link(actionsDir+"/z.mid", actionsDir+"/y.choice")
	if g := checkLink(t, f3.checker(), actionsDir+"/z.policy"); g.Status != PkgUnowned {
		t.Errorf("two unlisted links not through /etc/alternatives: %q", g.Status)
	}
}

// The owner is waived only where no package lists the two links of the
// alternatives chain: one that a package lists is judged as any link is.
func TestJudgeLinksAlternativesListedLinksAreJudged(t *testing.T) {
	f, _ := altFixture(t)
	f.write(polkitdPath, "polkitd")
	sum := func(c string) string { return sha(c) }
	final := policyXML("x.act", "no", "no", "yes")
	altTgt := actionsDir + "/x.server.choice"
	intoAlt := altDir + "/x.policy"
	other := "/elsewhere"
	run := func(entries map[string]PkgEntry) PkgFile {
		entries[polkitdPath] = PkgEntry{Owners: []string{"p"}, Algo: "sha256", Sum: sum("polkitd"), Size: 7}
		entries[actionsDir+"/x.server.choice"] = PkgEntry{Owners: []string{"p"}, Algo: "sha256", Sum: sum(final), Size: int64(len(final))}
		c := &PkgChecker{Root: f.root, Backends: []PkgBackend{&fakeBackend{name: "fake", entries: entries}}, Polkitd: []string{polkitdPath}, AltOwner: uint32(os.Getuid()), AltWatched: func() bool { return true }}
		return checkLink(t, c, actionsDir+"/x.policy")
	}
	if g := run(map[string]PkgEntry{}); g.Status != PkgOK {
		t.Errorf("not listed (waived): %q", g.Status)
	}
	same := func(tg string) *string { return &tg }
	// the link in /etc/alternatives
	if g := run(map[string]PkgEntry{altDir + "/x.policy": {Owners: []string{"p"}, Target: same(altTgt)}}); g.Status != PkgOK {
		t.Errorf("alternatives link listed with the same target: %q", g.Status)
	}
	if g := run(map[string]PkgEntry{altDir + "/x.policy": {Owners: []string{"p"}, Target: same(other)}}); g.Status != PkgChanged {
		t.Errorf("alternatives link listed with another target: %q", g.Status)
	}
	if g := run(map[string]PkgEntry{altDir + "/x.policy": {Owners: []string{"p"}, Regular: true}}); g.Status != PkgChanged {
		t.Errorf("alternatives link listed as a file: %q", g.Status)
	}
	if g := run(map[string]PkgEntry{altDir + "/x.policy": {Owners: []string{"p"}, Target: same(altTgt), State: "half_installed"}}); g.Status == PkgOK {
		t.Errorf("alternatives link of a package not installed: %q", g.Status)
	}
	// the link that leads into it
	if g := run(map[string]PkgEntry{actionsDir + "/x.policy": {Owners: []string{"p"}, Target: same(intoAlt)}}); g.Status != PkgOK {
		t.Errorf("leading link listed with the same target: %q", g.Status)
	}
	if g := run(map[string]PkgEntry{actionsDir + "/x.policy": {Owners: []string{"p"}, Target: same(other)}}); g.Status != PkgChanged {
		t.Errorf("leading link listed with another target: %q", g.Status)
	}
	if g := run(map[string]PkgEntry{actionsDir + "/x.policy": {Owners: []string{"p"}, Folder: true}}); g.Status != PkgChanged {
		t.Errorf("leading link listed as a folder: %q", g.Status)
	}
}

// A `.policy` file outside the watched folders that holds no yes is skipped
// as any such file is, and records nothing; one with a yes, one that can't be
// read and one that is not there stay "link outside".
func TestPackagePolicyLinkOutsideNoYesIsSkipped(t *testing.T) {
	round := func(f *fakeSys) AdminPolicy {
		return f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	}
	f := newFakeSys(t)
	f.install("fw", "/usr/share/other/n.policy", policyXML("n.act", "no", "no", "no"))
	f.link(actionsDir+"/n.policy", "/usr/share/other/n.policy")
	f.own("fw", actionsDir+"/n.policy", "", false)
	p := round(f)
	if slicesHas(p.NotChecked, CodePkgLinkOutside) || p.Detail != "" || len(p.Admin) != 0 || len(p.Files) != 0 {
		t.Errorf("no yes, outside: %+v", p)
	}
	// the same file in the watched folder gives the same (skipped, no records)
	g := newFakeSys(t)
	g.install("fw", actionsDir+"/n.policy", policyXML("n.act", "no", "no", "no"))
	if q := round(g); len(q.Files) != len(p.Files) || len(q.NotChecked) != len(p.NotChecked) {
		t.Errorf("inside: %+v", q)
	}
	// with a yes: not checked, with the place
	f.install("fw", "/usr/share/other/y.policy", policyXML("y.act", "no", "no", "yes"))
	f.link(actionsDir+"/y.policy", "/usr/share/other/y.policy")
	f.own("fw", actionsDir+"/y.policy", "", false)
	if p = round(f); !slicesHas(p.NotChecked, CodePkgLinkOutside) || p.Detail != "/usr/share/other/y.policy" {
		t.Errorf("yes, outside: %+v", p)
	}
	// can't be read (a folder, and a file that is not there)
	h := newFakeSys(t)
	h.mkdir("usr/share/other/dir")
	h.link(actionsDir+"/d.policy", "/usr/share/other/dir")
	h.own("fw", actionsDir+"/d.policy", "", false)
	if p = round(h); !slicesHas(p.NotChecked, CodePkgLinkOutside) {
		t.Errorf("unread: %+v", p)
	}
	k := newFakeSys(t)
	k.link(actionsDir+"/e.policy", "/usr/share/other/missing")
	k.own("fw", actionsDir+"/e.policy", "", false)
	if p = round(k); !slicesHas(p.NotChecked, CodePkgLinkOutside) {
		t.Errorf("not there: %+v", p)
	}
}

// A detail is written with the code it describes only: the rule-reach detail
// of the part stands beside its code, the place of a link outside is written
// where no rule-reach code is in the part, and the format's pairing can't be
// met by the other code's detail.
func TestPackagePolicyDetailGoesWithItsCode(t *testing.T) {
	f := newFakeSys(t)
	f.install("fw", "/usr/share/other/y.policy", policyXML("y.act", "no", "no", "yes"))
	f.link(actionsDir+"/y.policy", "/usr/share/other/y.policy")
	f.own("fw", actionsDir+"/y.policy", "", false)
	withBase := func(codes []string, detail string) AdminPolicy {
		base := func(ctx context.Context) AdminPolicy {
			p := stubBase(ctx)
			p.NotChecked, p.Detail = codes, detail
			return p
		}
		return f.checker().PackagePolicy(base, InputsUnder(""), nil)(context.Background())
	}
	valid := func(p AdminPolicy) error {
		af := AdminFile{V: 1, Result: p.Result, Policy: p}
		af.Parts = AdminParts{Groups: UnbuiltPart("groups", 0), Kubernetes: UnbuiltPart("kubernetes", 0), Pam: UnbuiltPart("pam", 0), Snapd: UnbuiltPart("snapd", 0), Sudo: UnbuiltPart("sudo", 0)}
		_, err := af.Canon().Marshal()
		return err
	}
	// the rule-reach code with its detail first: its detail stays, the link's is not written
	p := withBase([]string{CodePolicyRuleReachesProcess}, "/etc/polkit-1/rules.d/a.rules:3")
	if p.Detail != "/etc/polkit-1/rules.d/a.rules:3" || !slicesHas(p.NotChecked, CodePkgLinkOutside) || !slicesHas(p.NotChecked, CodePolicyRuleReachesProcess) {
		t.Errorf("reach first: %+v", p)
	}
	if err := valid(p); err != nil {
		t.Errorf("reach first: %v", err)
	}
	// the rule-reach code without a detail: the link's place is not put on it
	if p = withBase([]string{CodePolicyRuleReachesProcess}, ""); p.Detail != "" {
		t.Errorf("reach without detail: %q", p.Detail)
	}
	// the link's code alone: its place is the detail
	if p = withBase([]string{CodePolicyCheck}, ""); p.Detail != "/usr/share/other/y.policy" {
		t.Errorf("link only: %q", p.Detail)
	}
	if err := valid(p); err != nil {
		t.Errorf("link only: %v", err)
	}
	// a detail that came with the part and no rule-reach code to go with
	// is not kept beside the link's code
	if p = withBase([]string{CodePolicyCheck}, "/etc/foreign"); p.Detail != "/usr/share/other/y.policy" {
		t.Errorf("foreign detail: %q", p.Detail)
	}
	// two files outside: the first one's place
	f.install("fw", "/usr/share/other/z.policy", policyXML("z.act", "no", "no", "yes"))
	f.link(actionsDir+"/z.policy", "/usr/share/other/z.policy")
	f.own("fw", actionsDir+"/z.policy", "", false)
	if p = withBase([]string{CodePolicyCheck}, ""); p.Detail != "/usr/share/other/y.policy" {
		t.Errorf("two outside: %q", p.Detail)
	}
}

// Only one step in /etc/alternatives counts, however the chain winds: from
// the actions folder into it, out again, and into it a second time.
func TestJudgeLinksAlternativesOnlyOneStepEvenAfterReturning(t *testing.T) {
	f, c := altFixture(t)
	// actions/x.policy -> alt/x.policy -> actions/mid.policy -> alt/b -> actions/x.server.choice
	if err := os.Remove(filepath.Join(f.root, altDir, "x.policy")); err != nil {
		t.Fatal(err)
	}
	f.link(altDir+"/x.policy", actionsDir+"/mid.policy")
	f.link(actionsDir+"/mid.policy", altDir+"/b")
	f.link(altDir+"/b", actionsDir+"/x.server.choice")
	f.own("fw", actionsDir+"/mid.policy", "", false)
	wantOutside(t, checkLink(t, c, actionsDir+"/x.policy"), altDir+"/b")
}

// The two links of the chain are the only ones whose owner is waived: a third
// link on the chain, unlisted, is "unowned".
func TestJudgeLinksAlternativesWaiverIsForTwoLinksOnly(t *testing.T) {
	f, c := altFixture(t)
	// actions/x.policy -> alt/x.policy -> actions/third.link -> actions/x.server.choice
	if err := os.Remove(filepath.Join(f.root, altDir, "x.policy")); err != nil {
		t.Fatal(err)
	}
	f.link(altDir+"/x.policy", actionsDir+"/third.link")
	f.link(actionsDir+"/third.link", actionsDir+"/x.server.choice")
	if g := checkLink(t, c, actionsDir+"/x.policy"); g.Status != PkgUnowned {
		t.Errorf("a third unlisted link: %q", g.Status)
	}
	// and the same with the third link listed: fine
	f.own("fw", actionsDir+"/third.link", "", false)
	if g := checkLink(t, c, actionsDir+"/x.policy"); g.Status != PkgOK {
		t.Errorf("a third listed link: %q", g.Status)
	}
	// a leading link ahead of the one that leads into alternatives
	f2, c2 := altFixture(t)
	f2.link(actionsDir+"/front.policy", actionsDir+"/x.policy")
	if g := checkLink(t, c2, actionsDir+"/front.policy"); g.Status != PkgUnowned {
		t.Errorf("an unlisted link before the leading one: %q", g.Status)
	}
}

// The link's target is read again on the descriptor and must be the one the
// walk met.
func TestJudgeLinksAlternativesTargetIsReadAgain(t *testing.T) {
	_, c := altFixture(t)
	good := linkStep{path: altDir + "/x.policy", target: actionsDir + "/x.server.choice"}
	if !c.altCounts(good) {
		t.Fatal("the link as it is was refused")
	}
	for _, tg := range []string{actionsDir + "/x.desktop.choice", "x.server.choice", actionsDir + "/x.server.choice/", ""} {
		if c.altCounts(linkStep{path: good.path, target: tg}) {
			t.Errorf("target %q counted though the link says otherwise", tg)
		}
	}
	// a name that is not the one of an entry
	if c.altCounts(linkStep{path: altDir + "/nothere", target: good.target}) {
		t.Error("a link that is not there counted")
	}
}

// The stop rule in the real round: a chain into /run/polkit-1/actions while
// /run/polkit-1 is missing stops at a folder on the way, not at the place the
// target names, so it is outside, with that place.
func TestPackagePolicyLinkIntoMissingRunFolderIsOutside(t *testing.T) {
	f := newFakeSys(t)
	f.link(actionsDir+"/r.policy", "/run/polkit-1/actions/r.policy")
	f.own("fw", actionsDir+"/r.policy", "", false)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgLinkOutside) || p.Detail != "/run/polkit-1/actions/r.policy" {
		t.Errorf("%+v", p)
	}
}

// No rules.d folder in the real round: a .policy file that leads into one is
// outside, though the path unit watches rules.d.
func TestPackagePolicyLinkIntoRulesDIsOutside(t *testing.T) {
	f := newFakeSys(t)
	f.install("fw", "/etc/polkit-1/rules.d/k.policy", policyXML("k.act", "no", "no", "yes"))
	f.link(actionsDir+"/k.policy", "/etc/polkit-1/rules.d/k.policy")
	f.own("fw", actionsDir+"/k.policy", "", false)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgLinkOutside) || p.Detail != "/etc/polkit-1/rules.d/k.policy" {
		t.Errorf("%+v", p)
	}
}

// The skip of an outside .policy file with no yes depends on this: the
// digest D follows the link and hashes the file wherever it is, so a yes
// written into it later changes D, which the run-start comparison sees.
func TestDigestCoversAnOutsidePolicyFile(t *testing.T) {
	root := t.TempDir()
	actions := filepath.Join(root, "usr/share/polkit-1/actions")
	other := filepath.Join(root, "usr/share/other")
	for _, d := range []string{actions, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(other, "n.policy")
	if err := os.WriteFile(file, []byte(policyXML("n.act", "no", "no", "no")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(actions, "n.policy")); err != nil {
		t.Fatal(err)
	}
	digest := func() string {
		d, _, err := Digest(InputsUnder(root), func() int64 { return 0 }, int64(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	before := digest()
	if err := os.WriteFile(file, []byte(policyXML("n.act", "no", "no", "yes")), 0o644); err != nil {
		t.Fatal(err)
	}
	if after := digest(); after == before {
		t.Error("a yes written into the outside file left D as it was")
	}
}

// enableAltWatch makes the link that enables the template's instance for
// /etc/alternatives, in the checker's root.
func enableAltWatch(t *testing.T, c *PkgChecker) {
	t.Helper()
	l := filepath.Join(c.Root, AlternativesWatchLink)
	if err := os.MkdirAll(filepath.Dir(l), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(PolicyWatchUnit, l); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
}

// The instance for /etc/alternatives must be enabled too: the template alone,
// or a link that is not one, does not count.
func TestJudgeLinksAlternativesNeedTheInstanceEnabled(t *testing.T) {
	_, c := altFixture(t)
	c.AltWatched = nil
	unit := filepath.Join(c.Root, PolicyWatchUnit)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Path]\nPathChanged=%f\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c.altWatched() {
		t.Fatal("the template alone counted")
	}
	l := filepath.Join(c.Root, AlternativesWatchLink)
	if err := os.MkdirAll(filepath.Dir(l), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if c.altWatched() {
		t.Fatal("a regular file in place of the link counted")
	}
	os.Remove(l)
	enableAltWatch(t, c)
	if !c.altWatched() {
		t.Fatal("the enabled instance did not count")
	}
}
