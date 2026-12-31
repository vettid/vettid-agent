//go:build linux

package checker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/polkitscan"
	"github.com/vettid/vettid-agent/internal/readlog"
)

func realPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type readerCase struct {
	name   string
	read   func()
	change func()
	want   string
}

// readerCases are the readers of the pass, each with what it reads, a change
// to a path it noted, and that path, over a tree under a fresh root; reset
// puts the tree back as it was.
func readerCases(t *testing.T) (cases []readerCase, reset func()) {
	// a short path: a unix socket's path is limited to about 100 bytes, which
	// the folder of a test with a long name does not leave room for
	short, err := os.MkdirTemp("/tmp", "rc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	root := realPath(t, short)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	actions := filepath.Join(root, "usr/share/polkit-1/actions")
	rules := filepath.Join(root, "etc/polkit-1/rules.d")
	must(os.MkdirAll(actions, 0o755))
	must(os.MkdirAll(rules, 0o755))
	policy := filepath.Join(actions, "a.policy")
	must(os.WriteFile(policy, []byte("<a/>"), 0o644))
	must(os.Symlink("a.policy", filepath.Join(actions, "b.policy")))
	rule := filepath.Join(rules, "50.rules")
	must(os.WriteFile(rule, []byte("// x\n"), 0o644))
	in := InputsUnder(root)

	return []readerCase{
			{"the userdb view's folders", func() {
				must(os.MkdirAll(filepath.Join(root, "view/userdb"), 0o700))
				old := viewRootUID
				viewRootUID = uint32(os.Geteuid())
				defer func() { viewRootUID = old }()
				_ = checkUserdbView(filepath.Join(root, "view/userdb"))
			}, func() { must(os.Chmod(filepath.Join(root, "view"), 0o755)) }, filepath.Join(root, "view")},
			{"a listed userdb socket", func() {
				must(os.MkdirAll(filepath.Join(root, "sock"), 0o755))
				l, err := net.Listen("unix", filepath.Join(root, "sock/io.systemd.DynamicUser"))
				switch {
				case err == nil: // read again by the next run: it is there
					l.(*net.UnixListener).SetUnlinkOnClose(false)
					defer l.Close()
				case !errors.Is(err, unix.EADDRINUSE):
					t.Fatalf("the socket can't be made: %v", err)
				}
				_ = sawSocket(filepath.Join(root, "sock"), "io.systemd.DynamicUser", []string{"io.systemd.DynamicUser"})
			}, func() {
				must(os.Remove(filepath.Join(root, "sock/io.systemd.DynamicUser")))
				must(os.WriteFile(filepath.Join(root, "sock/io.systemd.DynamicUser"), nil, 0o644))
			}, filepath.Join(root, "sock/io.systemd.DynamicUser")},
			{"a userdb entry that is identified", func() {
				must(os.MkdirAll(filepath.Join(root, "ent"), 0o755))
				if _, err := os.Lstat(filepath.Join(root, "ent/io.systemd.Other")); err != nil {
					must(os.WriteFile(filepath.Join(root, "ent/io.systemd.Other"), nil, 0o644))
				}
				_ = entryIdentified(filepath.Join(root, "ent"), "io.systemd.Other")
			}, func() {
				must(os.Remove(filepath.Join(root, "ent/io.systemd.Other")))
				must(os.Symlink("x", filepath.Join(root, "ent/io.systemd.Other")))
			}, filepath.Join(root, "ent/io.systemd.Other")},
			{"the presence of a path", func() { _ = presence(filepath.Join(root, "etc/maybe")) }, func() {
				must(os.WriteFile(filepath.Join(root, "etc/maybe"), nil, 0o644))
			}, filepath.Join(root, "etc/maybe")},
			{"a polkit base folder", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() {
				must(os.MkdirAll(in.Folders[1], 0o755)) // /run/polkit-1 under the root: not there at the read
			}, in.Folders[1]},
			{"a link in the rules folder", func() {
				_ = os.Symlink("50.rules", filepath.Join(rules, "link.rules")) // read again by the next run
				f, err := polkitscan.OSSource{}.OpenDir(rules)
				must(err)
				defer f.Close()
				_, _ = f.ReadFile("link.rules", 1<<20)
			}, func() { must(os.WriteFile(rule, []byte("// other\n"), 0o644)) }, rule},
			{"the account file of the subgid scan", func() {
				must(os.WriteFile(filepath.Join(root, "etc/subgid"), []byte("member:100000:65536\n"), 0o644))
				_, _ = LoadSubgid(filepath.Join(root, "etc/subgid"), filepath.Join(root, "etc/passwd"), 1000)
			}, func() {
				must(os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("member:x:1000:1000::/:/bin/sh\n"), 0o644))
			}, filepath.Join(root, "etc/passwd")},
			{"a group folder behind a link", func() {
				must(os.MkdirAll(filepath.Join(root, "etc/userdb-real"), 0o755))
				_ = os.Symlink("userdb-real", filepath.Join(root, "etc/userdb")) // read again by the next run
				if _, err := groupDirNames(filepath.Join(root, "etc/userdb")); err != nil {
					t.Fatal(err)
				}
			}, func() {
				must(os.WriteFile(filepath.Join(root, "etc/userdb-real/x.user"), nil, 0o644))
			}, filepath.Join(root, "etc/userdb")},
			{"a group folder that is not there", func() {
				if _, err := groupDirNames(filepath.Join(root, "etc/userdb")); err != nil {
					t.Fatal(err)
				}
			}, func() {
				must(os.MkdirAll(filepath.Join(root, "etc/userdb"), 0o755))
			}, filepath.Join(root, "etc/userdb")},
			{"the link target's steps", func() { _, _ = resolveTarget(filepath.Join(actions, "b.policy"), "a.policy") }, func() {
				must(os.Remove(policy))
				must(os.Symlink("elsewhere", policy)) // a step that is a link now
			}, policy},
			{"the link target's folder", func() { _, _ = resolveTarget(filepath.Join(actions, "b.policy"), "a.policy") }, func() {
				must(os.RemoveAll(actions + "-x"))
				must(os.Rename(actions, actions+"-x"))
				must(os.Symlink(actions+"-x", actions))
			}, actions},
			{"rpm's merged-/usr aliases", func() {
				must(os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755))
				_ = os.Symlink("usr/bin", filepath.Join(root, "bin"))
				(&Rpm{Root: root}).canon()
			}, func() {
				must(os.Remove(filepath.Join(root, "bin")))
				must(os.Mkdir(filepath.Join(root, "bin"), 0o755))
			}, filepath.Join(root, "bin")},
			{"D's file", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() { must(os.WriteFile(policy, []byte("<b/>"), 0o644)) }, policy},
			{"D's folder listing", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() { must(os.WriteFile(filepath.Join(actions, "new.policy"), nil, 0o644)) }, actions},
			{"D's link target", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() {
				must(os.Remove(filepath.Join(actions, "b.policy")))
				must(os.Symlink("new.policy", filepath.Join(actions, "b.policy")))
			}, filepath.Join(actions, "b.policy")},
			{"the scan of the rules", func() {
				f, err := polkitscan.OSSource{}.OpenDir(rules)
				must(err)
				defer f.Close()
				if _, err := f.Names(); err != nil {
					t.Fatal(err)
				}
				_, _ = f.ReadFile("50.rules", 1<<20) // refused as not root's here: noted before it is judged
			}, func() { must(os.WriteFile(rule, []byte("// y\n"), 0o644)) }, rule},
			{"the scan's folder listing", func() {
				f, err := polkitscan.OSSource{}.OpenDir(rules)
				must(err)
				defer f.Close()
				if _, err := f.Names(); err != nil {
					t.Fatal(err)
				}
			}, func() { must(os.WriteFile(filepath.Join(rules, "60.rules"), nil, 0o644)) }, rules},
			{"a group source's folder", func() {
				must(os.MkdirAll(filepath.Join(root, "etc/userdb"), 0o755))
				if _, err := groupDirNames(filepath.Join(root, "etc/userdb")); err != nil {
					t.Fatal(err)
				}
			}, func() {
				must(os.WriteFile(filepath.Join(root, "etc/userdb/x.user"), nil, 0o644))
			}, filepath.Join(root, "etc/userdb")},
			{"nsswitch.conf", func() { _, _ = readRegularFile(filepath.Join(root, "etc/nsswitch.conf"), 1<<16) }, func() {
				must(os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte("group: files\n"), 0o644))
			}, filepath.Join(root, "etc/nsswitch.conf")},
			{"a package-owned file", func() { _, _, _, _, err := digestFile(context.Background(), policy, "sha256", false); must(err) }, func() { must(os.WriteFile(policy, []byte("<c/>"), 0o644)) }, policy},
		}, func() {
			if fi, err := os.Lstat(actions); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				must(os.Remove(actions))
				must(os.Rename(actions+"-x", actions))
			}
			_ = os.Remove(policy)
			for _, d := range []string{"view", "sock", "ent", "etc/maybe", "run/polkit-1", "etc/polkit-1/rules.d/link.rules"} {
				_ = os.RemoveAll(filepath.Join(root, d))
			}
			_ = os.RemoveAll(filepath.Join(root, "bin"))
			_ = os.Remove(policy)
			_ = os.RemoveAll(filepath.Join(root, "etc/userdb-real"))
			_ = os.Remove(filepath.Join(root, "etc/userdb")) // a link
			_ = os.Remove(filepath.Join(root, "etc/passwd"))
			_ = os.Remove(filepath.Join(root, "etc/subgid"))
			must(os.WriteFile(policy, []byte("<a/>"), 0o644))
			must(os.WriteFile(rule, []byte("// x\n"), 0o644))
			_ = os.Remove(filepath.Join(actions, "new.policy"))
			_ = os.Remove(filepath.Join(rules, "60.rules"))
			_ = os.RemoveAll(filepath.Join(root, "etc/userdb"))
			_ = os.Remove(filepath.Join(root, "etc/nsswitch.conf"))
			_ = os.Remove(filepath.Join(actions, "b.policy"))
			must(os.Symlink("a.policy", filepath.Join(actions, "b.policy")))
		}
}

// Each reader of the pass notes what it reads, so that a change made after the
// read (in place, with the folder's time and inode unchanged) is seen at the
// pass's end (RUNTIME §11.4, "Limits of the pass").
func TestReadersNoteWhatTheyRead(t *testing.T) {
	cases, reset := readerCases(t)
	for _, c := range cases {
		reset()
		l := readlog.Start()
		c.read()
		if got := l.Changed(); len(got) != 0 {
			t.Fatalf("%s: changed before the change: %v", c.name, got)
		}
		c.change()
		if got := l.Changed(); !slices.Contains(got, c.want) {
			t.Errorf("%s: %s is not among the changed: %v", c.name, c.want, got)
		}
		l.Stop()
	}
}

// Every reader's noted path, changed once while a pass runs, holds that run:
// no result of it is written, and the pass runs again.
func TestPassIsHeldForEachReaderChange(t *testing.T) {
	cases, reset := readerCases(t)
	for _, c := range cases {
		reset()
		p := newPassT(t, "alpha")
		p.env.Base = func(*Pairing) func(context.Context) AdminPolicy {
			return func(context.Context) AdminPolicy { c.read(); return clearPolicy(hexD) }
		}
		changed := false
		p.env.BeforeWrites = func(context.Context) {
			if !changed {
				changed = true
				c.change()
			}
		}
		onDisk := false
		logf := p.env.Logf
		p.env.Logf = func(format string, a ...any) {
			logf(format, a...)
			if strings.Contains(format, "none is written") {
				_, onDisk = p.admin("alpha")
			}
		}
		p.run()
		if !p.logged("none is written") || p.logged("keeps its parts") && p.rounds <= 2 {
			t.Errorf("%s: the run was not held: %v", c.name, p.logs)
		}
		if onDisk {
			t.Errorf("%s: a result of the held run was written", c.name)
		}
	}
}

// The package records that the pass reads through a descriptor are noted by
// the path of the folder (the descriptor's), here a dpkg-style info folder.
func TestRecordReaderNotesTheFileItReads(t *testing.T) {
	d := realPath(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(d, "x.list"), []byte("/a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	l := Start0(t)
	defer l.Stop()
	if _, err := readRecordAt(int(fd.Fd()), "x.list", 1<<20, uint32(os.Geteuid()), -1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "x.list"), []byte("/b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{filepath.Join(d, "x.list")}) {
		t.Errorf("%v", got)
	}
	// the pass's own files are not noted: admin.json is written by the pass
	if err := os.WriteFile(filepath.Join(d, AdminName), []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(d, AdminName), AdminMode)
	l2 := Start0(t)
	defer l2.Stop()
	_, _ = ReadOwnedFileAt(int(fd.Fd()), AdminName, MaxAdmin, uint32(os.Geteuid()), -1, AdminMode)
	if l2.Len() != 0 {
		t.Errorf("the pass's own file was noted: %d", l2.Len())
	}
}

func Start0(t *testing.T) *readlog.Log {
	t.Helper()
	return readlog.Start()
}

func nowNs() int64 { t, _ := Boottime(); return t }

// The package check notes the package records it reads (a dpkg-style info
// folder: its listing, a package's .list, the status file) and the files,
// folders and links it follows, here the actions folder's listing, a policy
// file and the link through /etc/alternatives, so that a change made while the
// pass runs is seen at its end.
func TestPackageCheckNotesItsRecords(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(f *fakeSys)
		want   string // below the fake root
	}{
		{"a package's list", func(f *fakeSys) { f.write("/var/lib/dpkg/info/fw.list", "/changed\n") }, "/var/lib/dpkg/info/fw.list"},
		{"the info folder's listing", func(f *fakeSys) { f.write("/var/lib/dpkg/info/new.list", "/x\n") }, "/var/lib/dpkg/info"},
		{"the diversions file", func(f *fakeSys) { f.write("/var/lib/dpkg/diversions", "/x\n/y\nfw\n") }, "/var/lib/dpkg/diversions"},
		{"a package's md5sums", func(f *fakeSys) { f.write("/var/lib/dpkg/info/fw.md5sums", "0  x\n") }, "/var/lib/dpkg/info/fw.md5sums"},
		{"the status file", func(f *fakeSys) { f.write("/var/lib/dpkg/status", "Package: other\n") }, "/var/lib/dpkg/status"},
		{"the policy file", func(f *fakeSys) { f.write(actionsDir+"/x.server.choice", "<changed/>") }, actionsDir + "/x.server.choice"},
		{"a link in the actions folder", func(f *fakeSys) {
			_ = os.Remove(filepath.Join(f.root, actionsDir+"/x.policy"))
			f.link(actionsDir+"/x.policy", "x.desktop.choice")
		}, actionsDir + "/x.policy"},
		{"the alternatives link", func(f *fakeSys) {
			_ = os.Remove(filepath.Join(f.root, altDir+"/x.policy"))
			f.link(altDir+"/x.policy", actionsDir+"/x.desktop.choice")
		}, altDir + "/x.policy"},
	} {
		f, ck := altFixture(t)
		f.write("/var/lib/dpkg/status", "Package: fw\nStatus: install ok installed\n")
		l := Start0(t)
		_, files, err := ck.Check(context.Background(), []PkgInput{{Path: actionsDir + "/x.policy", Kind: PkgPolicy, Keep: true, LinkDirs: linkDirsT}})
		if err != nil || len(files) != 1 {
			t.Fatalf("%s: %v %v", c.name, files, err)
		}
		if got := l.Changed(); len(got) != 0 {
			t.Fatalf("%s: changed before the change: %v", c.name, got)
		}
		c.change(f)
		want := realPath(t, f.root) + c.want
		if got := l.Changed(); !slices.Contains(got, want) {
			t.Errorf("%s: %s is not among the changed: %v", c.name, want, got)
		}
		l.Stop()
	}
}

// The rpm database's files are noted by their size, inode and times (they are
// large), and dpkg's journal folder by its listing.
func TestRpmAndDpkgJournalAreNoted(t *testing.T) {
	d := realPath(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(d, rpmDBMain[0]), []byte("db"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	l := Start0(t)
	if _, err := (&Rpm{Owner: uint32(os.Geteuid())}).fingerprint(int(fd.Fd())); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, rpmDBMain[0]), []byte("changed db"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Contains(got, filepath.Join(d, rpmDBMain[0])) {
		t.Errorf("rpm: %v", got)
	}
	l.Stop()

	f := newFakeSys(t)
	f.mkdir("var/lib/dpkg/updates")
	l = Start0(t)
	if err := f.dpkg().quiet(); err != nil {
		t.Fatal(err)
	}
	f.write("/var/lib/dpkg/updates/0001", "x")
	if got := l.Changed(); !slices.Contains(got, realPath(t, f.root)+"/var/lib/dpkg/updates") {
		t.Errorf("dpkg updates: %v", got)
	}
	l.Stop()

	// an updates folder that is not there is noted by that: one that appears
	// while the pass runs is a change
	f = newFakeSys(t)
	f.mkdir("var/lib/dpkg")
	l = Start0(t)
	if err := f.dpkg().quiet(); err != nil {
		t.Fatal(err)
	}
	f.mkdir("var/lib/dpkg/updates")
	if got := l.Changed(); !slices.Contains(got, realPath(t, f.root)+"/var/lib/dpkg/updates") {
		t.Errorf("dpkg updates appearing: %v", got)
	}
	l.Stop()
}

// The package round notes each actions folder's listing, which decides which
// `.policy` files are checked.
func TestPackageRoundNotesTheActionsListing(t *testing.T) {
	f, ck := altFixture(t)
	l := Start0(t)
	defer l.Stop()
	_ = ck.PackageRound(context.Background(), InputsUnder(""), nil)
	f.write(actionsDir+"/extra.policy", "<a/>")
	if got := l.Changed(); !slices.Contains(got, realPath(t, f.root)+actionsDir) {
		t.Errorf("%v", got)
	}
}

// The template of the watch units and the link that enables the instance for
// /etc/alternatives are noted when the package check reads them.
func TestAltWatchedNotesTheUnitAndItsLink(t *testing.T) {
	_, c := altFixture(t)
	c.AltWatched = nil
	unit := filepath.Join(c.Root, PolicyWatchUnit)
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Path]\nPathChanged=%f\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	enableAltWatch(t, c)
	l := Start0(t)
	defer l.Stop()
	if !c.altWatched() {
		t.Fatal("not watched")
	}
	if err := os.WriteFile(unit, []byte("[Path]\nPathChanged=%f\n# x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(c.Root, AlternativesWatchLink)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	got := l.Changed()
	if !slices.Contains(got, realPath(t, filepath.Dir(unit))+"/"+filepath.Base(unit)) || !slices.Contains(got, realPath(t, filepath.Dir(link))+"/"+filepath.Base(link)) {
		t.Errorf("%v", got)
	}
}

// The subgid scan notes the account file by each line's name, uid and gid:
// a member's own real name changed during a pass is no change of what was read.
func TestSubgidScanIgnoresARealNameChange(t *testing.T) {
	d := realPath(t, t.TempDir())
	sg, pw := filepath.Join(d, "subgid"), filepath.Join(d, "passwd")
	if err := os.WriteFile(sg, []byte("member:100000:65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pw, []byte("member:x:1000:1000:Old:/home/member:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := Start0(t)
	defer l.Stop()
	_, _ = LoadSubgid(sg, pw, 1000)
	if err := os.WriteFile(pw, []byte("member:x:1000:1000:A New Name:/home/member:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); len(got) != 0 {
		t.Errorf("%v", got)
	}
	if err := os.WriteFile(pw, []byte("member:x:1001:1000:A New Name:/home/member:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Contains(got, pw) {
		t.Errorf("%v", got)
	}
}

// pacman's reader notes the local database's listing and each package's
// desc, files and mtree, so that a change made while the pass runs is seen at
// its end.
func TestPacmanNotesItsRecords(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(a *fakeArch, dir string)
		want   string // below the package's folder, or "" for the local database
	}{
		{"the local database's listing", func(a *fakeArch, dir string) { a.fs.mkdir("var/lib/pacman/local/other-1") }, ""},
		{"a package's files list", func(a *fakeArch, dir string) { put(a.t, filepath.Join(dir, "files"), "%FILES%\n/changed\n\n") }, "files"},
		{"a package's desc", func(a *fakeArch, dir string) {
			put(a.t, filepath.Join(dir, "desc"), "%NAME%\ngnome\n\n%VERSION%\n2\n\n")
		}, "desc"},
		{"a package's mtree", func(a *fakeArch, dir string) { put(a.t, filepath.Join(dir, "mtree"), "changed") }, "mtree"},
	} {
		a := newFakeArch(t)
		a.install("gnome", "/usr/lib/h", "AAAA")
		dir := filepath.Join(realPath(t, a.fs.root), a.dbRel, "local", "gnome-"+a.pkgs["gnome"].ver)
		l := Start0(t)
		if got := a.one("/usr/lib/h"); got.Status != PkgOK {
			t.Fatalf("%s: %+v", c.name, got)
		}
		if got := l.Changed(); len(got) != 0 {
			t.Fatalf("%s: changed before the change: %v", c.name, got)
		}
		c.change(a, dir)
		want := filepath.Join(dir, c.want)
		if c.want == "" {
			want = filepath.Dir(dir)
		}
		if got := l.Changed(); !slices.Contains(got, want) {
			t.Errorf("%s: %s is not among the changed: %v", c.name, want, got)
		}
		l.Stop()
	}
}
