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

	"golang.org/x/sys/unix"
)

// pacman -Qqo prints only the first owner of what is not a folder, so the
// files lists decide how many owners there are.
func TestPacmanOwnersComeFromTheFilesLists(t *testing.T) {
	// a decoy that sorts first and lists the path: the verdict does not follow it
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.fs.write("/usr/lib/h", "AAAA")
	a.ship("aaa-decoy", "/usr/lib/h", fileLine("/usr/lib/h", "AAAA"))
	if got := a.one("/usr/lib/h"); got.Status != PkgMultiple {
		t.Errorf("decoy first: %+v", got)
	}
	// two owners, the first one's record matching, the second's not
	b := newFakeArch(t)
	b.install("gnome", "/usr/lib/h", "AAAA")
	b.ship("zzz", "/usr/lib/h", fileLine("/usr/lib/h", "BBBB"))
	if got := b.one("/usr/lib/h"); got.Status != PkgMultiple {
		t.Errorf("two owners: %+v", got)
	}
	// -Qqo's one answer must be among those counted
	for name, mutate := range map[string]func(a *fakeArch){
		"pacman names one no list has": func(a *fakeArch) { a.qoOut["/usr/lib/h"] = "stranger\n" },
		"pacman names none, a file is listed": func(a *fakeArch) {
			a.qoRaw["/usr/lib/h"] = qoAnswer{err: "error: No package owns /usr/lib/h\n", code: 1}
		},
		"pacman names one, none lists it": func(a *fakeArch) { a.owners["/usr/lib/h"] = nil; a.qoOut["/usr/lib/h"] = "gnome\n" },
	} {
		t.Run(name, func(t *testing.T) {
			c := newFakeArch(t)
			c.install("gnome", "/usr/lib/h", "AAAA")
			if name == "pacman names one, none lists it" {
				c.pkg("gnome", "1.0-1").files = nil
			}
			mutate(c)
			if got := c.one("/usr/lib/h"); got.Status != PkgStatus(StateDatabase) {
				t.Fatalf("%+v", got)
			}
		})
	}
	// no list has it and pacman agrees: unowned
	d := newFakeArch(t)
	d.fs.write("/usr/lib/h", "AAAA")
	if got := d.one("/usr/lib/h"); got.Status != PkgUnowned {
		t.Errorf("unowned: %+v", got)
	}
}

// A link with two targets recorded by two packages, the first owner alone
// printed by pacman.
func TestPacmanLinkWithTwoOwnersAndTwoTargets(t *testing.T) {
	a := newFakeArch(t)
	a.install("zed", "/usr/lib/real", "R")
	a.installLink("zed", "/usr/lib/l", "real")
	a.ship("aaa", "/usr/lib/l", "./usr/lib/l type=link link=other")
	if got := a.one("/usr/lib/l"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
}

// A packaged folder replaced by a link: pacman says no package owns it, the
// files list has it as a folder, and the link is a change.
func TestPacmanFolderReplacedByALink(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/real", "R")
	a.installDir("filesystem", "/usr/lib/d")
	os.Remove(filepath.Join(a.fs.root, "usr/lib/d"))
	a.fs.link("/usr/lib/d", "real")
	a.qoRaw["/usr/lib/d"] = qoAnswer{err: "error: No package owns /usr/lib/d\n", code: 1}
	got := a.one("/usr/lib/d")
	if got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
	// the folder as shipped passes through
	b := newFakeArch(t)
	b.install("gnome", "/usr/lib/d/f", "F")
	b.installDir("filesystem", "/usr/lib/d")
	if got := b.one("/usr/lib/d/f"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	// a path pacman doesn't name that a list has as a file is a doubt
	c := newFakeArch(t)
	c.install("gnome", "/usr/lib/f", "F")
	c.qoRaw["/usr/lib/f"] = qoAnswer{err: "error: No package owns /usr/lib/f\n", code: 1}
	if got := c.one("/usr/lib/f"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
}

func TestParseFiles(t *testing.T) {
	want := map[string]bool{"/usr/bin": true, "/usr/bin/x": true, "/etc/a": true}
	got, err := parseFiles([]byte("%FILES%\nusr/\nusr/bin/\nusr/bin/x\n\n%BACKUP%\netc/a\tabc\n\n"), want)
	if err != nil || len(got) != 2 || !got["/usr/bin"] || got["/usr/bin/x"] {
		t.Fatalf("%v %v", got, err)
	}
	// the folder flag is kept whatever the order of the two spellings
	for _, in := range []string{"%FILES%\nusr/bin/\nusr/bin\n", "%FILES%\nusr/bin\nusr/bin/\n"} {
		if got, err := parseFiles([]byte(in), want); err != nil || !got["/usr/bin"] {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	// empty lines between sections, and a list with no end line
	if got, err := parseFiles([]byte("\n%BACKUP%\n\n\n%FILES%\nusr/bin/x"), want); err != nil || got["/usr/bin/x"] {
		t.Errorf("blank lines: %v %v", got, err)
	}
	if got, err := parseFiles(nil, want); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	for name, in := range map[string]string{
		"before a header":     "usr/bin\n",
		"a leading slash":     "%FILES%\n/usr/bin\n",
		"unclean":             "%FILES%\nusr//bin\n",
		"dot dot":             "%FILES%\nusr/../bin\n",
		"dot dot first":       "%FILES%\n../x\n",
		"only a slash":        "%FILES%\n/\n",
		"two lists":           "%FILES%\nusr/\n\n%FILES%\nusr/\n",
		"two backups":         "%FILES%\nusr/\n\n%BACKUP%\n\n%BACKUP%\n",
		"a header inside":     "%FILES%\n%DOC%\nusr/bin/x\n",
		"a header last":       "%FILES%\nusr/bin/x\n%DOC%\n",
		"a backup header":     "%FILES%\nusr/\n\n%BACKUP%\n%DOC%\n",
		"after the end":       "%FILES%\nusr/\n\nusr/bin/x\n",
		"another section":     "%FILES%\nusr/\n\n%DOC%\nx\n",
		"data after a backup": "%FILES%\nusr/\n\n%BACKUP%\netc/a\tabc\n\netc/b\n",
		"dot":                 "%FILES%\n./\n",
	} {
		if _, err := parseFiles([]byte(in), want); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// A files list that can't be read (or is missing, too big, or not in the
// format) in any entry means no path's owners can be counted: every path is
// not checked (pkg_database), the unrelated ones too. An unreadable desc only
// loses the entry's name: a doubt for a package whose name prefixes its
// folder.
func TestPacmanFilesListThatCannotBeRead(t *testing.T) {
	setup := func(t *testing.T) (*fakeArch, *PkgChecker, string) {
		a := newFakeArch(t)
		a.install("foo", "/usr/lib/f", "F")
		a.install("baz", "/usr/lib/z", "Z")
		a.extraLocal["foo-3.0-1"] = descFiles("other", "3.0-1") // a readable one is no doubt for foo
		c := a.checker()
		return a, c, filepath.Join(a.fs.root, a.dbRel, "local/foo-3.0-1")
	}
	for name, mutate := range map[string]func(d string){
		"mode":      func(d string) { os.Chmod(filepath.Join(d, "files"), 0o600) },
		"missing":   func(d string) { os.Remove(filepath.Join(d, "files")) },
		"malformed": func(d string) { put(t, filepath.Join(d, "files"), "%FILES%\n/usr/x\n") },
		"too big": func(d string) { // a valid list one byte past 64 MiB
			f := filepath.Join(d, "files")
			put(t, f, "%FILES%\n")
			if err := os.Truncate(f, 64<<20+1); err != nil {
				t.Fatal(err)
			}
		},
		"folder open to others": func(d string) { os.Chmod(d, 0o777) },
		"a section name inside the list": func(d string) { // a "%X%" ahead of a path other packages list too
			put(t, filepath.Join(d, "files"), "%FILES%\n%DOC%\nusr/lib/f\n\n")
		},
		"data after the empty line": func(d string) {
			put(t, filepath.Join(d, "files"), "%FILES%\nusr/lib/q\n\nusr/lib/f\n")
		},
		"another section": func(d string) { put(t, filepath.Join(d, "files"), "%FILES%\nusr/lib/q\n\n%DOC%\nusr/lib/f\n") },
	} {
		t.Run(name, func(t *testing.T) {
			_, c, d := setup(t)
			mutate(d)
			_, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}, {Path: "/usr/lib/z"}})
			if err == nil || errors.Is(err, ErrPkgNone) || pkgErrCode(err) != "pkg_database:foo-3.0-1" {
				t.Fatalf("%v %q", err, pkgErrCode(err))
			}
			var ee *PkgEntryError
			if !errors.As(err, &ee) || !strings.Contains(err.Error(), "foo-3.0-1") {
				t.Fatalf("the text does not name the entry: %v", err)
			}
		})
	}
	for name, mutate := range map[string]func(d string){
		"desc mode":      func(d string) { os.Chmod(filepath.Join(d, "desc"), 0o600) },
		"desc malformed": func(d string) { put(t, filepath.Join(d, "desc"), "junk\n") },
		"desc missing":   func(d string) { os.Remove(filepath.Join(d, "desc")) },
	} {
		t.Run(name, func(t *testing.T) {
			_, c, d := setup(t)
			mutate(d)
			_, got, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}, {Path: "/usr/lib/z"}})
			if err != nil {
				t.Fatal(err)
			}
			if got[0].Status != PkgStatus(StateDatabase) || got[1].Status != PkgOK {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// An entry whose desc can't be read but whose files list reads is still a
// possible owner, with no name: if it lists the path that is a second owner.
func TestPacmanEntryWithUnreadableDescStillCountsAsAnOwner(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.install("baz", "/usr/lib/z", "Z")
	a.installLink("foo", "/usr/lib/real-l", "f")
	a.extraLocal["zzz-1-1"] = map[string]string{"desc": "junk\n", "files": "%FILES%\nusr/lib/f\nusr/lib/real-l\n\n"}
	got := a.check(PkgInput{Path: "/usr/lib/f"}, PkgInput{Path: "/usr/lib/z"}, PkgInput{Path: "/usr/lib/real-l"})
	if got[0].Status != PkgMultiple {
		t.Errorf("a file the nameless entry lists: %+v", got[0])
	}
	if got[1].Status != PkgOK {
		t.Errorf("another: %+v", got[1])
	}
	// a link it lists: its target is unknown
	if got[2].Status != PkgStatus(StateDatabase) {
		t.Errorf("a link: %+v", got[2])
	}
}

// An install and a removal between the two lock probes change the local
// folder's times: the database changed.
func TestPacmanLocalFolderChangedDuringTheRead(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	local := filepath.Join(a.fs.root, a.dbRel, "local")
	a.onRun = func(n int) {
		if n == 5 { // the last question of the reading
			time.Sleep(30 * time.Millisecond) // past the clock's grain
			os.Mkdir(filepath.Join(local, "tmp-1"), 0o755)
			os.Remove(filepath.Join(local, "tmp-1"))
		}
	}
	_, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if !errors.Is(err, ErrPkgLocked) || pkgErrCode(err) != CodePkgLocked || !strings.Contains(err.Error(), "local") {
		t.Fatalf("%v", err)
	}
	// a change of the folder's ctime alone (a chmod to the same mode)
	b := newFakeArch(t)
	b.install("gnome", "/usr/lib/h", "AAAA")
	c2 := b.checker()
	b.onRun = func(n int) {
		if n == 5 {
			time.Sleep(30 * time.Millisecond)
			os.Chmod(filepath.Join(b.fs.root, b.dbRel, "local"), 0o755)
		}
	}
	if _, _, err := c2.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("ctime: %v", err)
	}
	// and a read with no change is fine
	a.onRun = nil
	if _, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err != nil || files[0].Status != PkgOK {
		t.Fatalf("%v %+v", err, files)
	}
}

func TestPacmanUnknownMtreeTypeAtALinkStep(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/real", "R")
	a.fs.link("/usr/lib/l", "real")
	a.ship("gnome", "/usr/lib/l", "./usr/lib/l type=socket")
	if got := a.one("/usr/lib/l"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanQqoAnswerForms(t *testing.T) {
	good := "error: No package owns /usr/lib/h\n"
	for name, tc := range map[string]struct {
		ans  qoAnswer
		none bool // is "unowned"
	}{
		"the message":                   {qoAnswer{err: good, code: 1}, true},
		"the message among other lines": {qoAnswer{err: "warning: x\n" + good, code: 1}, true},
		"another message, exit 1":       {qoAnswer{err: "error: database is locked\n", code: 1}, false},
		"the words inside a line":       {qoAnswer{err: "warning: No package owns /usr/lib/h or not\n", code: 1}, false},
		"the message with a prefix":     {qoAnswer{err: "xerror: No package owns /usr/lib/h\n", code: 1}, false},
		"the message for another path":  {qoAnswer{err: "error: No package owns /usr/lib/hh\n", code: 1}, false},
		"the message, exit 2":           {qoAnswer{err: good, code: 2}, false},
		"the message, exit 0":           {qoAnswer{err: good, code: 0}, false},
		"the message and an owner":      {qoAnswer{out: "gnome\n", err: good, code: 1}, false},
		"exit 1 and nothing":            {qoAnswer{code: 1}, false},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.fs.write("/usr/lib/h", "AAAA")
			a.qoRaw["/usr/lib/h"] = tc.ans
			p := a.pacman()
			m, err := p.Lookup(context.Background(), []string{"/usr/lib/h"})
			if tc.none && (err != nil || len(m) != 0) {
				t.Fatalf("%v %v", m, err)
			}
			if !tc.none && err == nil {
				t.Fatalf("%v", m)
			}
		})
	}
}

func TestPacmanQVersionAnswerForms(t *testing.T) {
	for name, ans := range map[string]qoAnswer{
		"exit 1 with the line": {out: "gnome 1.0-1\n", code: 1},
		"another name":         {out: "other 1.0-1\n"},
		"no newline":           {out: "gnome 1.0-1"},
		"an extra field":       {out: "gnome 1.0-1 x\n"},
		"no version":           {out: "gnome \n"},
		"two lines":            {out: "gnome 1.0-1\ngnome 1.0-1\n"},
		"nothing":              {out: ""},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			a.install("baz", "/usr/lib/z", "Z")
			a.qRaw["gnome"] = ans
			got := a.check(PkgInput{Path: "/usr/lib/h"}, PkgInput{Path: "/usr/lib/z"})
			if got[0].Status != PkgStatus(StateDatabase) || got[1].Status != PkgOK {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// A path that isn't clean and plain is never put to pacman.
func TestPacmanUncleanPathsAreNotAsked(t *testing.T) {
	a := newFakeArch(t)
	p := a.pacman()
	m, err := p.Lookup(context.Background(), []string{"/usr/lib/../x", "rel", "/usr/lib//x", "/usr/lib/x/", "/usr/lib/c\x01", "", "/usr/./x"})
	if err != nil || len(m) != 0 {
		t.Fatalf("%v %v", m, err)
	}
	for _, l := range a.log {
		if strings.Contains(l, "-Qqo") {
			t.Fatalf("asked: %s", l)
		}
	}
	// a clean one is
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(a.log, "|"), "-Qqo /usr/lib/x") {
		t.Fatal("a clean path was not asked")
	}
}

// Only a regular file's record has a digest to match.
func TestPacmanDigestOnANonFileEntryIsNotUsed(t *testing.T) {
	for _, line := range []string{
		"./usr/lib/h type=dir size=4 sha256digest=" + sha("AAAA"),
		"./usr/lib/h type=link link=x size=4 sha256digest=" + sha("AAAA"),
	} {
		a := newFakeArch(t)
		a.fs.write("/usr/lib/h", "AAAA")
		a.ship("gnome", "/usr/lib/h", line)
		if got := a.one("/usr/lib/h"); got.Status != PkgNoDigest {
			t.Errorf("%s: %+v", line, got)
		}
	}
}

func TestPacmanLocalEntryLimit(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.install("baz", "/usr/lib/z", "Z")
	p := a.pacman()
	ents, _ := os.ReadDir(filepath.Join(a.fs.root, a.dbRel, "local"))
	n := len(ents) // the version file counts
	p.LocalLimit = n
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/h"}); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	p.LocalLimit = n - 1
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/h"}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("past the limit: %v", err)
	}
}

// The mtree of the owner must be a plain file of the right owner and mode.
func TestPacmanMtreeThatIsNotAFitFile(t *testing.T) {
	for name, mutate := range map[string]func(mt string){
		"a link": func(mt string) {
			os.Rename(mt, mt+".real")
			os.Symlink("mtree.real", mt)
		},
		"a hard link": func(mt string) { os.Link(mt, mt+".twin") },
		"mode 0666":   func(mt string) { os.Chmod(mt, 0o666) },
		"mode 0600":   func(mt string) { os.Chmod(mt, 0o600) },
		"mode 0664":   func(mt string) { os.Chmod(mt, 0o664) },
		"a folder": func(mt string) {
			os.Remove(mt)
			os.Mkdir(mt, 0o755)
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			a.install("baz", "/usr/lib/z", "Z")
			c := a.checker()
			mutate(filepath.Join(a.fs.root, a.dbRel, "local/gnome-1.0-1/mtree"))
			_, got, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}, {Path: "/usr/lib/z"}})
			if err != nil {
				t.Fatal(err)
			}
			if got[0].Status != PkgStatus(StateDatabase) || got[1].Status != PkgOK {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// Things owned by someone else (root only: the test must be able to chown).
func TestRootPacmanFilesOfAnotherOwner(t *testing.T) {
	rootTest(t)
	chown := func(p string) {
		if err := os.Chown(p, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("pacman", func(t *testing.T) {
		a := newFakeArch(t)
		p := a.pacman()
		chown(filepath.Join(a.fs.root, "usr/bin/pacman"))
		if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); err == nil || errors.Is(err, ErrPkgNone) {
			t.Fatalf("%v", err)
		}
	})
	t.Run("pacman-conf", func(t *testing.T) {
		a := newFakeArch(t)
		p := a.pacman()
		chown(filepath.Join(a.fs.root, "usr/bin/pacman-conf"))
		if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); err == nil || errors.Is(err, ErrPkgNone) {
			t.Fatalf("%v", err)
		}
	})
	for _, file := range []string{"mtree", "desc", "files"} {
		t.Run(file, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			a.install("baz", "/usr/lib/z", "Z")
			c := a.checker()
			chown(filepath.Join(a.fs.root, a.dbRel, "local/gnome-1.0-1", file))
			_, got, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}, {Path: "/usr/lib/z"}})
			if file == "files" { // no path's owners can be counted
				if err == nil || pkgErrCode(err) != "pkg_database:gnome-1.0-1" {
					t.Fatalf("%v %q", err, pkgErrCode(err))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got[0].Status != PkgStatus(StateDatabase) || got[1].Status != PkgOK {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// Output past the bound with a non-zero exit is an error, not an answer.
func TestPacmanRunnerOverflowWithAFailingExit(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0o755)
	fs := &fakeSys{t: t, root: root}
	script := func(name, body string) {
		fs.write("/usr/bin/"+name, "#!/bin/sh\n"+body)
		os.Chmod(filepath.Join(root, "usr/bin", name), 0o755)
	}
	fs.mkdir("var/lib/pacman/local")
	script("pacman-conf", "echo /var/lib/pacman/\n")
	script("pacman", "head -c 3000000 /dev/zero | tr '\\0' a\necho \"error: No package owns $2\" >&2\nexit 1\n")
	p := &Pacman{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	if m, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v %v", m, err)
	}
	// stderr too
	// just past the bound, so the program is done writing when the reader gives up
	script("pacman", "echo \"error: No package owns $2\" >&2\nhead -c 1048600 /dev/zero | tr '\\0' a >&2\nexit 1\n")
	p = &Pacman{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	m, err := p.Lookup(context.Background(), []string{"/usr/lib/x"})
	if err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("stderr: %v %v", m, err)
	}
}

// A local database with no entry at all (not even the version file) is empty,
// not unreadable.
func TestPacmanEmptyLocalFolder(t *testing.T) {
	a := newFakeArch(t)
	p := a.pacman()
	os.Remove(filepath.Join(a.fs.root, a.dbRel, "local/ALPM_DB_VERSION"))
	a.fs.write("/usr/lib/x", "x")
	m, err := p.Lookup(context.Background(), []string{"/usr/lib/x"})
	if err != nil || len(m) != 0 {
		t.Fatalf("%v %v", m, err)
	}
}

// An entry folder that can't be opened (not a vanished one) might list any
// path: the read fails. (As root the open can't fail.)
func TestPacmanEntryFolderThatCannotBeOpened(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any folder")
	}
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.extraLocal["zzz-1-1"] = descFiles("zzz", "1-1")
	c := a.checker()
	d := filepath.Join(a.fs.root, a.dbRel, "local/zzz-1-1")
	os.Chmod(d, 0)
	defer os.Chmod(d, 0o755)
	_, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}})
	if err == nil || errors.Is(err, ErrPkgNone) || pkgErrCode(err) != "pkg_database:zzz-1-1" {
		t.Fatalf("%v %q", err, pkgErrCode(err))
	}
}

// A link step whose only owner has an unreadable desc, and lists the path as a
// folder: there is no record to judge it by, so it doesn't pass as "listed".
func TestPacmanLinkStepWhoseOnlyOwnerHasNoName(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/real", "R")
	a.extraLocal["zzz-1-1"] = map[string]string{"desc": "junk\n", "files": "%FILES%\nusr/\nusr/lib/\nusr/lib/d/\n\n"}
	a.fs.link("/usr/lib/d", "real")
	a.qoRaw["/usr/lib/d"] = qoAnswer{err: "error: No package owns /usr/lib/d\n", code: 1}
	got := a.one("/usr/lib/d")
	if got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
}

// The allowlist of a local entry's files and desc: printable ASCII, the line
// feed and the tab, no NUL or CR, lines under 1,023 bytes, a final line feed.
func TestPlainEntryFile(t *testing.T) {
	line := func(n int) string { return strings.Repeat("a", n) }
	for name, in := range map[string]string{
		"a short list":           "%FILES%\nusr/bin/x\n\n",
		"an empty line":          "\n",
		"empty lines":            "%FILES%\n\n\n\n",
		"1,022 bytes":            "%FILES%\n" + line(1022) + "\n\n",
		"every printable byte":   " !\"#$%&'()*+,-./09:;<=>?@AZ[\\]^_`az{|}~\n",
		"the backup separator":   "%BACKUP%\netc/a\tabcdef\n\n",
		"two long lines of 1022": line(1022) + "\n" + line(1022) + "\n",
		"a UTF-8 packager":       "%PACKAGER%\nJos\xc3\xa9 Garc\xc3\xada <j@example.org>\n\n",
		"a UTF-8 path":           "%FILES%\nusr/\xc3\xa9\n\n",
		"every high byte":        "%FILES%\nusr/\x80\x81\xa0\xfe\xff\n\n",
	} {
		if !plainEntryFile([]byte(in)) {
			t.Errorf("%s: refused", name)
		}
	}
	for name, in := range map[string]string{
		"a delete":            "%FILES%\nusr/\x7f\n\n",
		"a NUL":               "%FILES%\nusr/a\x00b\n\n",
		"a CR":                "%FILES%\nusr/a\r\n\n",
		"a CR alone":          "%FILES%\rusr/a\n\n",
		"an escape":           "%FILES%\nusr/\x1b[0m\n\n",
		"a 1,023-byte line":   "%FILES%\n" + line(1023) + "\n\n",
		"a 1,024-byte line":   "%FILES%\n" + line(1024) + "\n\n",
		"a long last line":    line(1023) + "\n",
		"no final newline":    "%FILES%\nusr/bin/x\n\n%BACKUP%",
		"nothing":             "",
		"a long line, no end": "%FILES%\n" + line(2000),
	} {
		if plainEntryFile([]byte(in)) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Each refusal, for files (the whole read fails) and for desc (the entry has
// no name but its files list counts).
func TestPacmanEntryAllowlistThroughTheReader(t *testing.T) {
	line := func(n int) string { return strings.Repeat("a", n) }
	for name, junk := range map[string]string{
		"UTF-8": "a\xc3\xa9b", "high bytes": "a\x80\xff", "DEL": "a\x7fb", "escape": "a\x1bb", "NUL": "a\x00b", "CR": "a\rb", "long line": line(1023), "no final newline": "x", "boundary ok": line(1022),
	} {
		okCase := name == "boundary ok" || name == "UTF-8" || name == "high bytes"
		body := func(head string) string {
			s := head + junk + "\n\n"
			if name == "no final newline" {
				return strings.TrimRight(s, "\n")
			}
			return s
		}
		mk := func(files, desc string) *fakeArch {
			a := newFakeArch(t)
			a.install("foo", "/usr/lib/f", "F")
			a.install("baz", "/usr/lib/z", "Z")
			a.extraLocal["zzz-1-1"] = map[string]string{"files": files, "desc": desc}
			return a
		}
		goodDesc := "%NAME%\nzzz\n\n%VERSION%\n1-1\n\n"
		t.Run("files "+name, func(t *testing.T) {
			a := mk(body("%FILES%\nusr/lib/q\n"), goodDesc)
			_, _, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}})
			if okCase {
				if err != nil {
					t.Fatalf("%v", err)
				}
				return
			}
			if pkgErrCode(err) != "pkg_database:zzz-1-1" {
				t.Fatalf("%v", err)
			}
		})
		t.Run("desc "+name, func(t *testing.T) {
			a := mk("%FILES%\nusr/lib/f\n\n", body(goodDesc+"%DESC%\n")) // its list has foo's file
			p := a.pacman()
			lfd, err := p.chain("var", "lib", "pacman", "local").Open()
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(lfd)
			ix, err := p.readLocal(context.Background(), lfd, map[string]bool{"/usr/lib/f": true})
			if err != nil {
				t.Fatal(err)
			}
			named := len(ix.byName["zzz"])
			if okCase != (named == 1) {
				t.Fatalf("named entries: %d", named)
			}
			// named or not, its files list counts as an owner
			if len(ix.claims["/usr/lib/f"]) != 2 {
				t.Fatalf("%v", ix.claims)
			}
		})
	}
}

// The seam of the differential is a variable that turns the allowlist off.
func TestPacmanAllowlistSeam(t *testing.T) {
	if !pacmanAllowlist {
		t.Fatal("the allowlist is off")
	}
	defer func() { pacmanAllowlist = true }()
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.extraLocal["zzz-1-1"] = map[string]string{"files": "%FILES%\nusr/lib/f\x00\n\n", "desc": "%NAME%\nzzz\n\n%VERSION%\n1-1\n\n"}
	c := a.checker()
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}}); err == nil {
		t.Fatal("a files list with a NUL was read")
	}
	pacmanAllowlist = false
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}}); err != nil {
		t.Fatalf("with the allowlist off: %v", err)
	}
}

// libalpm names an entry by its folder: a desc that says another name or
// version is not trusted, and the entry has no name (its files list counts).
func TestPacmanDescThatDisagreesWithItsFolder(t *testing.T) {
	for name, desc := range map[string]string{
		"another name":    "%NAME%\nyyy\n\n%VERSION%\n1-1\n\n",
		"another version": "%NAME%\nzzz\n\n%VERSION%\n2-1\n\n",
		"agrees":          "%NAME%\nzzz\n\n%VERSION%\n1-1\n\n",
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("foo", "/usr/lib/f", "F")
			a.extraLocal["zzz-1-1"] = map[string]string{"files": "%FILES%\nusr/lib/f\n\n", "desc": desc}
			p := a.pacman()
			lfd, err := p.chain("var", "lib", "pacman", "local").Open()
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(lfd)
			ix, err := p.readLocal(context.Background(), lfd, map[string]bool{"/usr/lib/f": true})
			if err != nil {
				t.Fatal(err)
			}
			if named := len(ix.byName["zzz"]) + len(ix.byName["yyy"]); (name == "agrees") != (named == 1) {
				t.Fatalf("named entries: %d", named)
			}
			if len(ix.claims["/usr/lib/f"]) != 2 {
				t.Fatalf("%v", ix.claims)
			}
		})
	}
}

// A package with no files has a zero-byte files list (pacman writes it so):
// it lists nothing and is accepted. A zero-byte desc is refused.
func TestPacmanZeroByteFilesIsAcceptedAndZeroByteDescIsNot(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.extraLocal["base-3-3"] = map[string]string{"desc": "%NAME%\nbase\n\n%VERSION%\n3-3\n\n", "files": ""}
	p := a.pacman()
	if b, err := os.ReadFile(filepath.Join(a.fs.root, a.dbRel, "local/base-3-3/files")); err != nil || len(b) != 0 {
		t.Fatalf("the fixture is not zero bytes: %q %v", b, err)
	}
	lfd, err := p.chain("var", "lib", "pacman", "local").Open()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(lfd)
	ix, err := p.readLocal(context.Background(), lfd, map[string]bool{"/usr/lib/f": true})
	if err != nil || ix.filesBad != "" {
		t.Fatalf("a zero-byte files list was refused: %q %v", ix.filesBad, err)
	}
	if len(ix.byName["base"]) != 1 || len(ix.bad) != 0 {
		t.Fatalf("%v %v", ix.byName["base"], ix.bad)
	}
	// and a check over the whole database passes
	if got := a.one("/usr/lib/f"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	// a zero-byte desc: the entry has no name, its (empty) files list counts nothing
	b := newFakeArch(t)
	b.install("foo", "/usr/lib/f", "F")
	b.extraLocal["base-3-3"] = map[string]string{"desc": "", "files": ""}
	p = b.pacman()
	lfd2, err := p.chain("var", "lib", "pacman", "local").Open()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(lfd2)
	ix, err = p.readLocal(context.Background(), lfd2, map[string]bool{"/usr/lib/f": true})
	if err != nil || ix.filesBad != "" || len(ix.byName["base"]) != 0 || len(ix.bad) != 1 {
		t.Fatalf("%q %v %v %v", ix.filesBad, err, ix.byName, ix.bad)
	}
	// reasons name no content
	for in, want := range map[string]string{"": "empty", "ab": "no final newline", "a\x00b\n": "byte 0x00 at offset 1 (line 1)",
		"x\ny\x7f\n": "byte 0x7f at offset 3 (line 2)", "a\xc3\xa9\n": "", strings.Repeat("a", 1023) + "\n": "line 1 is 1023 bytes", "\n": ""} {
		if got := plainEntryReason([]byte(in)); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
