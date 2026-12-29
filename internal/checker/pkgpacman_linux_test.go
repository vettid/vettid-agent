//go:build linux

package checker

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeArch is a system under a temp root with a pacman local database:
// packages with a desc, a files list and a gzip mtree, and a fake pacman and
// pacman-conf behind the backend's Run seam.
type fakeArch struct {
	t      *testing.T
	fs     *fakeSys
	pkgs   map[string]*archPkg
	owners map[string][]string // path: the packages that list it
	dirs   map[string]bool     // paths that are folders: -Qqo prints every owner of those, the first of the rest, as pacman does
	log    []string            // every program run, as "<base> <args>"
	qoRaw  map[string]qoAnswer // a path: what -Qqo says instead
	qRaw   map[string]qoAnswer // a name: what -Q says instead
	// what the fakes say instead of the truth
	confOut    *string           // pacman-conf DBPath
	version    map[string]string // pacman -Q <name>
	failQo     bool              // pacman -Qqo exits 2
	qoOut      map[string]string // a path: raw -Qqo output
	onRun      func(n int)       // called before the nth program run (from 1)
	mu         sync.Mutex
	runs       int
	dbRel      string
	extraLocal map[string]map[string]string // a folder of the local database: file: content
}

// qoAnswer is a program's answer, as the fake gives it.
type qoAnswer struct {
	out, err string
	code     int
}

type archPkg struct {
	name, ver string
	mtree     []string // lines after "#mtree"
	noMtree   bool
	rawMtree  []byte   // written as is when not nil (not gzipped by the fake)
	desc      string   // overrides the generated desc
	files     []string // the files list's paths, a folder's with a trailing slash
	backup    string   // a line of the %BACKUP% section
}

func newFakeArch(t *testing.T) *fakeArch {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	return newFakeArchOn(t, &fakeSys{t: t, root: root, pkgs: map[string][]string{}, sums: map[string][]string{}, status: map[string]string{}, conf: map[string][]string{}})
}

// newFakeArchOn puts the pacman system on fs's root.
func newFakeArchOn(t *testing.T, fs *fakeSys) *fakeArch {
	t.Helper()
	root := fs.root
	a := &fakeArch{t: t, fs: fs, pkgs: map[string]*archPkg{}, owners: map[string][]string{}, dirs: map[string]bool{}, qoRaw: map[string]qoAnswer{}, qRaw: map[string]qoAnswer{}, version: map[string]string{},
		qoOut: map[string]string{}, dbRel: "var/lib/pacman", extraLocal: map[string]map[string]string{}}
	for _, p := range []string{"usr/bin/pacman", "usr/bin/pacman-conf"} {
		fs.write("/"+p, "#!/bin/sh\n")
		if err := os.Chmod(filepath.Join(root, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fs.mkdir(a.dbRel + "/local")
	a.flush()
	return a
}

func (a *fakeArch) pkg(name, ver string) *archPkg {
	p := a.pkgs[name]
	if p == nil {
		p = &archPkg{name: name, ver: ver}
		a.pkgs[name] = p
	}
	return p
}

// mtreeEscape spells a name as pacman's mtree does (\ooo for what is not
// plain).
func mtreeEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c <= ' ' || c == '\\' || c == 0x7f || c >= 0x80 {
			fmt.Fprintf(&b, "\\%03o", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func fileLine(p, content string) string {
	return fmt.Sprintf("./%s time=1700000000.0 mode=644 size=%d type=file md5digest=00 sha256digest=%s", mtreeEscape(strings.TrimPrefix(p, "/")), len(content), sha(content))
}

// install writes the file and has pkg ship it with its digest and size.
func (a *fakeArch) install(name, p, content string) {
	a.fs.write(p, content)
	a.ship(name, p, fileLine(p, content))
}

// ship adds a line to name's mtree and makes name an owner of p.
func (a *fakeArch) ship(name, p, line string) {
	pk := a.pkg(name, "1.0-1")
	pk.mtree = append(pk.mtree, line)
	if line != "" {
		a.own(name, p)
	}
	a.flush()
}

func (a *fakeArch) own(name, p string) {
	pk := a.pkg(name, "1.0-1")
	rel := strings.TrimPrefix(p, "/")
	if a.dirs[p] {
		rel += "/"
	}
	has := false
	for _, f := range pk.files {
		has = has || f == rel
	}
	if !has {
		pk.files = append(pk.files, rel)
	}
	for _, o := range a.owners[p] {
		if o == name {
			return
		}
	}
	a.owners[p] = append(a.owners[p], name)
	sort.Strings(a.owners[p])
}

// installDir makes a folder on disk that pkg ships.
func (a *fakeArch) installDir(name, p string) {
	a.fs.mkdir(strings.TrimPrefix(p, "/"))
	a.dirs[p] = true
	a.ship(name, p, fmt.Sprintf("./%s time=1700000000.0 mode=755 type=dir", mtreeEscape(strings.TrimPrefix(p, "/"))))
}

// descFiles is an entry of the local database for a package with no files.
func descFiles(name, ver string) map[string]string {
	return map[string]string{"desc": "%NAME%\n" + name + "\n\n%VERSION%\n" + ver + "\n\n", "files": ""} // pacman writes a zero-byte files list for a package with no files
}

func (a *fakeArch) installLink(name, p, target string) {
	a.fs.link(p, target)
	a.ship(name, p, fmt.Sprintf("./%s time=1700000000.0 mode=777 type=link link=%s", mtreeEscape(strings.TrimPrefix(p, "/")), mtreeEscape(target)))
}

func gz(b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func (a *fakeArch) flush() {
	local := filepath.Join(a.fs.root, a.dbRel, "local")
	os.RemoveAll(local)
	a.fs.mkdir(a.dbRel + "/local")
	put(a.t, filepath.Join(local, "ALPM_DB_VERSION"), "9\n")
	for _, p := range a.pkgs {
		dir := a.dbRel + "/local/" + p.name + "-" + p.ver
		a.fs.mkdir(dir)
		desc := p.desc
		if desc == "" {
			desc = fmt.Sprintf("%%NAME%%\n%s\n\n%%VERSION%%\n%s\n\n%%DESC%%\nx\n\n%%PACKAGER%%\nsomebody\n\n", p.name, p.ver)
		}
		put(a.t, filepath.Join(a.fs.root, dir, "desc"), desc)
		files := "%FILES%\n" + strings.Join(p.files, "\n") + "\n\n"
		if p.backup != "" {
			files += "%BACKUP%\n" + p.backup + "\n\n"
		}
		if len(p.files) == 0 && p.backup == "" {
			files = "" // pacman writes a zero-byte files list for a package with no files
		}
		put(a.t, filepath.Join(a.fs.root, dir, "files"), files)
		switch {
		case p.rawMtree != nil:
			put(a.t, filepath.Join(a.fs.root, dir, "mtree"), string(p.rawMtree))
		case !p.noMtree:
			put(a.t, filepath.Join(a.fs.root, dir, "mtree"), string(gz([]byte("#mtree\n/set type=file uid=0 gid=0 mode=644\n"+strings.Join(p.mtree, "\n")+"\n"))))
		}
	}
	for dir, files := range a.extraLocal {
		a.fs.mkdir(a.dbRel + "/local/" + dir)
		for n, c := range files {
			put(a.t, filepath.Join(local, dir, n), c)
		}
	}
}

func (a *fakeArch) run(_ context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
	a.mu.Lock()
	a.log = append(a.log, filepath.Base(prog)+" "+strings.Join(args, " "))
	a.runs++
	n := a.runs
	a.mu.Unlock()
	if a.onRun != nil {
		a.onRun(n)
	}
	switch {
	case strings.HasSuffix(prog, "/usr/bin/pacman-conf") && len(args) == 1 && args[0] == "DBPath":
		if a.confOut != nil {
			return []byte(*a.confOut), nil, 0, nil
		}
		return []byte("/" + a.dbRel + "/\n"), nil, 0, nil
	case strings.HasSuffix(prog, "/usr/bin/pacman") && len(args) == 2 && args[0] == "-Qqo":
		if a.failQo {
			return nil, []byte("error: boom"), 2, nil
		}
		if o, ok := a.qoOut[args[1]]; ok {
			return []byte(o), nil, 0, nil
		}
		if r, ok := a.qoRaw[args[1]]; ok {
			return []byte(r.out), []byte(r.err), r.code, nil
		}
		o := a.owners[args[1]]
		if len(o) == 0 {
			return nil, []byte("error: No package owns " + args[1] + "\n"), 1, nil
		}
		if !a.dirs[args[1]] {
			o = o[:1] // pacman prints only the first owner of what is not a folder
		}
		return []byte(strings.Join(o, "\n") + "\n"), nil, 0, nil
	case strings.HasSuffix(prog, "/usr/bin/pacman") && len(args) == 2 && args[0] == "-Q":
		if r, ok := a.qRaw[args[1]]; ok {
			return []byte(r.out), []byte(r.err), r.code, nil
		}
		v := a.version[args[1]]
		if v == "" {
			if p := a.pkgs[args[1]]; p != nil {
				v = p.ver
			}
		}
		if v == "" {
			return nil, []byte("error: package not found"), 1, nil
		}
		return []byte(args[1] + " " + v + "\n"), nil, 0, nil
	}
	return nil, nil, 127, fmt.Errorf("unexpected run %s %v", prog, args)
}

func (a *fakeArch) pacman() *Pacman {
	a.flush()
	return &Pacman{Root: a.fs.root, Owner: uint32(os.Getuid()), LockWait: 300 * time.Millisecond, Poll: 20 * time.Millisecond,
		Now: Boottime, Sleep: sleepCtx, Run: a.run}
}

func (a *fakeArch) checker() *PkgChecker {
	if _, err := os.Lstat(filepath.Join(a.fs.root, polkitdPath)); err != nil {
		a.install("polkit", polkitdPath, "polkitd")
	}
	return &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{a.pacman()}, Polkitd: []string{polkitdPath}}
}

func (a *fakeArch) check(in ...PkgInput) []PkgFile {
	a.t.Helper()
	_, files, err := a.checker().Check(context.Background(), in)
	if err != nil {
		a.t.Fatal(err)
	}
	return files
}

func (a *fakeArch) one(p string) PkgFile {
	a.t.Helper()
	return a.check(PkgInput{Path: p, Kind: PkgHelper})[0]
}

func TestPacmanOwnedAndMatching(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	got := a.one("/usr/lib/h")
	if got.Status != PkgOK || len(got.Records) != 1 || got.Records[0].Digest != sha("AAAA") {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanChangedDigestAndSize(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.fs.write("/usr/lib/h", "AAAB")
	if got := a.one("/usr/lib/h"); got.Status != PkgChanged || got.Records != nil {
		t.Fatalf("digest: %+v", got)
	}
	// the digest is right and the size is not
	a2 := newFakeArch(t)
	a2.fs.write("/usr/lib/h", "AAAA")
	a2.ship("gnome", "/usr/lib/h", strings.Replace(fileLine("/usr/lib/h", "AAAA"), "size=4", "size=5", 1))
	if got := a2.one("/usr/lib/h"); got.Status != PkgChanged {
		t.Fatalf("size: %+v", got)
	}
}

func TestPacmanModificationTimeIsIgnored(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA") // the mtree says time=1700000000.0
	if err := os.Chtimes(filepath.Join(a.fs.root, "usr/lib/h"), time.Unix(1000, 0), time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(a.fs.root, "usr/lib/h"), 0o600); err != nil { // and its mode is not the recorded one
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

// A backup= file (pacman keeps it across upgrades) whose digest differs is
// still changed.
func TestPacmanBackupFileChangedStillCounts(t *testing.T) {
	a := newFakeArch(t)
	a.install("polkit", "/etc/polkit-1/x.conf", "a=1\n")
	a.pkg("polkit", "1.0-1").backup = "etc/polkit-1/x.conf\tabcdef"
	a.fs.write("/etc/polkit-1/x.conf", "a=2\n")
	if got := a.one("/etc/polkit-1/x.conf"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanUnowned(t *testing.T) {
	a := newFakeArch(t)
	a.fs.write("/usr/local/share/x.policy", "x")
	if got := a.one("/usr/local/share/x.policy"); got.Status != PkgUnowned || got.Records != nil {
		t.Fatalf("%+v", got)
	}
}

// A locally built package (makepkg, the AUR) is owned as pacman records it.
func TestPacmanLocallyBuiltPackageIsOwned(t *testing.T) {
	a := newFakeArch(t)
	a.install("yay-bin", "/usr/bin/yay", "yay")
	a.pkg("yay-bin", "1.0-1").desc = "%NAME%\nyay-bin\n\n%VERSION%\n1.0-1\n\n%PACKAGER%\nUnknown Packager\n\n"
	if got := a.one("/usr/bin/yay"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanOddFailuresAreNeverAPass(t *testing.T) {
	for name, mutate := range map[string]func(a *fakeArch){
		"pacman -Qqo fails": func(a *fakeArch) { a.failQo = true },
		"no owner printed":  func(a *fakeArch) { a.qoOut["/usr/lib/h"] = "\n" },
		"no newline":        func(a *fakeArch) { a.qoOut["/usr/lib/h"] = "gnome" },
		"a name that isn't": func(a *fakeArch) { a.qoOut["/usr/lib/h"] = "gnome\n-rf\n" },
		"a name twice":      func(a *fakeArch) { a.qoOut["/usr/lib/h"] = "gnome\ngnome\n" },
		"a name with a bad byte": func(a *fakeArch) {
			a.qoOut["/usr/lib/h"] = "gn\x01ome\n"
		},
		"the DBPath is relative":   func(a *fakeArch) { s := "var/lib/pacman/\n"; a.confOut = &s },
		"the DBPath is not a line": func(a *fakeArch) { s := "/var/lib/pacman/"; a.confOut = &s },
		"the DBPath is unclean":    func(a *fakeArch) { s := "/var/lib/../lib/pacman/\n"; a.confOut = &s },
		"the DBPath is two lines":  func(a *fakeArch) { s := "/var/lib/pacman/\n/x\n"; a.confOut = &s },
		"the DBPath is the root":   func(a *fakeArch) { s := "/\n"; a.confOut = &s },
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			c := a.checker()
			mutate(a)
			_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
			if err == nil || errors.Is(err, ErrPkgNone) {
				t.Fatalf("%v %+v", err, files)
			}
			if pkgErrCode(err) != CodePkgDatabase {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestPacmanPathClaimedByTwoPackages(t *testing.T) {
	a := newFakeArch(t)
	a.install("one", "/usr/lib/h", "AAAA")
	a.ship("two", "/usr/lib/h", fileLine("/usr/lib/h", "AAAA"))
	if got := a.one("/usr/lib/h"); got.Status != PkgMultiple {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanEntryWithNoSha256Digest(t *testing.T) {
	a := newFakeArch(t)
	a.fs.write("/usr/lib/h", "AAAA")
	a.ship("gnome", "/usr/lib/h", "./usr/lib/h time=1.0 mode=644 size=4 type=file md5digest=00")
	if got := a.one("/usr/lib/h"); got.Status != PkgNoDigest || got.Records != nil {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanNoMtreeOrOneThatIsNotAnMtree(t *testing.T) {
	for name, mutate := range map[string]func(p *archPkg){
		"none":            func(p *archPkg) { p.noMtree = true },
		"not gzip":        func(p *archPkg) { p.rawMtree = []byte("#mtree\n./usr/lib/h type=file\n") },
		"empty":           func(p *archPkg) { p.rawMtree = []byte{} },
		"gzip of garbage": func(p *archPkg) { p.rawMtree = gz([]byte("#mtree\n/bogus x=y\n")) },
		"bad name":        func(p *archPkg) { p.rawMtree = gz([]byte("#mtree\n./usr/../lib/h type=file\n")) },
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			a.install("other", "/usr/lib/o", "O")
			mutate(a.pkg("gnome", "1.0-1"))
			got := a.check(PkgInput{Path: "/usr/lib/h"}, PkgInput{Path: "/usr/lib/o"})
			if got[0].Status != PkgStatus(StateDatabase) || got[0].Records != nil {
				t.Errorf("%+v", got[0])
			}
			if got[1].Status != PkgOK { // another package is not touched
				t.Errorf("%+v", got[1])
			}
		})
	}
}

func TestPacmanDuplicateMtreeEntry(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.ship("gnome", "/usr/lib/h", fileLine("/usr/lib/h", "AAAA")) // the same line again
	if got := a.one("/usr/lib/h"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
	// ... and one that differs
	b := newFakeArch(t)
	b.install("gnome", "/usr/lib/h", "AAAA")
	b.ship("gnome", "/usr/lib/h", fileLine("/usr/lib/h", "BBBB"))
	if got := b.one("/usr/lib/h"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanPathInTheOwnersFilesButNotInItsMtree(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.fs.write("/usr/lib/g", "G")
	a.own("gnome", "/usr/lib/g")
	if got := a.one("/usr/lib/g"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanDotSlashAndEscapedNames(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/share/a b/c\\d.policy", "P")
	for _, p := range []string{"/usr/share/a b/c\\d.policy"} {
		if got := a.one(p); got.Status != PkgOK {
			t.Errorf("%s: %+v", p, got)
		}
	}
	// a control byte in a files list is refused: the whole check is not made
	b := newFakeArch(t)
	b.install("gnome", "/usr/share/tab\there/x", "T")
	if _, _, err := b.checker().Check(context.Background(), []PkgInput{{Path: "/usr/share/tab\there/x"}}); err == nil || pkgErrCode(err) != "pkg_database:gnome-1.0-1" {
		t.Errorf("%v", err)
	}
}

func TestPacmanSetDefaultAndOverride(t *testing.T) {
	a := newFakeArch(t)
	a.fs.write("/usr/lib/h", "AAAA")
	a.fs.write("/usr/lib/i", "BBBB")
	a.fs.mkdir("usr/lib/dd")
	// the type comes from /set for h, the second /set changes the default for i
	a.ship("gnome", "/usr/lib/h", "./usr/lib/h size=4 sha256digest="+sha("AAAA"))
	a.ship("gnome", "/usr/lib/i", "/set type=dir\n./usr/lib/dd\n/set type=file\n./usr/lib/i size=4 sha256digest="+sha("BBBB"))
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Errorf("%+v", got)
	}
	if got := a.one("/usr/lib/i"); got.Status != PkgOK {
		t.Errorf("%+v", got)
	}
	// a type the entry gives beats the default: a directory has no digest to match
	b := newFakeArch(t)
	b.fs.write("/usr/lib/h", "AAAA")
	b.ship("gnome", "/usr/lib/h", "./usr/lib/h type=dir")
	if got := b.one("/usr/lib/h"); got.Status != PkgNoDigest {
		t.Errorf("%+v", got)
	}
	// and /unset takes the default away: no type is a doubt
	c := newFakeArch(t)
	c.fs.write("/usr/lib/h", "AAAA")
	c.ship("gnome", "/usr/lib/h", "/unset type\n./usr/lib/h size=4 sha256digest="+sha("AAAA"))
	if got := c.one("/usr/lib/h"); got.Status != PkgStatus(StateDatabase) {
		t.Errorf("%+v", got)
	}
}

func TestPacmanContinuedLine(t *testing.T) {
	a := newFakeArch(t)
	a.fs.write("/usr/lib/h", "AAAA")
	a.ship("gnome", "/usr/lib/h", "./usr/lib/h \\\n    size=4 \\\n    sha256digest="+sha("AAAA"))
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

// Where the name of the package's folder would match by prefix, only the
// desc's %NAME% counts.
func TestPacmanLocalEntryIsFoundByNameNotByPrefix(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.install("foo-bar", "/usr/lib/fb", "FB")
	if got := a.one("/usr/lib/f"); got.Status != PkgOK {
		t.Errorf("foo: %+v", got)
	}
	if got := a.one("/usr/lib/fb"); got.Status != PkgOK {
		t.Errorf("foo-bar: %+v", got)
	}
	// an mtree in a folder named for the package but described as another is not used
	b := newFakeArch(t)
	b.install("foo", "/usr/lib/f", "F")
	b.pkg("foo", "1.0-1").desc = "%NAME%\nfoo-other\n\n%VERSION%\n1.0-1\n\n"
	if got := b.one("/usr/lib/f"); got.Status != PkgStatus(StateDatabase) {
		t.Errorf("a desc of another name: %+v", got)
	}
}

func TestPacmanTwoEntriesWithTheSameName(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.install("bar", "/usr/lib/b", "B")
	// the other entry sorts after the right one, so taking the first would pass
	a.extraLocal["foo-1.0-2"] = descFiles("foo", "1.0-2")
	got := a.check(PkgInput{Path: "/usr/lib/f"}, PkgInput{Path: "/usr/lib/b"})
	if got[0].Status != PkgStatus(StateDatabase) || got[1].Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanEntryThatCannotBeReadMightBeThePackages(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.install("foo-bar", "/usr/lib/fb", "FB")
	a.install("baz", "/usr/lib/z", "Z")
	a.extraLocal["foo-3.0-1"] = map[string]string{"desc": "garbage with no sections", "files": "%FILES%\n\n"}
	got := a.check(PkgInput{Path: "/usr/lib/f"}, PkgInput{Path: "/usr/lib/fb"}, PkgInput{Path: "/usr/lib/z"})
	if got[0].Status != PkgStatus(StateDatabase) || got[1].Status != PkgOK || got[2].Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanInstalledVersionMustBeTheEntrys(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.version["foo"] = "2.0-1"
	if got := a.one("/usr/lib/f"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("%+v", got)
	}
	// the folder is not <name>-<version>
	b := newFakeArch(t)
	b.install("foo", "/usr/lib/f", "F")
	c := b.checker()
	if err := os.Rename(filepath.Join(b.fs.root, b.dbRel, "local/foo-1.0-1"), filepath.Join(b.fs.root, b.dbRel, "local/foo-renamed")); err != nil {
		t.Fatal(err)
	}
	if _, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}}); err != nil || files[0].Status != PkgStatus(StateDatabase) {
		t.Fatalf("%v %+v", err, files)
	}
}

func TestPacmanLinks(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/real", "R")
	a.installLink("gnome", "/usr/lib/l", "real")
	a.installLink("gnome", "/usr/lib/m", "other")
	got := a.one("/usr/lib/l")
	if got.Status != PkgOK || len(got.Records) != 2 || got.Records[0].Link != "real" {
		t.Fatalf("%+v", got)
	}
	// the link's recorded target is not the one on disk
	if err := os.Remove(filepath.Join(a.fs.root, "usr/lib/m")); err != nil {
		t.Fatal(err)
	}
	a.fs.link("/usr/lib/m", "real")
	if got := a.one("/usr/lib/m"); got.Status != PkgChanged {
		t.Errorf("a changed target: %+v", got)
	}
	// a link no package lists
	a.fs.link("/usr/lib/n", "real")
	if got := a.one("/usr/lib/n"); got.Status != PkgUnowned {
		t.Errorf("unlisted: %+v", got)
	}
	// a regular file that shipped as a link has no digest to match
	a.installLink("gnome", "/usr/lib/o", "real")
	os.Remove(filepath.Join(a.fs.root, "usr/lib/o"))
	a.fs.write("/usr/lib/o", "x")
	if got := a.one("/usr/lib/o"); got.Status != PkgNoDigest {
		t.Errorf("a file for a link: %+v", got)
	}
	// a link where a package shipped a regular file
	a.install("gnome", "/usr/lib/f", "F")
	os.Remove(filepath.Join(a.fs.root, "usr/lib/f"))
	a.fs.link("/usr/lib/f", "real")
	if got := a.one("/usr/lib/f"); got.Status != PkgChanged {
		t.Errorf("a link for a file: %+v", got)
	}
}

// A link two packages list is fine when both record the same target; two
// targets are a doubt.
func TestPacmanLinkListedByTwoPackages(t *testing.T) {
	a := newFakeArch(t)
	a.install("one", "/usr/lib/real", "R")
	a.installLink("one", "/usr/lib/l", "real")
	a.ship("two", "/usr/lib/l", "./usr/lib/l type=link link=real")
	if got := a.one("/usr/lib/l"); got.Status != PkgOK {
		t.Fatalf("same target: %+v", got)
	}
	b := newFakeArch(t)
	b.install("one", "/usr/lib/real", "R")
	b.installLink("one", "/usr/lib/l", "real")
	b.ship("two", "/usr/lib/l", "./usr/lib/l type=link link=other")
	if got := b.one("/usr/lib/l"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("two targets: %+v", got)
	}
	// a link in one package and a file in the other
	c := newFakeArch(t)
	c.install("one", "/usr/lib/real", "R")
	c.installLink("one", "/usr/lib/l", "real")
	c.ship("two", "/usr/lib/l", fileLine("/usr/lib/l", "x"))
	if got := c.one("/usr/lib/l"); got.Status != PkgStatus(StateDatabase) {
		t.Fatalf("link and file: %+v", got)
	}
}

func TestPacmanLinkTargetWithEscapes(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/a b", "R")
	a.installLink("gnome", "/usr/lib/l", "a b")
	if got := a.one("/usr/lib/l"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestPacmanMergedUsrLinks(t *testing.T) {
	a := newFakeArch(t)
	a.install("filesystem", "/usr/bin/sh", "sh")
	a.installLink("filesystem", "/bin", "usr/bin")
	got := a.one("/bin/sh")
	if got.Status != PkgOK || len(got.Records) != 2 {
		t.Fatalf("%+v", got)
	}
}

// ---- the lock

func TestPacmanLockFilePresenceIsTheLock(t *testing.T) {
	a := newFakeArch(t)
	p := a.pacman()
	if err := p.WaitLock(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := p.LockFree(); err != nil {
		t.Fatal(err)
	}
	lck := filepath.Join(a.fs.root, a.dbRel, "db.lck")
	put(t, lck, "") // empty, as pacman writes it
	start := time.Now()
	err := p.WaitLock(context.Background())
	if !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "/var/lib/pacman/db.lck") || strings.Contains(err.Error(), a.fs.root) {
		t.Fatalf("%v", err)
	}
	if e := time.Since(start); e < 250*time.Millisecond || e > 5*time.Second {
		t.Fatalf("waited %v", e)
	}
	if err := p.LockFree(); !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "db.lck") {
		t.Fatalf("%v", err)
	}
	// the whole check is not made
	a.install("polkit", polkitdPath, "polkitd")
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{p}, Polkitd: []string{polkitdPath}}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: polkitdPath}}); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
	// a lock file that is a folder or a link is a lock too
	os.Remove(lck)
	if err := os.Symlink("nowhere", lck); err != nil {
		t.Fatal(err)
	}
	if err := p.LockFree(); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("a dangling link: %v", err)
	}
}

func TestPacmanLockHeldThenReleased(t *testing.T) {
	a := newFakeArch(t)
	p := a.pacman()
	p.LockWait = 10 * time.Second
	lck := filepath.Join(a.fs.root, a.dbRel, "db.lck")
	put(t, lck, "")
	done := make(chan error, 1)
	go func() { done <- p.WaitLock(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("returned with the lock held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	os.Remove(lck)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not return after the release")
	}
}

func TestPacmanLockTakenDuringTheReading(t *testing.T) {
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	lck := filepath.Join(a.fs.root, a.dbRel, "db.lck")
	a.onRun = func(n int) {
		if n == 5 { // the last question of the reading
			put(t, lck, "")
		}
	}
	_, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v (runs %d)", err, a.runs)
	}
}

func TestPacmanClockErrorIsNotFree(t *testing.T) {
	a := newFakeArch(t)
	p := a.pacman()
	p.Now = func() (int64, error) { return 0, errors.New("no clock") }
	if err := p.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "/var/lib/pacman/db.lck") {
		t.Fatalf("%v", err)
	}
	// with the lock held and a clock that fails after the first reading
	put(t, filepath.Join(a.fs.root, a.dbRel, "db.lck"), "")
	calls := 0
	p.Now = func() (int64, error) {
		calls++
		if calls > 1 {
			return 0, errors.New("no clock")
		}
		return 1, nil
	}
	if err := p.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "/var/lib/pacman/db.lck") {
		t.Fatalf("%v", err)
	}
}

// ---- no pacman, no database

func TestPacmanNone(t *testing.T) {
	a := newFakeArch(t)
	os.Remove(filepath.Join(a.fs.root, "usr/bin/pacman"))
	p := a.pacman()
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); !errors.Is(err, ErrPkgNone) {
		t.Errorf("no pacman: %v", err)
	}
	if err := p.LockFree(); !errors.Is(err, ErrPkgNone) {
		t.Errorf("no pacman, lock: %v", err)
	}
	// no usr/bin at all
	b := newFakeArch(t)
	os.RemoveAll(filepath.Join(b.fs.root, "usr"))
	if _, err := b.pacman().Lookup(context.Background(), []string{"/usr/lib/x"}); !errors.Is(err, ErrPkgNone) {
		t.Errorf("no usr: %v", err)
	}
	// pacman but no database
	c := newFakeArch(t)
	pc := c.pacman()
	os.RemoveAll(filepath.Join(c.fs.root, c.dbRel))
	if _, err := pc.Lookup(context.Background(), []string{"/usr/lib/x"}); !errors.Is(err, ErrPkgNone) {
		t.Errorf("no database: %v", err)
	}
	// the local folder missing
	d := newFakeArch(t)
	p = d.pacman()
	os.RemoveAll(filepath.Join(d.fs.root, d.dbRel, "local"))
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); !errors.Is(err, ErrPkgNone) {
		t.Errorf("no local: %v", err)
	}
}

func TestPacmanProgramsMustBeFit(t *testing.T) {
	for name, mutate := range map[string]func(root string){
		"pacman-conf is not there":     func(r string) { os.Remove(filepath.Join(r, "usr/bin/pacman-conf")) },
		"pacman is group-writable":     func(r string) { os.Chmod(filepath.Join(r, "usr/bin/pacman"), 0o775) },
		"pacman is not executable":     func(r string) { os.Chmod(filepath.Join(r, "usr/bin/pacman"), 0o644) },
		"pacman-conf is a link":        func(r string) { p := filepath.Join(r, "usr/bin/pacman-conf"); os.Remove(p); os.Symlink("pacman", p) },
		"pacman is a folder":           func(r string) { p := filepath.Join(r, "usr/bin/pacman"); os.Remove(p); os.Mkdir(p, 0o755) },
		"the folder is world-writable": func(r string) { os.Chmod(filepath.Join(r, "usr/bin"), 0o777) },
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeArch(t)
			p := a.pacman()
			mutate(a.fs.root)
			_, err := p.Lookup(context.Background(), []string{"/usr/lib/x"})
			if err == nil || errors.Is(err, ErrPkgNone) {
				t.Fatalf("%v", err)
			}
		})
	}
}

// With the dpkg backend too, as in production: on a system with only pacman
// the dpkg database is not there, and on one with only dpkg pacman is not.
func TestPacmanManagerChoice(t *testing.T) {
	a := newFakeArch(t)
	a.install("polkit", polkitdPath, "polkitd")
	dpkg := &Dpkg{Root: a.fs.root, Owner: uint32(os.Getuid()), LockWait: time.Second, Poll: 20 * time.Millisecond, Now: Boottime, Sleep: sleepCtx}
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{dpkg, a.pacman()}, Polkitd: []string{polkitdPath}}
	b, err := c.Manager(context.Background())
	if err != nil || b.Name() != "pacman" {
		t.Fatalf("%v %v", b, err)
	}
	// both there, and both own polkitd's program
	d := newFakeSys(t)
	d.install("polkitd", polkitdPath, "polkitd")
	a2 := newFakeArchOn(t, d) // the same root for both
	a2.install("polkit", polkitdPath, "polkitd")
	c = &PkgChecker{Root: d.root, Backends: []PkgBackend{d.dpkg(), a2.pacman()}, Polkitd: []string{polkitdPath}}
	if _, err := c.Manager(context.Background()); !errors.Is(err, ErrPkgManyManager) {
		t.Fatalf("%v", err)
	}
	// a dpkg system with pacman's program missing
	e := newFakeSys(t)
	c = e.checker()
	c.Backends = append(c.Backends, &Pacman{Root: e.root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx})
	b, err = c.Manager(context.Background())
	if err != nil || b.Name() != "dpkg" {
		t.Fatalf("%v %v", b, err)
	}
}

// ---- the real runner

func TestPacmanRunnerEnvironmentAndBounds(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0o755)
	fs := &fakeSys{t: t, root: root}
	script := func(name, body string) {
		fs.write("/usr/bin/"+name, "#!/bin/sh\n"+body)
		os.Chmod(filepath.Join(root, "usr/bin", name), 0o755)
	}
	fs.mkdir("var/lib/pacman/local")
	fs.write("/var/lib/pacman/local/ALPM_DB_VERSION", "9\n")
	check := `[ "$LC_ALL" = C ] || exit 9
[ "$PATH" = /usr/bin ] || exit 9
[ -z "$HOME" ] && [ -z "$USER" ] || exit 9
[ "$(pwd)" = / ] || exit 9
`
	script("pacman-conf", check+"echo /var/lib/pacman/\n")
	script("pacman", check+`case "$1" in
-Qqo) echo "error: No package owns $2" >&2; exit 1;;
esac
exit 3
`)
	p := &Pacman{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	m, err := p.Lookup(context.Background(), []string{"/usr/lib/x"})
	if err != nil || len(m) != 0 {
		t.Fatalf("%v %v", m, err)
	}
	// output past the bound is an error
	script("pacman", "head -c 3000000 /dev/zero | tr '\\0' a\n")
	p = &Pacman{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v", err)
	}
	// a program that fails
	script("pacman-conf", "exit 4\n")
	p = &Pacman{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	if _, err := p.Lookup(context.Background(), []string{"/usr/lib/x"}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v", err)
	}
}

// DBPath is asked once and the programs found once.
func TestPacmanDBPathAskedOnce(t *testing.T) {
	a := newFakeArch(t)
	p := a.pacman()
	conf := 0
	inner := p.Run
	p.Run = func(ctx context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
		if strings.HasSuffix(prog, "pacman-conf") {
			conf++
		}
		return inner(ctx, prog, args...)
	}
	for i := 0; i < 3; i++ {
		if _, err := p.Lookup(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
		if err := p.LockFree(); err != nil {
			t.Fatal(err)
		}
	}
	if conf != 1 {
		t.Fatalf("%d", conf)
	}
}

func TestPacmanLocalFolderOddEntries(t *testing.T) {
	// a stray file is skipped; a link where a package's folder is, is not
	a := newFakeArch(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	put(t, filepath.Join(a.fs.root, a.dbRel, "local/stray"), "x")
	if got := func() PkgStatus {
		_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
		if err != nil {
			t.Fatal(err)
		}
		return files[0].Status
	}(); got != PkgOK {
		t.Errorf("stray: %v", got)
	}
	if err := os.Symlink("gnome-1.0-1", filepath.Join(a.fs.root, a.dbRel, "local/alias")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err == nil {
		t.Error("a link in the local database was read")
	}
}

// ---- mtree(5)

func TestMtreeParser(t *testing.T) {
	h := strings.Repeat("ab", 32)
	type want struct {
		typ, link, sum string
		size           int64 // -1: none
		dup            bool
	}
	ok := map[string]struct {
		in    string
		paths []string
		want  map[string]want
	}{
		"plain": {"#mtree\n/set type=file uid=0 gid=0 mode=644\n./usr/bin/foo time=1.5 size=3 sha256digest=" + h + "\n", []string{"/usr/bin/foo"},
			map[string]want{"/usr/bin/foo": {"file", "", h, 3, false}}},
		"default then override": {"/set type=file\n./a size=1\n./b type=dir\n/set type=link link=x\n./c\n/unset type link\n./d\n", []string{"/a", "/b", "/c", "/d"},
			map[string]want{"/a": {"file", "", "", 1, false}, "/b": {"dir", "", "", -1, false}, "/c": {"link", "x", "", -1, false}, "/d": {"", "", "", -1, false}}},
		"unset all":        {"/set type=file size=9\n/unset all\n./a\n", []string{"/a"}, map[string]want{"/a": {"", "", "", -1, false}}},
		"set digest":       {"/set type=file sha256digest=" + h + "\n./a\n./b sha256digest=" + strings.Repeat("0", 64) + "\n", []string{"/a", "/b"}, map[string]want{"/a": {"file", "", h, -1, false}, "/b": {"file", "", strings.Repeat("0", 64), -1, false}}},
		"escapes in names": {"./a\\040b\\134c\\011d type=file\n", []string{"/a b\\c\td"}, map[string]want{"/a b\\c\td": {"file", "", "", -1, false}}},
		"escape in a link": {"./l type=link link=..\\057x\\040y\n", []string{"/l"}, map[string]want{"/l": {"link", "../x y", "", -1, false}}},
		"high bytes":       {"./\\303\\251 type=file\n", []string{"/é"}, map[string]want{"/é": {"file", "", "", -1, false}}},
		"continued":        {"./a \\\n  type=file \\\n  size=4 \\\n  sha256digest=" + h + "\n", []string{"/a"}, map[string]want{"/a": {"file", "", h, 4, false}}},
		"continued name":   {"./a\\\nb type=file\n", []string{"/ab"}, map[string]want{"/ab": {"file", "", "", -1, false}}},
		"comments and blanks": {"#mtree\n\n   # indented\n\t\n./a type=file\n# ./b type=file\n", []string{"/a", "/b"},
			map[string]want{"/a": {"file", "", "", -1, false}}},
		"duplicate":                  {"./a type=file size=1\n./a type=file size=1\n", []string{"/a"}, map[string]want{"/a": {"file", "", "", 1, true}}},
		"dot entry":                  {"/set type=dir\n. type=dir\n./a\n", []string{"/a"}, map[string]want{"/a": {"dir", "", "", -1, false}}},
		"upper-case hex":             {"./a type=file sha256digest=" + strings.ToUpper(h) + "\n", []string{"/a"}, map[string]want{"/a": {"file", "", h, -1, false}}},
		"other keywords":             {"./a type=file time=1.0 mode=755 uid=0 md5digest=zz sha1digest=q nochange ignore\n", []string{"/a"}, map[string]want{"/a": {"file", "", "", -1, false}}},
		"tabs":                       {"./a\ttype=file\t\tsize=2\n", []string{"/a"}, map[string]want{"/a": {"file", "", "", 2, false}}},
		"unwanted ones are not kept": {"./a type=file\n./b type=file\n", []string{"/b"}, map[string]want{"/b": {"file", "", "", -1, false}}},
		"no final newline":           {"./a type=file", []string{"/a"}, map[string]want{"/a": {"file", "", "", -1, false}}},
		"a hash inside a line":       {"./a#b type=file\n", []string{"/a#b"}, map[string]want{"/a#b": {"file", "", "", -1, false}}},
	}
	for name, tc := range ok {
		t.Run(name, func(t *testing.T) {
			wantSet := map[string]bool{}
			for _, p := range tc.paths {
				wantSet[p] = true
			}
			got, err := parseMtree(strings.NewReader(tc.in), wantSet)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("%v", got)
			}
			for p, w := range tc.want {
				g := got[p]
				if g == nil {
					t.Fatalf("%s missing in %v", p, got)
				}
				size := int64(-1)
				if g.hasSize {
					size = g.size
				}
				if g.typ != w.typ || g.link != w.link || g.sum != w.sum || size != w.size || g.dup != w.dup {
					t.Errorf("%s: %+v, want %+v", p, *g, w)
				}
			}
		})
	}
	bad := map[string]string{
		"a comment ending in a backslash": "# note \\\n./a type=file\n",
		"no ./":                           "usr/bin/foo type=file\n",
		"absolute":                        "/usr/bin/foo type=file\n",
		"double slash":                    "./usr//foo type=file\n",
		"dot dot":                         "./usr/../foo type=file\n",
		"dot dot first":                   "./../foo type=file\n",
		"dot dot alone":                   "./.. type=dir\n",
		"dot in the middle":               "./usr/./foo type=file\n",
		"two dot slash":                   "././foo type=file\n",
		"trailing slash":                  "./usr/ type=dir\n",
		"nothing after the dot":           "./ type=dir\n",
		"escaped slash dot dot":           "./usr\\057..\\057foo type=file\n",
		"a dot dot name alone":            ".. type=dir\n",
		"unknown command":                 "/bogus type=file\n",
		"short escape":                    "./a\\04 type=file\n",
		"escape at the end":               "./a\\0 type=file\n",
		"bad escape digit":                "./a\\089 type=file\n",
		"escape over 377":                 "./a\\400 type=file\n",
		"a letter escape":                 "./a\\n type=file\n",
		"NUL":                             "./a\\000b type=file\n",
		"bad escape in a value":           "./a type=link link=x\\9\n",
		"bad size":                        "./a type=file size=1x\n",
		"negative size":                   "./a type=file size=-1\n",
		"leading zero size":               "./a type=file size=01\n",
		"huge size":                       "./a type=file size=99999999999999999999\n",
		"short digest":                    "./a type=file sha256digest=abcd\n",
		"non-hex digest":                  "./a type=file sha256digest=" + strings.Repeat("g", 64) + "\n",
		"a key twice":                     "./a type=file type=dir\n",
		"carriage return":                 "./a type=file size=3\r\n",
		"continuation at the end":         "./a type=file \\",
		"bad default":                     "/set size=zz\n./a type=file\n",
	}
	for name, in := range bad {
		t.Run("bad "+name, func(t *testing.T) {
			got, err := parseMtree(strings.NewReader(in), map[string]bool{"/a": true, "/usr/bin/foo": true, "/foo": true, "/usr/foo": true, "/usr": true, "/ab": true})
			if err == nil {
				t.Fatalf("read: %v", got)
			}
		})
	}
	// a line longer than the limit
	if _, err := parseMtree(strings.NewReader("./a type=file "+strings.Repeat("x", maxPacmanLine+1)+"\n"), nil); err == nil {
		t.Error("a line past the limit was read")
	}
	if _, err := parseMtree(strings.NewReader(strings.Repeat("x \\\n", maxPacmanLine/2)), nil); err == nil {
		t.Error("a continued line past the limit was read")
	}
}

func TestMtreeCapReader(t *testing.T) {
	c := &capReader{r: strings.NewReader("abcdef"), left: 6}
	if b, err := readAllCap(c); err != nil || string(b) != "abcdef" {
		t.Fatalf("%q %v", b, err)
	}
	c = &capReader{r: strings.NewReader("abcdefg"), left: 6}
	if _, err := readAllCap(c); !errors.Is(err, errMtreeBig) {
		t.Fatalf("%v", err)
	}
}

func readAllCap(r *capReader) ([]byte, error) { return io.ReadAll(r) }

func TestParseDesc(t *testing.T) {
	good := "%NAME%\nfoo\n\n%VERSION%\n1:2.0-1\n\n%DESC%\nsome text\nmore\n\n"
	if n, v, err := parseDesc([]byte(good)); err != nil || n != "foo" || v != "1:2.0-1" {
		t.Fatalf("%q %q %v", n, v, err)
	}
	for name, in := range map[string]string{
		"two names":     good + "%NAME%\nbar\n\n",
		"two values":    "%NAME%\nfoo\nbar\n\n%VERSION%\n1-1\n\n",
		"no name":       "%VERSION%\n1-1\n\n",
		"no version":    "%NAME%\nfoo\n\n",
		"two versions":  good + "%VERSION%\n3-1\n\n",
		"no section":    "foo\n",
		"bad name":      "%NAME%\n-foo\n\n%VERSION%\n1-1\n\n",
		"a path name":   "%NAME%\n../foo\n\n%VERSION%\n1-1\n\n",
		"a path in ver": "%NAME%\nfoo\n\n%VERSION%\n1/1\n\n",
		"empty":         "",
	} {
		if _, _, err := parseDesc([]byte(in)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// Whatever the bytes, the parser doesn't panic, and what it returns is a
// clean absolute path that was asked for.
func FuzzParseMtree(f *testing.F) {
	for _, s := range []string{"#mtree\n/set type=file\n./a size=1 sha256digest=" + strings.Repeat("a", 64) + "\n", "./a\\040b type=link link=x\n",
		"./a \\\n b=c\n", "/unset all\n", "./a\\\n", "./.. x\n", "\\", "./\\000", "/set\n", "./a type=file\n./a type=file\n"} {
		f.Add([]byte(s))
	}
	want := map[string]bool{"/a": true, "/a b": true, "/b": true}
	f.Fuzz(func(t *testing.T, in []byte) {
		got, err := parseMtree(bytes.NewReader(in), want)
		if err != nil {
			return
		}
		for p, r := range got {
			if !want[p] || r == nil {
				t.Fatalf("%q", p)
			}
			if r.sum != "" && len(r.sum) != 64 {
				t.Fatalf("%q", r.sum)
			}
			if r.hasSize && r.size < 0 {
				t.Fatal("size")
			}
		}
	})
}

// Only ENOENT of a chain open is "not there": a link, or a file where a folder
// should be, is a wrong level and an error.
func TestPacmanAndDpkgWrongChainLevelIsNotAbsent(t *testing.T) {
	notNone := func(t *testing.T, err error) {
		t.Helper()
		if err == nil || errors.Is(err, ErrPkgNone) {
			t.Fatalf("%v", err)
		}
	}
	swap := func(root, rel string, how string) {
		p := filepath.Join(root, rel)
		os.RemoveAll(p + ".real")
		if err := os.Rename(p, p+".real"); err != nil {
			t.Fatal(err)
		}
		switch how {
		case "link":
			if err := os.Symlink(filepath.Base(p)+".real", p); err != nil {
				t.Fatal(err)
			}
		case "file":
			put(t, p, "x")
		}
	}
	for _, how := range []string{"link", "file"} {
		for _, rel := range []string{"var/lib/pacman/local", "var/lib/pacman", "usr/bin"} {
			t.Run("pacman "+how+" "+rel, func(t *testing.T) {
				a := newFakeArch(t)
				p := a.pacman()
				swap(a.fs.root, rel, how)
				_, err := p.Lookup(context.Background(), []string{"/usr/lib/x"})
				notNone(t, err)
				if rel == "var/lib/pacman" {
					notNone(t, p.LockFree())
				}
			})
		}
		for _, rel := range []string{"var/lib/dpkg/info", "var/lib/dpkg"} {
			t.Run("dpkg "+how+" "+rel, func(t *testing.T) {
				f := newFakeSys(t)
				d := f.dpkg()
				swap(f.root, rel, how)
				_, err := d.Lookup(context.Background(), []string{"/usr/lib/x"})
				notNone(t, err)
				if rel == "var/lib/dpkg" {
					notNone(t, d.LockFree())
				}
			})
		}
	}
}

// An entry that vanishes during the scan is skipped, but if its folder might
// be the wanted package's it is a doubt, like an unreadable one.
func TestPacmanEntryVanishingDuringTheScan(t *testing.T) {
	a := newFakeArch(t)
	a.install("foo", "/usr/lib/f", "F")
	a.install("foo-bar", "/usr/lib/fb", "FB")
	a.install("baz", "/usr/lib/z", "Z")
	a.extraLocal["foo-3.0-1"] = descFiles("foo", "3.0-1")
	a.extraLocal["zzz-1-1"] = descFiles("zzz", "1-1")
	p := a.pacman()
	if err := p.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(a.fs.root, a.dbRel, "local")
	p.scanHook = func(n string) {
		if n == "foo-3.0-1" || n == "zzz-1-1" {
			os.RemoveAll(filepath.Join(root, n))
		}
	}
	lfd, err := p.chain("var", "lib", "pacman", "local").Open()
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(lfd)
	ix, err := p.readLocal(context.Background(), lfd, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ix.find("foo", "1.0-1"); ok {
		t.Error("foo: the vanished entry might have been its own")
	}
	for _, n := range []string{"foo-bar", "baz"} {
		if _, ok := ix.find(n, "1.0-1"); !ok {
			t.Errorf("%s", n)
		}
	}
	// and the whole check says the database changed
	b := newFakeArch(t)
	b.install("foo", "/usr/lib/f", "F")
	b.extraLocal["foo-3.0-1"] = descFiles("foo", "3.0-1")
	c := b.checker()
	scans := 0
	c.Backends[0].(*Pacman).scanHook = func(n string) {
		// the first scan is the choice of the manager, whose change is waited
		// out and looked at again; the second is the check's own
		if n == "foo-3.0-1" {
			if scans++; scans == 2 {
				time.Sleep(30 * time.Millisecond)
				os.RemoveAll(filepath.Join(b.fs.root, b.dbRel, "local", n))
			}
		}
	}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/f"}}); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
}
