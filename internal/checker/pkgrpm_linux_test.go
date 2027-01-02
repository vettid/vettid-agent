//go:build linux

package checker

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeRpmSys is a system under a temp root with an rpm database folder (a
// database file and a lock file) and a fake rpm behind the backend's Run seam:
// packages with the records rpm would print for them, in the format the
// backend asks for.
type fakeRpmSys struct {
	t    *testing.T
	fs   *fakeSys
	pkgs []*fakeRpmPkg
	log  []string // every program run, as "<base> <args>"
	// what the fakes say instead of the truth
	evalErr string                  // rpm -E: standard error
	evalOut *string                 // rpm -E
	rawQf   map[string]qoAnswer     // a path: what -qf says instead
	rawQ    map[string]qoAnswer     // a package argument: what -q says instead
	mangle  func(rec string) string // applied to each -q record
	onRun   func(n int)             // called before the nth program run (from 1)
	mu      sync.Mutex
	runs    int
}

type fakeRpmPkg struct {
	n     rpmNEVRA
	algo  string // FILEDIGESTALGO as printed
	files []fakeRpmFile
}

type fakeRpmFile struct {
	name, digest, link string
	flags, vflags      uint32
	mode               uint32
	size               int64
	state              int
}

const (
	rpmRegular = 0o100644
	rpmSymlink = 0o120777
	rpmFolder  = 0o040755
	rpmAllVer  = 0xffffffff
)

func newFakeRpmSys(t *testing.T) *fakeRpmSys {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	fs := &fakeSys{t: t, root: root, pkgs: map[string][]string{}, sums: map[string][]string{}, status: map[string]string{}, conf: map[string][]string{}}
	a := &fakeRpmSys{t: t, fs: fs, rawQf: map[string]qoAnswer{}, rawQ: map[string]qoAnswer{}}
	fs.write("/usr/bin/rpm", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(root, "usr/bin/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	fs.write("/var/lib/rpm/rpmdb.sqlite", "database")
	fs.write("/var/lib/rpm/.rpm.lock", "")
	return a
}

func (a *fakeRpmSys) pkg(name string) *fakeRpmPkg {
	for _, p := range a.pkgs {
		if p.n.name == name {
			return p
		}
	}
	p := &fakeRpmPkg{n: rpmNEVRA{name: name, version: "1.0", release: "1.fc44", arch: "x86_64"}, algo: "8"}
	a.pkgs = append(a.pkgs, p)
	return p
}

// addPkg adds a second package of the same name (another version).
func (a *fakeRpmSys) addPkg(name, version string) *fakeRpmPkg {
	p := &fakeRpmPkg{n: rpmNEVRA{name: name, version: version, release: "1.fc44", arch: "x86_64"}, algo: "8"}
	a.pkgs = append(a.pkgs, p)
	return p
}

func (a *fakeRpmSys) rec(name string, f fakeRpmFile) *fakeRpmFile {
	p := a.pkg(name)
	p.files = append(p.files, f)
	return &p.files[len(p.files)-1]
}

// install writes the file and has the package list it with its digest and
// size.
func (a *fakeRpmSys) install(pkg, p, content string) {
	a.fs.write(p, content)
	a.rec(pkg, fakeRpmFile{name: p, digest: sha(content), mode: rpmRegular, size: int64(len(content)), vflags: rpmAllVer})
}

// last returns the last record of the package, to change.
func (a *fakeRpmSys) last(pkg string) *fakeRpmFile {
	p := a.pkg(pkg)
	return &p.files[len(p.files)-1]
}

func (a *fakeRpmSys) link(pkg, p, target string) {
	a.fs.mkdir(strings.TrimPrefix(filepath.Dir(p), "/"))
	if err := os.Symlink(target, filepath.Join(a.fs.root, p)); err != nil {
		a.t.Fatal(err)
	}
	a.rec(pkg, fakeRpmFile{name: p, mode: rpmSymlink, link: target, vflags: rpmAllVer})
}

func (n rpmNEVRA) fields() []string {
	e := n.epoch
	if e == "" {
		e = "(none)"
	}
	return []string{n.name, e, n.version, n.release, n.arch}
}

// render is the answer rpm gives for the package to rpmQueryFormat.
func (p *fakeRpmPkg) render() string {
	var sec [8][]string
	for _, f := range p.files {
		sec[0] = append(sec[0], f.name)
		sec[1] = append(sec[1], f.digest)
		sec[2] = append(sec[2], fmt.Sprint(f.flags))
		sec[3] = append(sec[3], fmt.Sprint(f.vflags))
		sec[4] = append(sec[4], fmt.Sprint(f.mode))
		sec[5] = append(sec[5], fmt.Sprint(f.size))
		sec[6] = append(sec[6], f.link)
		sec[7] = append(sec[7], fmt.Sprint(f.state))
	}
	var b strings.Builder
	b.WriteString(strings.Join(append(p.n.fields(), p.algo), "\x1f") + "\x1e")
	// the counts rpm makes (:arraysize): of the files, not of the elements, so
	// a string that holds a separator is more elements than counted
	for range sec {
		b.WriteString(fmt.Sprint(len(p.files)) + "\x1f")
	}
	b.WriteString("\x1e")
	for _, s := range sec {
		for _, e := range s {
			b.WriteString(e + "\x1f")
		}
		b.WriteString("\x1e")
	}
	b.WriteString("\n")
	return b.String()
}

func (a *fakeRpmSys) run(_ context.Context, prog string, args ...string) ([]byte, []byte, int, error) {
	a.mu.Lock()
	a.log = append(a.log, filepath.Base(prog)+" "+strings.Join(args, " "))
	a.runs++
	n := a.runs
	a.mu.Unlock()
	if a.onRun != nil {
		a.onRun(n)
	}
	if !strings.HasSuffix(prog, "/usr/bin/rpm") {
		return nil, nil, 127, fmt.Errorf("unexpected program %s", prog)
	}
	if len(args) == 2 && args[0] == "-E" {
		if a.evalErr != "" {
			return []byte("/var/lib/rpm\n/var/lib/rpm/.rpm.lock\n"), []byte(a.evalErr), 0, nil
		}
		if a.evalOut != nil {
			return []byte(*a.evalOut), nil, 0, nil
		}
		return []byte("/var/lib/rpm\n/var/lib/rpm/.rpm.lock\n"), nil, 0, nil
	}
	if len(args) != 7 || args[0] != "--dbpath" || (args[1] != "/var/lib/rpm" && args[1] != "/usr/lib/sysimage/rpm") || args[3] != "--qf" || args[5] != "--" {
		a.t.Errorf("an unexpected rpm command line: %q", args)
		return nil, nil, 127, errors.New("unexpected command line")
	}
	arg := args[6]
	switch args[2] {
	case "-qf":
		if args[4] != rpmOwnerFormat {
			a.t.Errorf("the owner format is not the backend's")
		}
		if r, ok := a.rawQf[arg]; ok {
			return []byte(r.out), []byte(r.err), r.code, nil
		}
		var out strings.Builder
		for _, p := range a.pkgs {
			for _, f := range p.files {
				if f.state == 1 || f.state == 2 {
					continue // rpm -qf does not find a file replaced (1) or not installed (2) (measured, rpm 4.19 and 6.0)
				}
				if f.name == arg || strings.HasPrefix(f.name, "/lib/") && "/usr"+f.name == arg {
					out.WriteString(strings.Join(p.n.fields(), "\x1f") + "\n")
					break
				}
			}
		}
		if out.Len() == 0 {
			return []byte("file " + arg + " is not owned by any package\n"), nil, 1, nil
		}
		return []byte(out.String()), nil, 0, nil
	case "-q":
		if args[4] != rpmQueryFormat {
			a.t.Errorf("the query format is not the backend's")
		}
		if r, ok := a.rawQ[arg]; ok {
			return []byte(r.out), []byte(r.err), r.code, nil
		}
		var out strings.Builder
		for _, p := range a.pkgs {
			if p.n.String() == arg {
				rec := p.render()
				if a.mangle != nil {
					rec = a.mangle(rec)
				}
				out.WriteString(rec)
			}
		}
		if out.Len() == 0 {
			return []byte("package " + arg + " is not installed\n"), nil, 1, nil
		}
		return []byte(out.String()), nil, 0, nil
	}
	return nil, nil, 127, errors.New("unexpected rpm command")
}

func (a *fakeRpmSys) rpm() *Rpm {
	return &Rpm{Root: a.fs.root, Owner: uint32(os.Getuid()), LockWait: 300 * time.Millisecond, Poll: 20 * time.Millisecond,
		Now: Boottime, Sleep: sleepCtx, Run: a.run}
}

func (a *fakeRpmSys) rpmAt(root string) *Rpm {
	r := a.rpm()
	r.Root = root
	return r
}

// prepareErr is prepare for a test that wants only its error.
func (r *Rpm) prepareErr(ctx context.Context) (bool, error) { return true, r.prepare(ctx) }

func (a *fakeRpmSys) checker() *PkgChecker {
	if _, err := os.Lstat(filepath.Join(a.fs.root, polkitdPath)); err != nil {
		a.install("polkit", polkitdPath, "polkitd")
	}
	return &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{a.rpm()}, Polkitd: []string{polkitdPath}}
}

func (a *fakeRpmSys) check(in ...PkgInput) []PkgFile {
	a.t.Helper()
	_, files, err := a.checker().Check(context.Background(), in)
	if err != nil {
		a.t.Fatal(err)
	}
	return files
}

func (a *fakeRpmSys) one(p string) PkgFile {
	a.t.Helper()
	return a.check(PkgInput{Path: p, Kind: PkgHelper})[0]
}

// rpmNotChecked says the status is a "could not check" and never a pass or a
// finding the record would give: the database state, no digest, or another of
// the unreadable family.
func rpmNotChecked(s PkgStatus) bool {
	return s == PkgStatus(StateDatabase) || s == PkgNoDigest || s == PkgMultiple || s == PkgUnreadable
}

// ---- owned, changed, unchanged (conditions 1 and 3)

func TestRpmOwnedAndMatching(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	got := a.one("/usr/lib/h")
	if got.Status != PkgOK || len(got.Records) != 1 || got.Records[0].Digest != sha("AAAA") {
		t.Fatalf("%+v", got)
	}
}

func TestRpmChangedDigestAndSize(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.fs.write("/usr/lib/h", "AAAB") // the same size, other bytes
	if got := a.one("/usr/lib/h"); got.Status != PkgChanged {
		t.Fatalf("same size: %+v", got)
	}
	a.fs.write("/usr/lib/h", "AAAAA")
	if got := a.one("/usr/lib/h"); got.Status != PkgChanged {
		t.Fatalf("longer: %+v", got)
	}
	// the digest matches and the size does not (a record that says so)
	a.fs.write("/usr/lib/h", "AAAA")
	a.last("gnome").size = 9
	if got := a.one("/usr/lib/h"); got.Status != PkgChanged {
		t.Fatalf("size: %+v", got)
	}
	// the size is not looked at when %verify says not to; the digest still is
	a.last("gnome").vflags = rpmAllVer &^ rpmverifySize
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Fatalf("no size: %+v", got)
	}
	a.fs.write("/usr/lib/h", "AAAB")
	if got := a.one("/usr/lib/h"); got.Status != PkgChanged {
		t.Fatalf("no size, other digest: %+v", got)
	}
}

func TestRpmModeAndTimeAreIgnored(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.last("gnome").mode = 0o100600 // the record says another mode
	p := filepath.Join(a.fs.root, "usr/lib/h")
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, time.Unix(5, 0), time.Unix(5, 0)); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestRpmConfigFileWithOtherDigestCountsAsChanged(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/etc/h.conf", "stock")
	a.last("gnome").flags = 1 | 16 // %config(noreplace)
	a.fs.write("/etc/h.conf", "edited")
	if got := a.one("/etc/h.conf"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
	a.fs.write("/etc/h.conf", "stock")
	if got := a.one("/etc/h.conf"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestRpmMD5Package(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("old", "/usr/lib/h", "AAAA")
	md5of := "1a95f0ba4ffe7b43d7e1ce7edbb2c13e" // md5("AAAA") is not known to the test: any 32 hex
	a.last("old").digest = md5of
	for _, algo := range []string{"1", "(none)"} {
		a.pkg("old").algo = algo
		if got := a.one("/usr/lib/h"); got.Status != PkgChanged {
			t.Fatalf("algo %s: %+v", algo, got)
		}
	}
	// the true MD5 of the file gives ok
	a.last("old").digest = "098f6bcd4621d373cade4e832627b4f6" // md5("test")
	a.fs.write("/usr/lib/h", "test")
	a.last("old").size = 4
	a.pkg("old").algo = "1"
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Fatalf("md5: %+v", got)
	}
}

func TestRpmUnowned(t *testing.T) {
	a := newFakeRpmSys(t)
	a.fs.write("/usr/share/polkit-1/actions/x.policy", "p")
	if got := a.one("/usr/share/polkit-1/actions/x.policy"); got.Status != PkgUnowned {
		t.Fatalf("%+v", got)
	}
}

// ---- "not checked", never "unchanged" (condition 1)

func TestRpmGhostFileIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.fs.write("/etc/ld.so.cache", "whatever is there")
	a.rec("glibc", fakeRpmFile{name: "/etc/ld.so.cache", mode: 0o100644, flags: rpmfileGhost, vflags: rpmAllVer &^ (rpmverifyFileDigest | rpmverifySize)})
	if got := a.one("/etc/ld.so.cache"); got.Status != PkgNoDigest {
		t.Fatalf("%+v", got)
	}
	// even with a digest in the record, a %ghost is never compared
	a.last("glibc").digest = sha("whatever is there")
	a.last("glibc").vflags = rpmAllVer
	if got := a.one("/etc/ld.so.cache"); got.Status != PkgNoDigest {
		t.Fatalf("ghost with a digest: %+v", got)
	}
}

func TestRpmVerifyNotFileDigestIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("glibc", "/etc/ld.so.conf", "include x\n")
	a.last("glibc").flags = 1 | 16
	a.last("glibc").vflags = rpmAllVer &^ (rpmverifyFileDigest | rpmverifySize | 1<<5) // %verify(not md5 size mtime)
	if got := a.one("/etc/ld.so.conf"); got.Status != PkgNoDigest {
		t.Fatalf("same content: %+v", got)
	}
	a.fs.write("/etc/ld.so.conf", "changed\n")
	if got := a.one("/etc/ld.so.conf"); got.Status != PkgNoDigest {
		t.Fatalf("other content: %+v", got)
	}
}

func TestRpmEmptyDigestIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.last("gnome").digest = ""
	if got := a.one("/usr/lib/h"); got.Status != PkgNoDigest {
		t.Fatalf("%+v", got)
	}
	// the digest of an empty file is a digest, not an empty one
	a.install("gnome", "/usr/lib/e", "")
	if got := a.one("/usr/lib/e"); got.Status != PkgOK {
		t.Fatalf("empty file: %+v", got)
	}
}

func TestRpmUnknownDigestAlgorithmIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	for _, algo := range []string{"2", "9", "10", "11", "12", "14", "0", "x", "", "8 "} {
		a.pkg("gnome").algo = algo
		got := a.one("/usr/lib/h")
		if got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
			t.Fatalf("algorithm %q: %+v", algo, got)
		}
	}
	// a digest that does not have its algorithm's length, or is not
	// lowercase hexadecimal, is not read
	a.pkg("gnome").algo = "8"
	for _, d := range []string{sha("AAAA")[:60], sha("AAAA") + "00", strings.ToUpper(sha("AAAA")), strings.Replace(sha("AAAA"), "a", "g", 1), "1a95f0ba4ffe7b43d7e1ce7edbb2c13e"} {
		a.last("gnome").digest = d
		if got := a.one("/usr/lib/h"); !rpmNotChecked(got.Status) {
			t.Fatalf("digest %q: %+v", d, got)
		}
	}
}

func TestRpmTwoOwnersIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("one", "/usr/lib/h", "AAAA")
	a.rec("two", fakeRpmFile{name: "/usr/lib/h", digest: sha("AAAA"), mode: rpmRegular, size: 4, vflags: rpmAllVer})
	got := a.one("/usr/lib/h")
	if got.Status != PkgMultiple {
		t.Fatalf("%+v", got)
	}
	// two versions of one package list it too (rpm -qf prints both)
	b := newFakeRpmSys(t)
	b.install("one", "/usr/lib/h", "AAAA")
	v2 := b.addPkg("one", "2.0")
	v2.files = append(v2.files, fakeRpmFile{name: "/usr/lib/h", digest: sha("AAAA"), mode: rpmRegular, size: 4, vflags: rpmAllVer})
	if got := b.one("/usr/lib/h"); got.Status != PkgMultiple {
		t.Fatalf("two versions: %+v", got)
	}
	// the same line twice is two owners
	c := newFakeRpmSys(t)
	c.install("one", "/usr/lib/h", "AAAA")
	line := strings.Join(c.pkg("one").n.fields(), "\x1f") + "\n"
	c.rawQf["/usr/lib/h"] = qoAnswer{out: line + line}
	if got := c.one("/usr/lib/h"); got.Status != PkgMultiple {
		t.Fatalf("a line twice: %+v", got)
	}
}

func TestRpmPathListedTwiceByOnePackageIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("one", "/usr/lib/h", "AAAA")
	a.rec("one", fakeRpmFile{name: "/usr/lib/h", digest: sha("AAAA"), mode: rpmRegular, size: 4, vflags: rpmAllVer})
	if got := a.one("/usr/lib/h"); !rpmNotChecked(got.Status) {
		t.Fatalf("%+v", got)
	}
}

func TestRpmPathNotInTheOwnersRecordIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("one", "/usr/lib/h", "AAAA")
	a.rawQf["/usr/lib/other"] = qoAnswer{out: strings.Join(a.pkg("one").n.fields(), "\x1f") + "\n"} // rpm -qf names an owner whose record lacks it
	a.fs.write("/usr/lib/other", "x")
	if got := a.one("/usr/lib/other"); !rpmNotChecked(got.Status) {
		t.Fatalf("%+v", got)
	}
}

func TestRpmUnreadableRecords(t *testing.T) {
	cases := map[string]func(string) string{
		"no sections": func(r string) string { return strings.SplitN(r, "\x1e", 2)[0] + "\x1e\n" },
		"one section short": func(r string) string {
			i := strings.LastIndex(strings.TrimSuffix(r, "\x1e\n"), "\x1e")
			return r[:i] + "\x1e\n"
		},
		"one section more": func(r string) string { return strings.TrimSuffix(r, "\n") + "\x1e\n" },
		"no final newline": func(r string) string { return strings.TrimSuffix(r, "\n") },
		"text after":       func(r string) string { return r + "junk\n" },
		"text before":      func(r string) string { return "junk" + r },
		"two records":      func(r string) string { return r + r },
		"empty":            func(string) string { return "" },
		"header short":     func(r string) string { return strings.Replace(r, "\x1f", "", 1) },
		"header more":      func(r string) string { return strings.Replace(r, "\x1e", "\x1fx\x1e", 1) },
		"bad name":         func(r string) string { return strings.Replace(r, "gnome", "gno me", 1) },
		"name option":      func(r string) string { return strings.Replace(r, "gnome", "-gnome", 1) },
		"bad epoch":        func(r string) string { return strings.Replace(r, "(none)", "1x", 1) },
		"epoch sign":       func(r string) string { return strings.Replace(r, "(none)", "-1", 1) },
		"bad version":      func(r string) string { return strings.Replace(r, "1.0", "1:0", 1) },
		"counts short": func(r string) string {
			return strings.Replace(r, "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", 1)
		},
		"counts differ": func(r string) string {
			return strings.Replace(r, "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f2\x1f\x1e", 1)
		},
		"counts zero": func(r string) string {
			return strings.Replace(r, "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", "0\x1f0\x1f0\x1f0\x1f0\x1f0\x1f0\x1f0\x1f\x1e", 1)
		},
		"counts none": func(r string) string {
			return strings.Replace(r, "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", "(none)\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", 1)
		},
		"counts huge": func(r string) string {
			return strings.Replace(r, "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", strings.Repeat("4000000000\x1f", 8)+"\x1e", 1)
		},
		"counts not number": func(r string) string {
			return strings.Replace(r, "1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", "01\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f1\x1f\x1e", 1)
		},
		"flags not number":  func(r string) string { return strings.Replace(r, "\x1e0\x1f", "\x1ex\x1f", 1) },
		"mode negative":     func(r string) string { return strings.Replace(r, "33188", "-1", 1) },
		"size negative":     func(r string) string { return strings.Replace(r, "\x1e4\x1f", "\x1e-4\x1f", 1) },
		"size leading zero": func(r string) string { return strings.Replace(r, "\x1e4\x1f", "\x1e04\x1f", 1) },
		"state none":        func(r string) string { return strings.Replace(r, "\x1e0\x1f\x1e\n", "\x1e(none)\x1f\x1e\n", 1) },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			a := newFakeRpmSys(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			a.mangle = func(r string) string {
				if strings.HasPrefix(r, "gnome") {
					return f(r)
				}
				return r
			}
			got := a.one("/usr/lib/h")
			if got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
				t.Fatalf("%+v\nrecord %q", got, a.pkg("gnome").render())
			}
		})
	}
}

// A name that is not valid UTF-8 must not be read as the name with the
// replacement character in its place.
func TestRpmInvalidUTF8NameIsNotTheReplacementCharacter(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h\ufffd", "AAAA")
	if got := a.one("/usr/lib/h\ufffd"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	a.mangle = func(r string) string { return strings.Replace(r, "/usr/lib/h\ufffd\x1f", "/usr/lib/h\xff\x1f", 1) }
	got := a.one("/usr/lib/h\ufffd")
	if got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
		t.Fatalf("%+v", got)
	}
}

func TestRpmCountMismatchBetweenTheArrays(t *testing.T) {
	// each array in turn has one element too few, or one too many
	for i := 0; i < 8; i++ {
		for _, delta := range []string{"drop", "add"} {
			a := newFakeRpmSys(t)
			a.install("gnome", "/usr/lib/h", "AAAA")
			a.install("gnome", "/usr/lib/i", "BBBB")
			a.mangle = func(r string) string {
				if !strings.HasPrefix(r, "gnome") {
					return r
				}
				parts := strings.Split(r, "\x1e")
				sec := parts[i+1]
				if delta == "drop" {
					sec = sec[strings.Index(sec, "\x1f")+1:]
				} else {
					sec += "0\x1f"
					if i == 0 || i == 6 {
						sec += `""` + "\x1f"
					}
				}
				parts[i+1] = sec
				return strings.Join(parts, "\x1e")
			}
			got := a.one("/usr/lib/h")
			if got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
				t.Fatalf("array %d, %s: %+v", i, delta, got)
			}
		}
	}
}

func TestRpmEveryFileStateButNormalIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	if got := a.one("/usr/lib/h"); got.Status != PkgOK {
		t.Fatalf("normal: %+v", got)
	}
	for _, st := range []int{3, 4, 5, 255} { // net shared, wrong color, missing, and an unknown
		a.last("gnome").state = st
		if got := a.one("/usr/lib/h"); !rpmNotChecked(got.Status) {
			t.Fatalf("state %d: %+v", st, got)
		}
	}
	// "replaced" (state 1) and "not installed" (state 2, what --excludedocs
	// leaves): rpm -qf does not find the file at all (measured on rpm 4.19.1
	// and 6.0.2), so it is unowned here, which is as much a refusal
	for _, st := range []int{1, 2} {
		a.last("gnome").state = st
		if got := a.one("/usr/lib/h"); got.Status != PkgUnowned {
			t.Fatalf("state %d: %+v", st, got)
		}
	}
	a.last("gnome").state = 0
	// the state of a link and of a ghost is read too
	a.link("gnome", "/usr/lib/l", "h")
	a.last("gnome").state = 3
	if got := a.one("/usr/lib/l"); !rpmNotChecked(got.Status) {
		t.Fatalf("link state: %+v", got)
	}
}

func TestRpmStderrAndFailuresAreNeverAPass(t *testing.T) {
	setup := func() *fakeRpmSys {
		a := newFakeRpmSys(t)
		a.install("gnome", "/usr/lib/h", "AAAA")
		return a
	}
	good := func(a *fakeRpmSys) qoAnswer {
		return qoAnswer{out: strings.Join(a.pkg("gnome").n.fields(), "\x1f") + "\n"}
	}
	// the owner question
	for name, mod := range map[string]func(r *qoAnswer){
		"warning on stderr": func(r *qoAnswer) { r.err = "warning: something\n" },
		"exit 1":            func(r *qoAnswer) { r.code = 1 },
		"exit 2":            func(r *qoAnswer) { r.code = 2 },
		"no output":         func(r *qoAnswer) { r.out = "" },
		"no final newline":  func(r *qoAnswer) { r.out = strings.TrimSuffix(r.out, "\n") },
		"too many lines":    func(r *qoAnswer) { r.out = strings.Repeat(r.out, 65) },
	} {
		a := setup()
		r := good(a)
		mod(&r)
		a.rawQf["/usr/lib/h"] = r
		_, files, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
		if err == nil && (files[0].Status == PkgOK || files[0].Status == PkgChanged || files[0].Status == PkgUnowned) {
			t.Errorf("-qf, %s: %+v", name, files[0])
		}
	}
	// the unowned message is not the answer when rpm wrote anything else
	for name, r := range map[string]qoAnswer{
		"stderr too":       {out: "file /usr/lib/h is not owned by any package\n", err: "x\n", code: 1},
		"exit 0":           {out: "file /usr/lib/h is not owned by any package\n"},
		"another file":     {out: "file /usr/lib/i is not owned by any package\n", code: 1},
		"more text":        {out: "file /usr/lib/h is not owned by any package\nmore\n", code: 1},
		"on stderr":        {err: "file /usr/lib/h is not owned by any package\n", code: 1},
		"missing newline":  {out: "file /usr/lib/h is not owned by any package", code: 1},
		"does not exist":   {out: "error: file /usr/lib/h: No such file or directory\n", code: 1},
		"a package's name": {out: "gnome\n", code: 1},
	} {
		a := setup()
		a.rawQf["/usr/lib/h"] = r
		_, files, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
		if err == nil && files[0].Status == PkgUnowned {
			t.Errorf("unowned, %s: %+v", name, files[0])
		}
	}
	// the record question
	for name, mod := range map[string]func(r *qoAnswer, rec string){
		"warning on stderr": func(r *qoAnswer, rec string) { r.out, r.err = rec, "warning: x\n" },
		"exit 1":            func(r *qoAnswer, rec string) { r.out, r.code = rec, 1 },
		"not installed":     func(r *qoAnswer, rec string) { r.out, r.code = "package gnome is not installed\n", 1 },
		"error text":        func(r *qoAnswer, rec string) { r.out = "error: incorrect format: unknown tag\n" },
	} {
		a := setup()
		var r qoAnswer
		mod(&r, a.pkg("gnome").render())
		a.rawQ[a.pkg("gnome").n.String()] = r
		got := a.one("/usr/lib/h")
		if got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
			t.Errorf("-q, %s: %+v", name, got)
		}
	}
	// rpm -E
	for name, r := range map[string]string{"no lock line": "/var/lib/rpm\n", "relative": "var/lib/rpm\n/var/lib/rpm/.rpm.lock\n", "unclean": "/var/lib//rpm\n/var/lib/rpm/.rpm.lock\n",
		"root": "/\n/.rpm.lock\n", "control": "/var/lib/\x01rpm\n/var/lib/rpm/.rpm.lock\n", "three lines": "/var/lib/rpm\n/var/lib/rpm/.rpm.lock\nx\n", "no newline": "/var/lib/rpm\n/var/lib/rpm/.rpm.lock"} {
		a := setup()
		a.evalOut = &r
		if _, _, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err == nil || errors.Is(err, ErrPkgNone) {
			t.Errorf("rpm -E, %s: %v", name, err)
		}
	}
}

func TestRpmEvalOnStderrIsNeverAPass(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.evalErr = "warning: a macro file\n"
	if _, _, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v", err)
	}
}

func TestRpmRunErrorsAreNeverAPass(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	rp := c.Backends[0].(*Rpm)
	rp.Run = func(context.Context, string, ...string) ([]byte, []byte, int, error) {
		return nil, nil, -1, errors.New("cannot run")
	}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v", err)
	}
}

// ---- links (condition 4)

func TestRpmLinks(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/real", "AAAA")
	a.link("gnome", "/usr/lib/ln", "real")
	got := a.one("/usr/lib/ln")
	if got.Status != PkgOK || len(got.Records) != 2 || got.Final != "/usr/lib/real" {
		t.Fatalf("%+v", got)
	}
	// the link leads somewhere else than its package recorded
	a.install("gnome", "/usr/lib/other", "AAAA")
	if err := os.Remove(filepath.Join(a.fs.root, "usr/lib/ln")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(a.fs.root, "usr/lib/ln")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/ln"); got.Status != PkgChanged {
		t.Fatalf("retargeted: %+v", got)
	}
	// a link no package lists
	a.fs.mkdir("usr/lib")
	if err := os.Symlink("real", filepath.Join(a.fs.root, "usr/lib/foreign")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/foreign"); got.Status != PkgUnowned {
		t.Fatalf("unlisted link: %+v", got)
	}
}

func TestRpmLinkWhereTheRecordHasAFileOrAFolder(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/real", "AAAA")
	a.install("gnome", "/usr/lib/f", "FFFF") // a file in the package, a link here
	if err := os.Remove(filepath.Join(a.fs.root, "usr/lib/f")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(a.fs.root, "usr/lib/f")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/f"); got.Status != PkgChanged {
		t.Fatalf("file replaced by a link: %+v", got)
	}
	a.rec("gnome", fakeRpmFile{name: "/usr/lib/d", mode: rpmFolder, vflags: rpmAllVer}) // a folder in the package, a link here
	if err := os.Symlink("real", filepath.Join(a.fs.root, "usr/lib/d")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/d"); got.Status != PkgChanged {
		t.Fatalf("folder replaced by a link: %+v", got)
	}
}

func TestRpmGhostLinkCountsAsListed(t *testing.T) {
	// FirewallD's .policy: a %ghost the package lists as a regular file and
	// the system makes a link (alternatives), to a file another entry lists
	a := newFakeRpmSys(t)
	a.install("firewalld", "/usr/share/polkit-1/actions/server.policy.choice", "<policy/>")
	a.rec("firewalld", fakeRpmFile{name: "/usr/share/polkit-1/actions/x.policy", mode: 0o100644, flags: rpmfileGhost, vflags: rpmAllVer &^ (rpmverifyFileDigest | rpmverifySize | 4)})
	a.fs.mkdir("usr/share/polkit-1/actions")
	if err := os.Symlink("server.policy.choice", filepath.Join(a.fs.root, "usr/share/polkit-1/actions/x.policy")); err != nil {
		t.Fatal(err)
	}
	got := a.one("/usr/share/polkit-1/actions/x.policy")
	if got.Status != PkgOK || len(got.Records) != 2 || got.Final != "/usr/share/polkit-1/actions/server.policy.choice" {
		t.Fatalf("%+v", got)
	}
	// the file it leads to is still checked
	a.fs.write("/usr/share/polkit-1/actions/server.policy.choice", "<changed/>")
	if got := a.one("/usr/share/polkit-1/actions/x.policy"); got.Status != PkgChanged {
		t.Fatalf("final changed: %+v", got)
	}
	// a link no package lists, next to it, is not listed
	if err := os.Symlink("server.policy.choice", filepath.Join(a.fs.root, "usr/share/polkit-1/actions/y.policy")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/share/polkit-1/actions/y.policy"); got.Status != PkgUnowned {
		t.Fatalf("%+v", got)
	}
}

func TestRpmGhostLinkWithATargetIsCompared(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("p", "/usr/lib/real", "AAAA")
	a.install("p", "/usr/lib/else", "AAAA")
	a.rec("p", fakeRpmFile{name: "/usr/lib/gl", mode: rpmSymlink, link: "real", flags: rpmfileGhost, vflags: rpmAllVer})
	if err := os.Symlink("real", filepath.Join(a.fs.root, "usr/lib/gl")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/gl"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	os.Remove(filepath.Join(a.fs.root, "usr/lib/gl"))
	if err := os.Symlink("else", filepath.Join(a.fs.root, "usr/lib/gl")); err != nil {
		t.Fatal(err)
	}
	if got := a.one("/usr/lib/gl"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
}

func TestRpmLinkWithTwoOwnersAndTwoTargets(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("p", "/usr/lib/real", "AAAA")
	a.install("p", "/usr/lib/else", "AAAA")
	a.link("p", "/usr/lib/ln", "real")
	a.rec("q", fakeRpmFile{name: "/usr/lib/ln", mode: rpmSymlink, link: "real", vflags: rpmAllVer})
	if got := a.one("/usr/lib/ln"); got.Status != PkgOK { // a link is listed by more than one package: fine
		t.Fatalf("same target: %+v", got)
	}
	a.last("q").link = "else"
	if got := a.one("/usr/lib/ln"); !rpmNotChecked(got.Status) {
		t.Fatalf("two targets: %+v", got)
	}
	a.last("q").link, a.last("q").mode = "real", rpmRegular
	if got := a.one("/usr/lib/ln"); !rpmNotChecked(got.Status) {
		t.Fatalf("a link and a file: %+v", got)
	}
}

func TestRpmLinkRecordWithoutATarget(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("p", "/usr/lib/real", "AAAA")
	a.link("p", "/usr/lib/ln", "real")
	a.last("p").link = ""
	if got := a.one("/usr/lib/ln"); !rpmNotChecked(got.Status) {
		t.Fatalf("%+v", got)
	}
}

func TestRpmOtherTypesAreNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("p", "/usr/lib/h", "AAAA")
	for _, m := range []uint32{0o010644, 0o020644, 0o060644, 0o140644, 0, 0o170000} { // fifo, char, block, socket, no type, all
		a.last("p").mode = m
		if got := a.one("/usr/lib/h"); !rpmNotChecked(got.Status) {
			t.Fatalf("mode %o: %+v", m, got)
		}
	}
}

func TestRpmMergedUsrNames(t *testing.T) {
	a := newFakeRpmSys(t)
	a.fs.mkdir("usr/lib")
	if err := os.Symlink("usr/lib", filepath.Join(a.fs.root, "lib")); err != nil {
		t.Fatal(err)
	}
	a.rec("filesystem", fakeRpmFile{name: "/lib", mode: rpmSymlink, link: "usr/lib", vflags: rpmAllVer})
	// a package that lists a file by its /lib name, as the kernel's does
	a.fs.write("/usr/lib/modules/x.ko", "module")
	a.rec("kernel", fakeRpmFile{name: "/lib/modules/x.ko", digest: sha("module"), mode: rpmRegular, size: 6, vflags: rpmAllVer})
	if got := a.one("/lib/modules/x.ko"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
	a.fs.write("/usr/lib/modules/x.ko", "moduleX")
	if got := a.one("/lib/modules/x.ko"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
	// listed by both spellings is two entries of one file
	a.fs.write("/usr/lib/modules/x.ko", "module")
	a.rec("kernel", fakeRpmFile{name: "/usr/lib/modules/x.ko", digest: sha("module"), mode: rpmRegular, size: 6, vflags: rpmAllVer})
	if got := a.one("/usr/lib/modules/x.ko"); !rpmNotChecked(got.Status) {
		t.Fatalf("both spellings: %+v", got)
	}
	// without the merged links, /lib/x is another file than /usr/lib/x
	b := newFakeRpmSys(t)
	b.fs.write("/usr/lib/modules/x.ko", "module")
	b.rec("kernel", fakeRpmFile{name: "/lib/modules/x.ko", digest: sha("module"), mode: rpmRegular, size: 6, vflags: rpmAllVer})
	if got := b.one("/usr/lib/modules/x.ko"); got.Status != PkgUnowned && !rpmNotChecked(got.Status) {
		t.Fatalf("not merged: %+v", got)
	}
}

// ---- names (condition 5)

func TestRpmOddNamesAreReadUnambiguously(t *testing.T) {
	names := []string{"/opt/with space", `/opt/q"uote`, `/opt/back\slash`, "/opt/utf8-é", "/opt/semi;colon", "/opt/dollar$x", "/opt/%{x}", "/opt/a,b"}
	a := newFakeRpmSys(t)
	for i, n := range names {
		a.fs.write("/opt/f"+fmt.Sprint(i), "c"+n)
		a.rec("odd", fakeRpmFile{name: n, digest: sha("c" + n), mode: rpmRegular, size: int64(1 + len(n)), vflags: rpmAllVer})
		if err := os.Rename(filepath.Join(a.fs.root, "opt/f"+fmt.Sprint(i)), filepath.Join(a.fs.root, n)); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range names {
		if got := a.one(n); got.Status != PkgOK {
			t.Errorf("%q: %+v", n, got)
		}
	}
	rp := a.rpm()
	m, err := rp.Lookup(context.Background(), []string{"/opt/f0", "/opt/with space"})
	if err != nil || len(m["/opt/f0"].Owners) != 0 || len(m["/opt/with space"].Owners) != 1 {
		t.Fatalf("%v %+v", err, m)
	}
}

// elemOf replaces element i of section sec (0 is the names, 6 the link
// targets) of a rendered record with v, which may hold a separator.
func mangleElem(r string, sec, i int, v string) string {
	parts := strings.Split(r, "\x1e")
	el := strings.Split(strings.TrimSuffix(parts[sec+2], "\x1f"), "\x1f")
	el[i] = v
	parts[sec+2] = strings.Join(el, "\x1f") + "\x1f"
	return strings.Join(parts, "\x1e")
}

// A name or a link target that holds a separator, a newline, a NUL or any
// other control character is a record that is not read: in the name of the
// wanted file or of another, and in the target of a link. Nothing in it may
// be taken for another file.
func TestRpmControlCharactersInANameOrTargetAreNotRead(t *testing.T) {
	bad := map[string]string{
		"0x1e": "\x1e", "0x1f": "\x1f", "newline": "\n", "NUL": "\x00", "tab": "\t", "carriage return": "\r", "escape": "\x1b", "DEL": "\x7f",
		"lone 0xff": "\xff", "truncated sequence": "\xc3\x28", "overlong NUL": "\xc0\x80", "surrogate": "\xed\xa0\x80",
	}
	for what, c := range bad {
		for _, where := range []struct {
			name string
			sec  int
			el   int
		}{{"name of a wanted file", 0, 0}, {"name of another file", 0, 1}, {"target of a wanted link", 6, 1}, {"target of another file", 6, 0}} {
			a := newFakeRpmSys(t)
			a.install("p", "/usr/lib/h", "AAAA")
			a.link("p", "/usr/lib/l", "h")
			a.mangle = func(r string) string {
				if !strings.HasPrefix(r, "p\x1f") {
					return r
				}
				v := "/usr/lib/h" + c + "/usr/lib/evil"
				if where.sec == 6 {
					v = "h" + c + "x"
				}
				return mangleElem(r, where.sec, where.el, v)
			}
			for _, f := range []string{"/usr/lib/h", "/usr/lib/l"} {
				if got := a.one(f); !rpmNotChecked(got.Status) {
					t.Errorf("%s in the %s: %s: %+v", what, where.name, f, got)
				}
			}
		}
	}
	// a file with no name at all in the record is a record not read
	e := newFakeRpmSys(t)
	e.install("p", "/usr/lib/h", "AAAA")
	e.link("p", "/usr/lib/l", "h")
	e.mangle = func(r string) string {
		if !strings.HasPrefix(r, "p\x1f") {
			return r
		}
		return mangleElem(r, 0, 1, "")
	}
	if got := e.one("/usr/lib/h"); !rpmNotChecked(got.Status) {
		t.Errorf("an empty name: %+v", got)
	}
	// text that is valid UTF-8 is read, U+FFFD and other non-ASCII included
	// (raw bytes need no replacement rule)
	u := newFakeRpmSys(t)
	u.install("p", "/usr/lib/h", "AAAA")
	u.install("p", "/usr/lib/\u00e9\ufffd\u4e2d", "BBBB")
	u.link("p", "/usr/lib/l", "h\ufffd")
	if got := u.one("/usr/lib/h"); got.Status != PkgOK {
		t.Errorf("valid UTF-8 names: %+v", got)
	}
	// and a plain record with the same shape is read
	a := newFakeRpmSys(t)
	a.install("p", "/usr/lib/h", "AAAA")
	a.link("p", "/usr/lib/l", "h")
	for _, f := range []string{"/usr/lib/h", "/usr/lib/l"} {
		if got := a.one(f); got.Status != PkgOK {
			t.Errorf("%s: %+v", f, got)
		}
	}
}

// A separator in a name that would make the arrays look right: the name
// array has as many elements as the others only because the name holds a
// separator, while rpm counted fewer names than the others (the counts are
// rpm's). The record is refused.
func TestRpmSeparatorInANameCannotBalanceAnotherArrayShort(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("p", "/usr/lib/h", "AAAA")
	a.install("p", "/usr/lib/i", "BBBB")
	a.mangle = func(r string) string {
		if !strings.HasPrefix(r, "p\x1f") {
			return r
		}
		parts := strings.Split(r, "\x1e")
		// one name that holds a separator: two elements, counted as one
		parts[1] = "1\x1f2\x1f2\x1f2\x1f2\x1f2\x1f2\x1f2\x1f"
		parts[2] = "/usr/lib/h\x1f/usr/lib/i\x1f"
		return strings.Join(parts, "\x1e")
	}
	if got := a.one("/usr/lib/i"); !rpmNotChecked(got.Status) {
		t.Fatalf("%+v", got)
	}
	// the same with the counts made equal to the elements by the name array
	// alone: the numbers' arrays then have one element too many
	b := newFakeRpmSys(t)
	b.install("p", "/usr/lib/h", "AAAA")
	b.install("p", "/usr/lib/i", "BBBB")
	b.mangle = func(r string) string {
		if !strings.HasPrefix(r, "p\x1f") {
			return r
		}
		parts := strings.Split(r, "\x1e")
		parts[2] = "/usr/lib/h\x1f/usr/lib/i\x1f/usr/lib/j\x1f"
		return strings.Join(parts, "\x1e")
	}
	if got := b.one("/usr/lib/i"); !rpmNotChecked(got.Status) {
		t.Fatalf("%+v", got)
	}
}

func TestRpmPathsThatAreNotPlainAreNeverAsked(t *testing.T) {
	a := newFakeRpmSys(t)
	rp := a.rpm()
	for _, p := range []string{"/usr/lib/a\nb", "/usr/lib/../x", "usr/lib/x", "/usr//lib", "/usr/lib/\x01"} {
		if m, err := rp.Lookup(context.Background(), []string{p}); err != nil || len(m) != 0 {
			t.Errorf("%q: %v %v", p, m, err)
		}
	}
	for _, l := range a.log {
		if strings.Contains(l, "-qf") {
			t.Errorf("asked: %s", l)
		}
	}
}

// ---- the same package, the same record (condition 6)

func TestRpmRecordIsAskedByTheFullName(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.pkg("gnome").n.epoch = "3"
	a.pkg("gnome").n.version = "1.2~rc1^git"
	a.one("/usr/lib/h")
	found := false
	for _, l := range a.log {
		if strings.HasPrefix(l, "rpm --dbpath /var/lib/rpm -q --qf ") && strings.HasSuffix(l, " -- gnome-3:1.2~rc1^git-1.fc44.x86_64") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the full name was not asked: %q", a.log)
	}
}

func TestRpmUpdateBetweenTheQuestionsIsNotChecked(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	// after the owner question, the package is updated: the version asked
	// for is gone, and the new one lists the file with another digest
	updated := false
	a.onRun = func(int) {
		a.mu.Lock()
		l := a.log[len(a.log)-1]
		a.mu.Unlock()
		if strings.HasSuffix(l, " -- gnome-1.0-1.fc44.x86_64") && !updated {
			updated = true
			p := a.pkg("gnome")
			p.n.version = "2.0"
			p.files[0].digest = sha("BBBB")
		}
	}
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if err != nil || !updated || files[0].Status == PkgOK || files[0].Status == PkgChanged || !rpmNotChecked(files[0].Status) {
		t.Fatalf("%v %v %+v", err, updated, files)
	}
	// and an update that leaves the same name asked for (the same version
	// and release, other bytes) is still the one record read
}

func TestRpmAnswerForAnotherPackageIsNotUsed(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	other := a.addPkg("gnome", "2.0")
	other.files = append(other.files, fakeRpmFile{name: "/usr/lib/h", digest: sha("BBBB"), mode: rpmRegular, size: 4, vflags: rpmAllVer})
	// rpm -qf says version 1.0 owns it; the answer to the question for 1.0 is 2.0's record
	a.rawQf["/usr/lib/h"] = qoAnswer{out: strings.Join(a.pkg("gnome").n.fields(), "\x1f") + "\n"}
	a.rawQ["gnome-1.0-1.fc44.x86_64"] = qoAnswer{out: other.render()}
	got := a.one("/usr/lib/h")
	if got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
		t.Fatalf("another version: %+v", got)
	}
	// each field of the header in turn
	for i := 0; i < 5; i++ {
		b := newFakeRpmSys(t)
		b.install("gnome", "/usr/lib/h", "AAAA")
		b.mangle = func(r string) string {
			f := strings.Split(r, "\x1f")
			f[i] = "zz"
			if i == 1 {
				f[i] = "9"
			}
			return strings.Join(f, "\x1f")
		}
		if got := b.one("/usr/lib/h"); got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
			t.Fatalf("header field %d: %+v", i, got)
		}
	}
	// two packages answer (the arguments matched two)
	c := newFakeRpmSys(t)
	c.install("gnome", "/usr/lib/h", "AAAA")
	c.mangle = func(r string) string { return r + r }
	if got := c.one("/usr/lib/h"); got.Status == PkgOK || got.Status == PkgChanged || !rpmNotChecked(got.Status) {
		t.Fatalf("two records: %+v", got)
	}
}

// ---- the program, the database and its paths

func TestRpmNone(t *testing.T) {
	a := newFakeRpmSys(t)
	rp := a.rpm()
	if err := os.Remove(filepath.Join(a.fs.root, "usr/bin/rpm")); err != nil {
		t.Fatal(err)
	}
	if _, err := rp.Lookup(context.Background(), []string{"/x"}); !errors.Is(err, ErrPkgNone) {
		t.Fatalf("no rpm: %v", err)
	}
	// rpm without a database folder, or with a folder that holds no database
	b := newFakeRpmSys(t)
	if err := os.RemoveAll(filepath.Join(b.fs.root, "var/lib/rpm")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.rpm().Lookup(context.Background(), []string{"/x"}); !errors.Is(err, ErrPkgNone) {
		t.Fatalf("no database folder: %v", err)
	}
	c := newFakeRpmSys(t)
	if err := os.Remove(filepath.Join(c.fs.root, "var/lib/rpm/rpmdb.sqlite")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.rpm().Lookup(context.Background(), []string{"/x"}); !errors.Is(err, ErrPkgEmptyDB) {
		t.Fatalf("no database file: %v", err)
	}
}

// A database folder that holds no database (§2, §11.4): no `rpm -q` is run,
// since a root rpm in an empty folder that is writable makes a database and
// answers "not installed"; the check is pkg_database, and the folder is as
// it was. Where another manager owns polkitd's program the empty folder is no
// database of rpm's.
func TestRpmEmptyDatabaseFolderRunsNoQuery(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("polkit", polkitdPath, "polkitd")
	if err := os.Remove(filepath.Join(a.fs.root, "var/lib/rpm/rpmdb.sqlite")); err != nil {
		t.Fatal(err)
	}
	before := listFolder(t, filepath.Join(a.fs.root, "var/lib/rpm"))
	_, _, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if !errors.Is(err, ErrPkgEmptyDB) || pkgErrCode(err) != CodePkgDatabase {
		t.Fatalf("%v (%s)", err, pkgErrCode(err))
	}
	for _, l := range a.log {
		if strings.HasPrefix(l, "rpm ") && strings.Contains(l, " -q") {
			t.Errorf("an rpm query was run: %s", l)
		}
	}
	if after := listFolder(t, filepath.Join(a.fs.root, "var/lib/rpm")); !slices.Equal(before, after) {
		t.Errorf("the folder changed: %v -> %v", before, after)
	}
	// another manager owns polkitd's program: the empty folder is not rpm's
	f := newFakeSys(t)
	f.install("polkitd", polkitdPath, "polkitd")
	c := &PkgChecker{Root: f.root, Backends: []PkgBackend{f.dpkg(), a.rpmAt(f.root)}, Polkitd: []string{polkitdPath}}
	f.write("/usr/bin/rpm", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(f.root, "usr/bin/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.root, "var/lib/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.root, "var/lib/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if b, err := c.Manager(context.Background()); err != nil || b.Name() != "dpkg" {
		t.Errorf("%v %v", b, err)
	}
}

func listFolder(t *testing.T, d string) []string {
	t.Helper()
	ents, err := os.ReadDir(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// rpm's database folder other than the two the unit makes writable is
// pkg_database at once, before any `rpm -q` (and before any lock wait).
func TestRpmDatabaseFolderOtherThanTheTwo(t *testing.T) {
	for _, db := range []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"} {
		a := newFakeRpmSys(t)
		r := db + "\n" + db + "/.rpm.lock\n"
		a.evalOut = &r
		if err := (func() error { _, err := a.rpm().prepareErr(context.Background()); return err })(); err != nil {
			t.Errorf("%s: %v", db, err)
		}
	}
	for _, db := range []string{"/var/lib/other", "/opt/rpm", "/var/lib/rpm/sub", "/usr/lib/sysimage/rpm2", "/etc"} {
		a := newFakeRpmSys(t)
		a.install("polkit", polkitdPath, "polkitd")
		r := db + "\n" + db + "/.rpm.lock\n"
		a.evalOut = &r
		_, _, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
		if err == nil || errors.Is(err, ErrPkgNone) || pkgErrCode(err) != CodePkgDatabase {
			t.Errorf("%s: %v", db, err)
		}
		for _, l := range a.log {
			if strings.Contains(l, " -q") {
				t.Errorf("%s: an rpm query was run: %s", db, l)
			}
		}
	}
}

func TestRpmProgramMustBeFit(t *testing.T) {
	for name, mod := range map[string]func(p string){
		"group writable": func(p string) { os.Chmod(p, 0o775) },
		"other writable": func(p string) { os.Chmod(p, 0o757) },
		"not executable": func(p string) { os.Chmod(p, 0o644) },
		"a link":         func(p string) { os.Remove(p); os.Symlink("/bin/true", p) },
		"a folder":       func(p string) { os.Remove(p); os.Mkdir(p, 0o755) },
	} {
		a := newFakeRpmSys(t)
		mod(filepath.Join(a.fs.root, "usr/bin/rpm"))
		if _, err := a.rpm().Lookup(context.Background(), []string{"/usr/lib/h"}); err == nil || errors.Is(err, ErrPkgNone) {
			t.Errorf("%s: %v", name, err)
		}
		if len(a.log) != 0 {
			t.Errorf("%s: rpm was run: %q", name, a.log)
		}
	}
	// another owner than the checker's
	b := newFakeRpmSys(t)
	rp := b.rpm()
	rp.Owner = uint32(os.Getuid()) + 1
	if _, err := rp.Lookup(context.Background(), []string{"/usr/lib/h"}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Errorf("another owner: %v", err)
	}
	if len(b.log) != 0 {
		t.Errorf("rpm was run: %q", b.log)
	}
}

func TestRpmDatabaseFilesMustBeFit(t *testing.T) {
	for name, mod := range map[string]func(root string){
		"a link": func(r string) {
			p := filepath.Join(r, "var/lib/rpm/rpmdb.sqlite")
			os.Remove(p)
			os.Symlink("/etc/passwd", p)
		},
		"a folder":    func(r string) { p := filepath.Join(r, "var/lib/rpm/rpmdb.sqlite"); os.Remove(p); os.Mkdir(p, 0o755) },
		"wal a link":  func(r string) { os.Symlink("/etc/passwd", filepath.Join(r, "var/lib/rpm/rpmdb.sqlite-wal")) },
		"open folder": func(r string) { os.Chmod(filepath.Join(r, "var/lib/rpm"), 0o777) },
		"link folder": func(r string) {
			os.Rename(filepath.Join(r, "var/lib/rpm"), filepath.Join(r, "var/lib/rpm2"))
			os.Symlink("rpm2", filepath.Join(r, "var/lib/rpm"))
		},
		"open parent": func(r string) { os.Chmod(filepath.Join(r, "var/lib"), 0o777) },
		// the files' own permissions: owner's, no write by group or others
		"database writable by the group": func(r string) { os.Chmod(filepath.Join(r, "var/lib/rpm/rpmdb.sqlite"), 0o664) },
		"database writable by others":    func(r string) { os.Chmod(filepath.Join(r, "var/lib/rpm/rpmdb.sqlite"), 0o646) },
		"empty log writable by the group": func(r string) {
			p := filepath.Join(r, "var/lib/rpm/rpmdb.sqlite-wal")
			os.WriteFile(p, nil, 0o600)
			os.Chmod(p, 0o660)
		},
		"log writable by others": func(r string) {
			p := filepath.Join(r, "var/lib/rpm/rpmdb.sqlite-wal")
			os.WriteFile(p, []byte("x"), 0o600)
			os.Chmod(p, 0o602)
		},
	} {
		a := newFakeRpmSys(t)
		a.install("gnome", "/usr/lib/h", "AAAA")
		rp := a.rpm()
		mod(a.fs.root)
		if m, err := rp.Lookup(context.Background(), []string{"/usr/lib/h"}); err == nil || errors.Is(err, ErrPkgNone) && name != "link folder" {
			t.Errorf("%s: %v %v", name, m, err)
		}
	}
	// a database folder that is not where the lock file is
	a := newFakeRpmSys(t)
	r := "/var/lib/rpm\n/var/lib/other/.rpm.lock\n"
	a.evalOut = &r
	if err := a.rpm().WaitLock(context.Background()); !errors.Is(err, ErrPkgNone) {
		t.Errorf("a lock folder that is not there: %v", err)
	}
}

func TestRpmRunnerEnvironmentAndBounds(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0o755)
	fs := &fakeSys{t: t, root: root}
	script := func(body string) {
		fs.write("/usr/bin/rpm", "#!/bin/sh\n"+body)
		os.Chmod(filepath.Join(root, "usr/bin/rpm"), 0o755)
	}
	fs.mkdir("var/lib/rpm")
	fs.write("/var/lib/rpm/rpmdb.sqlite", "x")
	fs.write("/var/lib/rpm/.rpm.lock", "")
	check := `[ "$LC_ALL" = C ] || exit 9
[ "$PATH" = /usr/bin ] || exit 9
[ -z "$HOME" ] && [ -z "$USER" ] && [ -z "$XDG_CONFIG_HOME" ] && [ -z "$RPM_CONFIGDIR" ] || exit 9
[ -z "$(env | grep -v '^\(LC_ALL\|PATH\|PWD\|_\|SHLVL\|OLDPWD\)=')" ] || exit 9
[ "$(pwd)" = / ] || exit 9
[ -z "$(cat)" ] || exit 9
`
	script(check + `case "$1" in
-E) printf '/var/lib/rpm\n/var/lib/rpm/.rpm.lock\n';;
--dbpath) [ "$2" = /var/lib/rpm ] || exit 9; echo "file $7 is not owned by any package"; exit 1;;
esac
`)
	t.Setenv("HOME", "/home/member")
	t.Setenv("XDG_CONFIG_HOME", "/home/member/.config")
	t.Setenv("RPM_CONFIGDIR", "/home/member/rpm")
	rp := &Rpm{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	m, err := rp.Lookup(context.Background(), []string{"/usr/lib/x"})
	if err != nil || len(m) != 0 {
		t.Fatalf("%v %v", m, err)
	}
	// a program that fails
	script("exit 4\n")
	rp = &Rpm{Root: root, Owner: uint32(os.Getuid()), Now: Boottime, Sleep: sleepCtx}
	if _, err := rp.Lookup(context.Background(), []string{"/usr/lib/x"}); err == nil || errors.Is(err, ErrPkgNone) {
		t.Fatalf("%v", err)
	}
	// the cut of an output is an error whatever the exit
	_, _, code, err := runProgramWith(context.Background(), 1000, []string{"LC_ALL=C"}, filepath.Join(root, "usr/bin/rpm"))
	if err == nil && code != 4 {
		t.Fatalf("%d %v", code, err)
	}
	script("head -c 3000 /dev/zero | tr '\\0' a\nexit 1\n")
	if _, _, _, err := runProgramWith(context.Background(), 1000, []string{"LC_ALL=C"}, filepath.Join(root, "usr/bin/rpm")); err == nil {
		t.Fatalf("a long output with a failing exit is no error")
	}
}

func TestRpmProductionRunnerLimitsAndEnvironment(t *testing.T) {
	// the production runner's own environment (no HOME or XDG variable), with a
	// program that prints what it sees
	prog := filepath.Join(t.TempDir(), "p")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\nenv\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", "/home/member")
	out, errb, code, err := runRpm(context.Background(), prog)
	if err != nil || code != 0 || len(errb) != 0 {
		t.Fatalf("%v %d %q", err, code, errb)
	}
	got := strings.Fields(string(out))
	for _, v := range got {
		if strings.HasPrefix(v, "HOME=") || strings.HasPrefix(v, "XDG_") || strings.HasPrefix(v, "RPM") || strings.HasPrefix(v, "LANG") || strings.HasPrefix(v, "LC_") && v != "LC_ALL=C" {
			t.Errorf("rpm sees %s", v)
		}
	}
	if !strings.Contains(string(out), "LC_ALL=C") {
		t.Errorf("no LC_ALL=C: %q", out)
	}
}

func TestRpmDBPathAndProgramAskedOnce(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	for i := 0; i < 2; i++ {
		if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, l := range a.log {
		if strings.HasPrefix(l, "rpm -E ") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("rpm -E asked %d times", n)
	}
}

// ---- the lock, and the database's quiet

func holdRpmLock(t *testing.T, p string) (release func()) {
	t.Helper()
	return holdRpmLockKind(t, p, false)
}

// holdRpmLockKind holds a write lock (rpm's transaction), or a read lock, in
// another process.
func holdRpmLockKind(t *testing.T, p string, read bool) (release func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run", "^TestPkgLockHolder$")
	cmd.Env = append(os.Environ(), "VETTID_TEST_PKG_LOCK="+p)
	if read {
		cmd.Env = append(cmd.Env, "VETTID_TEST_PKG_LOCK_READ=1")
	}
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if sc.Text() == "locked" {
			break
		}
		if strings.HasPrefix(sc.Text(), "error") {
			t.Fatal(sc.Text())
		}
	}
	var once bool
	release = func() {
		if !once {
			once = true
			in.Close()
			cmd.Wait()
		}
	}
	t.Cleanup(release)
	return release
}

func TestRpmTransactionLockIsTheLock(t *testing.T) {
	a := newFakeRpmSys(t)
	rp := a.rpm()
	if err := rp.WaitLock(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := rp.LockFree(); err != nil {
		t.Fatal(err)
	}
	// the lock file's presence is not a lock (rpm leaves it there)
	lck := filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock")
	release := holdRpmLock(t, lck)
	start := time.Now()
	err := rp.WaitLock(context.Background())
	if !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "/var/lib/rpm/.rpm.lock") || strings.Contains(err.Error(), a.fs.root) {
		t.Fatalf("%v", err)
	}
	if e := time.Since(start); e < 250*time.Millisecond || e > 5*time.Second {
		t.Fatalf("waited %v", e)
	}
	if err := rp.LockFree(); !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), ".rpm.lock") {
		t.Fatalf("%v", err)
	}
	// the whole check is not made
	a.install("polkit", polkitdPath, "polkitd")
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{rp}, Polkitd: []string{polkitdPath}}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: polkitdPath}}); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
	release()
	if err := rp.LockFree(); err != nil {
		t.Fatalf("released: %v", err)
	}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: polkitdPath}}); err != nil {
		t.Fatalf("released: %v", err)
	}
}

// Any user can take a read lock on the world-readable lock file; it must not
// hold the check off. Only a write lock (rpm's transaction) is "held".
func TestRpmReadLockIsNotTheTransactionLock(t *testing.T) {
	a := newFakeRpmSys(t)
	rp := a.rpm()
	lck := filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock")
	release := holdRpmLockKind(t, lck, true)
	if err := rp.LockFree(); err != nil {
		t.Fatalf("a read lock counts as held: %v", err)
	}
	if err := rp.WaitLock(context.Background()); err != nil {
		t.Fatalf("a read lock is waited for: %v", err)
	}
	release()
	release = holdRpmLockKind(t, lck, false)
	defer release()
	if err := rp.LockFree(); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("a write lock is not held: %v", err)
	}
}

// The lock file must be the owner's regular file (the folders' own checks
// cannot stand for it: they are of another file).
func TestRpmLockFileFitPredicate(t *testing.T) {
	reg := unix.Stat_t{Mode: unix.S_IFREG | 0o644, Uid: 0}
	if !rpmLockFileFit(&reg, 0) {
		t.Error("the owner's regular file is not fit")
	}
	if rpmLockFileFit(&reg, 1000) {
		t.Error("a file of another owner is fit")
	}
	for _, m := range []uint32{unix.S_IFDIR, unix.S_IFLNK, unix.S_IFIFO, unix.S_IFSOCK, unix.S_IFCHR, unix.S_IFBLK} {
		st := unix.Stat_t{Mode: m | 0o644, Uid: 0}
		if rpmLockFileFit(&st, 0) {
			t.Errorf("mode %o is fit", m)
		}
	}
}

// With root (the root-owned test run), a lock file of another owner in a
// folder chain that is the checked owner's is refused by the file's own check.
func TestRpmLockFileOfAnotherOwnerIsNotTrusted(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give the lock file to another user")
	}
	a := newFakeRpmSys(t)
	if err := os.Chown(filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"), 1234, 1234); err != nil {
		t.Fatal(err)
	}
	rp := a.rpm()
	rp.Owner = 0
	if err := rp.LockFree(); !errors.Is(err, ErrFile) {
		t.Fatalf("%v", err)
	}
}

func TestRpmLockHeldThenReleased(t *testing.T) {
	a := newFakeRpmSys(t)
	rp := a.rpm()
	rp.LockWait = 10 * time.Second
	release := holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
	done := make(chan error, 1)
	go func() { done <- rp.WaitLock(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("returned with the lock held: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not return after the release")
	}
}

func TestRpmLockFileThatIsNotFit(t *testing.T) {
	for name, mod := range map[string]func(p string){
		"a link":   func(p string) { os.Remove(p); os.Symlink("nowhere", p) },
		"a folder": func(p string) { os.Remove(p); os.Mkdir(p, 0o755) },
	} {
		a := newFakeRpmSys(t)
		rp := a.rpm()
		mod(filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
		if err := rp.LockFree(); err == nil {
			t.Errorf("%s: free", name)
		}
	}
	// a lock file that is not there is free
	a := newFakeRpmSys(t)
	os.Remove(filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
	if err := a.rpm().LockFree(); err != nil {
		t.Fatal(err)
	}
	// another owner's lock file is not trusted
	b := newFakeRpmSys(t)
	rp := b.rpm()
	rp.Owner = uint32(os.Getuid()) + 1
	if err := rp.LockFree(); err == nil {
		t.Fatal("a lock file of another owner")
	}
}

func TestRpmLockTakenDuringTheReading(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	var release func()
	a.onRun = func(n int) {
		a.mu.Lock()
		l := a.log[len(a.log)-1]
		a.mu.Unlock()
		if strings.HasSuffix(l, " -- gnome-1.0-1.fc44.x86_64") && release == nil { // the last question of the reading
			release = holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
		}
	}
	_, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v (runs %d)", err, a.runs)
	}
}

func TestRpmClockErrorIsNotFree(t *testing.T) {
	a := newFakeRpmSys(t)
	rp := a.rpm()
	rp.Now = func() (int64, error) { return 0, errors.New("no clock") }
	if err := rp.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "/var/lib/rpm/.rpm.lock") {
		t.Fatalf("%v", err)
	}
	holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
	calls := 0
	rp.Now = func() (int64, error) {
		calls++
		if calls > 1 {
			return 0, errors.New("no clock")
		}
		return 1, nil
	}
	if err := rp.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) || !strings.Contains(err.Error(), "/var/lib/rpm/.rpm.lock") {
		t.Fatalf("%v", err)
	}
}

// waitClockTick waits until the file system's clock for file times is later
// than the modification time of p, so a write that follows gets a different
// time (the kernel's clock is coarse: a rewrite of the same length within one
// tick keeps the size, inode, modification time and change time). It makes
// fresh files and compares their time with p's, for at most two seconds.
func waitClockTick(t *testing.T, p string) {
	t.Helper()
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(t.TempDir(), "tick")
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if err := os.WriteFile(probe, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if pi, err := os.Stat(probe); err == nil && pi.ModTime().After(st.ModTime()) {
			return
		}
	}
	t.Fatal("the clock for file times did not move on")
}

func TestRpmDatabaseChangedDuringTheRead(t *testing.T) {
	db := "var/lib/rpm/rpmdb.sqlite"
	wal := "var/lib/rpm/rpmdb.sqlite-wal"
	for name, mod := range map[string]func(root string){
		"rewritten": func(r string) { os.WriteFile(filepath.Join(r, db), []byte("database, a transaction later"), 0o644) },
		"same size": func(r string) {
			waitClockTick(t, filepath.Join(r, db))
			os.WriteFile(filepath.Join(r, db), []byte("DATABASE"), 0o644)
		},
		"touched": func(r string) { os.Chtimes(filepath.Join(r, db), time.Unix(9, 0), time.Unix(9, 0)) },
		"replaced": func(r string) {
			os.Rename(filepath.Join(r, db), filepath.Join(r, db+".old"))
			os.WriteFile(filepath.Join(r, db), []byte("database"), 0o644)
		},
		"log written": func(r string) { os.WriteFile(filepath.Join(r, wal), []byte("frames"), 0o644) },
		"database removed": func(r string) {
			os.Remove(filepath.Join(r, db))
			os.WriteFile(filepath.Join(r, "var/lib/rpm/Packages.db"), []byte("x"), 0o644)
		},
	} {
		a := newFakeRpmSys(t)
		a.install("gnome", "/usr/lib/h", "AAAA")
		c := a.checker()
		first := true
		a.onRun = func(int) {
			a.mu.Lock()
			l := a.log[len(a.log)-1]
			a.mu.Unlock()
			if strings.HasSuffix(l, " -- gnome-1.0-1.fc44.x86_64") && first {
				first = false
				mod(a.fs.root)
			}
		}
		_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
		if err == nil && files[0].Status == PkgOK {
			t.Errorf("%s: ok", name)
		}
		if err != nil && !errors.Is(err, ErrPkgLocked) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// an empty write-ahead log that appears is not a change (a reader makes it)
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	first := true
	a.onRun = func(int) {
		a.mu.Lock()
		l := a.log[len(a.log)-1]
		a.mu.Unlock()
		if strings.HasSuffix(l, " -- gnome-1.0-1.fc44.x86_64") && first {
			first = false
			os.WriteFile(filepath.Join(a.fs.root, wal), nil, 0o644)
		}
	}
	if _, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}}); err != nil || files[0].Status != PkgOK {
		t.Fatalf("%v %+v", err, files)
	}
}

// A change that leaves the inode, size and modification time as they were is
// seen by its change time (a chmod to the same mode, a link made).
func TestRpmDatabaseChangeOfTheChangeTimeOnlyIsSeen(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	c := a.checker()
	db := filepath.Join(a.fs.root, "var/lib/rpm/rpmdb.sqlite")
	first := true
	a.onRun = func(int) {
		a.mu.Lock()
		l := a.log[len(a.log)-1]
		a.mu.Unlock()
		if strings.HasSuffix(l, " -- gnome-1.0-1.fc44.x86_64") && first {
			first = false
			var st os.FileInfo
			st, _ = os.Stat(db)
			time.Sleep(60 * time.Millisecond) // the kernel's clock for a file's times is coarse
			if err := os.Chmod(db, st.Mode().Perm()); err != nil {
				t.Error(err)
			}
			if st2, _ := os.Stat(db); !st2.ModTime().Equal(st.ModTime()) || st2.Size() != st.Size() {
				t.Error("the fixture changed more than the change time")
			}
		}
	}
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if err == nil && files[0].Status == PkgOK {
		t.Fatal("a change of the change time alone passed")
	}
	if err != nil && !errors.Is(err, ErrPkgLocked) {
		t.Fatal(err)
	}
}

// ---- which manager

func TestRpmManagerChoice(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("polkit", polkitdPath, "polkitd")
	rp := a.rpm()
	c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{rp}, Polkitd: []string{polkitdPath}}
	b, err := c.Manager(context.Background())
	if err != nil || b.Name() != "rpm" {
		t.Fatalf("%v %v", b, err)
	}
	// with dpkg's database that lists it too, there are two
	a.fs.mkdir("var/lib/dpkg/info")
	a.fs.pkgs["polkit"] = []string{polkitdPath}
	a.fs.flush()
	d := a.fs.dpkg()
	c = &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{d, rp}, Polkitd: []string{polkitdPath}}
	if _, err := c.Manager(context.Background()); !errors.Is(err, ErrPkgManyManager) {
		t.Fatalf("%v", err)
	}
	// rpm that owns nothing is no manager
	e := newFakeRpmSys(t)
	e.fs.write(polkitdPath, "polkitd")
	c = &PkgChecker{Root: e.fs.root, Backends: []PkgBackend{e.rpm()}, Polkitd: []string{polkitdPath}}
	if _, err := c.Manager(context.Background()); !errors.Is(err, ErrPkgNoManager) {
		t.Fatalf("%v", err)
	}
}

// A change of the database during Manager's first look is waited for like a
// lock held and the look is made again, not a result at once; a database that
// keeps changing is still pkg_locked.
func TestRpmDatabaseChangedDuringTheManagersFirstLook(t *testing.T) {
	for _, always := range []bool{false, true} {
		a := newFakeRpmSys(t)
		a.install("gnome", "/usr/lib/h", "AAAA")
		c := a.checker()
		db := filepath.Join(a.fs.root, "var/lib/rpm/rpmdb.sqlite")
		seen := 0
		a.onRun = func(int) {
			a.mu.Lock()
			l := a.log[len(a.log)-1]
			a.mu.Unlock()
			if strings.HasSuffix(l, " -- polkit-1.0-1.fc44.x86_64") && (always || seen == 0) {
				seen++
				os.WriteFile(db, []byte(strings.Repeat("d", 8+seen)), 0o644)
			}
		}
		_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
		if always {
			if !errors.Is(err, ErrPkgLocked) {
				t.Errorf("a database that keeps changing: %v", err)
			}
			continue
		}
		if err != nil || files[0].Status != PkgOK || seen != 1 {
			t.Errorf("one change: %v %+v (%d)", err, files, seen)
		}
	}
}

func TestRpmProductionCheckerHasRpm(t *testing.T) {
	c := NewPkgChecker()
	var names []string
	for _, b := range c.Backends {
		names = append(names, b.Name())
	}
	if strings.Join(names, " ") != "dpkg pacman rpm" {
		t.Fatalf("%v", names)
	}
}

func TestParseRpmRecordSections(t *testing.T) {
	p := &fakeRpmPkg{n: rpmNEVRA{name: "a", version: "1", release: "2", arch: "noarch"}, algo: "8"}
	p.files = []fakeRpmFile{{name: "/x", digest: sha("x"), mode: rpmRegular, size: 1, vflags: rpmAllVer}}
	m, err := parseRpmRecord([]byte(p.render()), p.n, map[string]bool{"/x": true}, func(s string) string { return s })
	if err != nil || len(m) != 1 || m["/x"].digest != sha("x") || m["/x"].algo != "sha256" || m["/x"].count != 1 {
		t.Fatalf("%v %+v", err, m)
	}
	// a file over 4 GB (LONGFILESIZES answers where FILESIZES is empty)
	p.files[0].size = 4718592000
	m, err = parseRpmRecord([]byte(p.render()), p.n, map[string]bool{"/x": true}, func(s string) string { return s })
	if err != nil || m["/x"].size != 4718592000 {
		t.Fatalf("%v %+v", err, m)
	}
	p.files[0].size = 1
	// a file that is not wanted is not kept, and its numbers are not read
	p.files = append(p.files, fakeRpmFile{name: "/y", digest: "zz", mode: rpmRegular})
	m, err = parseRpmRecord([]byte(p.render()), p.n, map[string]bool{"/x": true}, func(s string) string { return s })
	if err != nil || len(m) != 1 {
		t.Fatalf("%v %+v", err, m)
	}
	if _, err := parseRpmRecord([]byte(p.render()), p.n, map[string]bool{"/y": true}, func(s string) string { return s }); err == nil {
		t.Fatal("a wanted file with a digest that is not hexadecimal")
	}
}

// allocated is the bytes f allocates.
func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

// Separators are counted before anything is split, at every level: a record
// with millions of sections or fields, and an owner answer with millions of
// lines, are refused and the split's slice (16 bytes a piece) is never made.
func TestRpmSeparatorsAreCountedBeforeTheSplit(t *testing.T) {
	const n = 2 << 20 // a split would allocate 32 MB; the input is 2 MB
	const limit = 10 << 20
	asked := rpmNEVRA{name: "a", version: "1", release: "2", arch: "noarch"}
	canon := func(s string) string { return s }
	p := &fakeRpmPkg{n: asked, algo: "8"}
	p.files = []fakeRpmFile{{name: "/x", digest: sha("x"), mode: rpmRegular, size: 1, vflags: rpmAllVer}}
	good := p.render()
	if _, err := parseRpmRecord([]byte(good), asked, map[string]bool{"/x": true}, canon); err != nil {
		t.Fatal(err)
	}
	// the record into sections
	sections := []byte(strings.Repeat(rpmSepSection, n))
	// the header into fields (the sections are right)
	secs := strings.SplitN(good, rpmSepSection, 2)
	header := []byte(strings.Repeat(rpmSepElement, n) + rpmSepSection + secs[1])
	for name, in := range map[string][]byte{"sections": sections, "fields": header} {
		var err error
		if got := allocated(func() { _, err = parseRpmRecord(in, asked, map[string]bool{"/x": true}, canon) }); err == nil || got > limit {
			t.Errorf("%s: %v, %d bytes allocated", name, err, got)
		}
	}
	// the owner answer into lines
	a := newFakeRpmSys(t)
	a.rawQf["/x"] = qoAnswer{out: strings.Repeat("\n", n)}
	rp := a.rpm()
	if err := rp.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	var err error
	if got := allocated(func() { _, err = rp.ownersOf(context.Background(), "/x") }); err == nil || got > limit {
		t.Errorf("lines: %v, %d bytes allocated", err, got)
	}
	// the limit itself: 64 owners are read, 65 are not
	line := strings.Join(asked.fields(), rpmSepElement) + "\n"
	a.rawQf["/x"] = qoAnswer{out: strings.Repeat(line, maxRpmOwners)}
	if o, err := rp.ownersOf(context.Background(), "/x"); err != nil || len(o) != maxRpmOwners {
		t.Errorf("%d owners: %v", len(o), err)
	}
	a.rawQf["/x"] = qoAnswer{out: strings.Repeat(line, maxRpmOwners+1)}
	if _, err := rp.ownersOf(context.Background(), "/x"); err == nil {
		t.Error("one owner too many")
	}
}

// The files of the database are the owner's: a file of another owner is not
// read, whichever of them it is.
func TestRpmDatabaseFilesOfAnotherOwnerAreRefused(t *testing.T) {
	a := newFakeRpmSys(t)
	dir := filepath.Join(a.fs.root, "var/lib/rpm")
	wal := filepath.Join(dir, "rpmdb.sqlite-wal")
	if err := os.WriteFile(wal, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	rp := a.rpm()
	if _, err := rp.fingerprint(dfd); err != nil {
		t.Fatalf("the owner's files: %v", err)
	}
	rp.Owner = uint32(os.Getuid()) + 1
	if _, err := rp.fingerprint(dfd); !errors.Is(err, errUnread) {
		t.Fatalf("another owner's files: %v", err)
	}
	// the log alone, the main file being the owner's: the log's own check
	st, err := os.Stat(filepath.Join(dir, "rpmdb.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		rp.Owner = uint32(st.Sys().(*syscall.Stat_t).Uid)
		if err := os.Chown(wal, 1234, 1234); err != nil {
			t.Fatal(err)
		}
		if _, err := rp.fingerprint(dfd); !errors.Is(err, errUnread) {
			t.Fatalf("the log of another owner: %v", err)
		}
	}
}

// The sizes are asked as LONGFILESIZES (FILESIZES is "(none)" over 4 GB).
func TestRpmQueryFormatAsksLongFileSizes(t *testing.T) {
	if !strings.Contains(rpmQueryFormat, "%{LONGFILESIZES}") || !strings.Contains(rpmQueryFormat, "%{LONGFILESIZES:arraysize}") ||
		strings.Contains(rpmQueryFormat, "%{FILESIZES") {
		t.Errorf("the format: %q", rpmQueryFormat)
	}
}

// The wait of Manager's first look is the caller's: it ends with the caller's
// context, and with the lock's own wait.
func TestRpmManagerWaitErrors(t *testing.T) {
	setup := func() (*PkgChecker, *Rpm, func()) {
		a := newFakeRpmSys(t)
		a.install("polkit", polkitdPath, "polkitd")
		rp := a.rpm()
		c := &PkgChecker{Root: a.fs.root, Backends: []PkgBackend{rp}, Polkitd: []string{polkitdPath}}
		db := filepath.Join(a.fs.root, "var/lib/rpm/rpmdb.sqlite")
		var release func()
		a.onRun = func(int) {
			a.mu.Lock()
			l := a.log[len(a.log)-1]
			a.mu.Unlock()
			if release == nil && strings.HasSuffix(l, " -- polkit-1.0-1.fc44.x86_64") {
				os.WriteFile(db, []byte("changed"), 0o644)
				release = holdRpmLock(t, filepath.Join(a.fs.root, "var/lib/rpm/.rpm.lock"))
			}
		}
		return c, rp, func() {
			if release != nil {
				release()
			}
		}
	}
	// the caller's context ends the wait
	c, rp, done := setup()
	rp.LockWait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.Manager(ctx)
	done()
	if !errors.Is(err, context.Canceled) || time.Since(start) > 10*time.Second {
		t.Errorf("cancelled: %v after %v", err, time.Since(start))
	}
	// the lock held for the whole wait is pkg_locked
	c, rp, done = setup()
	rp.LockWait = 200 * time.Millisecond
	_, err = c.Manager(context.Background())
	done()
	if !errors.Is(err, ErrPkgLocked) {
		t.Errorf("held: %v", err)
	}
}

// rpm writing anything on standard error while it says no package owns the
// file is not "unowned": the file is not checked.
func TestRpmUnownedWithStderrIsNotUnowned(t *testing.T) {
	a := newFakeRpmSys(t)
	a.install("gnome", "/usr/lib/h", "AAAA")
	a.rawQf["/usr/lib/h"] = qoAnswer{out: "file /usr/lib/h is not owned by any package\n", err: "warning: x\n", code: 1}
	_, files, err := a.checker().Check(context.Background(), []PkgInput{{Path: "/usr/lib/h"}})
	if err == nil && (files[0].Status == PkgUnowned || !rpmNotChecked(files[0].Status)) {
		t.Fatalf("%+v", files[0])
	}
	// and directly: the owner question is an error, not "no owner"
	rp := a.rpm()
	if err := rp.prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o, err := rp.ownersOf(context.Background(), "/usr/lib/h"); err == nil || o != nil {
		t.Fatalf("%v %v", o, err)
	}
}
