//go:build linux

package checker

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeSys is a system under a temp root with a dpkg database: files, links
// and packages that list them.
type fakeSys struct {
	t    *testing.T
	root string
	pkgs map[string][]string // package: listed paths
	sums map[string][]string // package: md5sums lines
	// status overrides a package's Status line (default install ok installed);
	// noStatus drops the file, badStatus writes one that can't be read
	status    map[string]string
	noStatus  bool
	badStatus bool
	conf      map[string][]string // package: Conffiles paths
}

func newFakeSys(t *testing.T) *fakeSys {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fakeSys{t: t, root: root, pkgs: map[string][]string{}, sums: map[string][]string{}, status: map[string]string{}, conf: map[string][]string{}}
	f.mkdir("var/lib/dpkg/info")
	f.flush()
	return f
}

func (f *fakeSys) mkdir(rel string) {
	f.t.Helper()
	// every level is made 0755 whatever the umask (the chain walk refuses
	// a folder open to group or others for writing)
	cur := f.root
	for _, el := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, el)
		if err := os.Mkdir(cur, 0o755); err != nil && !os.IsExist(err) {
			f.t.Fatal(err)
		}
		if err := os.Chmod(cur, 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fakeSys) write(p, content string) {
	f.t.Helper()
	f.mkdir(filepath.Dir(strings.TrimPrefix(p, "/")))
	if err := os.WriteFile(filepath.Join(f.root, p), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeSys) link(p, target string) {
	f.t.Helper()
	f.mkdir(filepath.Dir(strings.TrimPrefix(p, "/")))
	if err := os.Symlink(target, filepath.Join(f.root, p)); err != nil {
		f.t.Fatal(err)
	}
}

// own makes pkg list p, with an md5sums line for it when withSum.
func (f *fakeSys) own(pkg, p, content string, withSum bool) {
	f.pkgs[pkg] = append(f.pkgs[pkg], p)
	if withSum {
		s := md5.Sum([]byte(content))
		f.sums[pkg] = append(f.sums[pkg], hex.EncodeToString(s[:])+"  "+strings.TrimPrefix(p, "/"))
	}
	f.flush()
}

// withSums gives pkg an md5sums file (with an entry for something else), as
// a package that ships regular files has; one without it has every path
// possibly regular.
func (f *fakeSys) withSums(pkg string) {
	f.sums[pkg] = append(f.sums[pkg], strings.Repeat("0", 32)+"  usr/share/unrelated")
}

// install writes a file and has pkg own it, with its sum.
func (f *fakeSys) install(pkg, p, content string) {
	f.write(p, content)
	f.own(pkg, p, content, true)
}

func (f *fakeSys) flush() {
	var st strings.Builder
	var names []string
	for pkg := range f.pkgs {
		names = append(names, pkg)
	}
	sort.Strings(names)
	for _, pkg := range names {
		name, arch, ok := strings.Cut(pkg, ":")
		if !ok {
			arch = "amd64"
		}
		line, set := f.status[pkg]
		if !set {
			line = "install ok installed"
		}
		fmt.Fprintf(&st, "Package: %s\nArchitecture: %s\n", name, arch)
		if line != "-" {
			fmt.Fprintf(&st, "Status: %s\n", line)
		}
		if cf := f.conf[pkg]; len(cf) > 0 {
			st.WriteString("Conffiles:\n")
			for _, c := range cf {
				fmt.Fprintf(&st, " %s %s\n", c, strings.Repeat("0", 32))
			}
		}
		st.WriteString("Description: x\n y\n\n")
	}
	statusPath := filepath.Join(f.root, "var/lib/dpkg/status")
	switch {
	case f.noStatus:
		os.Remove(statusPath)
	case f.badStatus:
		put(f.t, statusPath, "this is not a status file\n")
	default:
		put(f.t, statusPath, st.String())
	}
	info := filepath.Join(f.root, "var/lib/dpkg/info")
	for pkg, l := range f.pkgs {
		put(f.t, filepath.Join(info, pkg+".list"), strings.Join(append([]string{"/."}, l...), "\n")+"\n")
		if s, ok := f.sums[pkg]; ok {
			put(f.t, filepath.Join(info, pkg+".md5sums"), strings.Join(s, "\n")+"\n")
		}
	}
}

func put(t *testing.T, p, c string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
}

const polkitdPath = "/usr/lib/polkit-1/polkitd"

func (f *fakeSys) dpkg() *Dpkg {
	return &Dpkg{Root: f.root, Owner: uint32(os.Getuid()), LockWait: 300 * time.Millisecond, Poll: 20 * time.Millisecond, Now: Boottime, Sleep: sleepCtx}
}

// checker makes polkitd's program owned by dpkg's polkit package first.
func (f *fakeSys) checker() *PkgChecker {
	if _, err := os.Lstat(filepath.Join(f.root, polkitdPath)); err != nil {
		f.install("polkitd", polkitdPath, "polkitd")
	}
	return &PkgChecker{Root: f.root, Backends: []PkgBackend{f.dpkg()}, Polkitd: []string{polkitdPath}, AltOwner: uint32(os.Getuid()), AltWatched: func() bool { return true }}
}

func (f *fakeSys) check(in ...PkgInput) []PkgFile {
	f.t.Helper()
	_, files, err := f.checker().Check(context.Background(), in)
	if err != nil {
		f.t.Fatal(err)
	}
	return files
}

func one(f *fakeSys, p string) PkgFile {
	f.t.Helper()
	return f.check(PkgInput{Path: p, Kind: PkgHelper})[0]
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestPkgOwnedAndMatching(t *testing.T) {
	f := newFakeSys(t)
	f.install("gnome", "/usr/libexec/gsd-backlight-helper", "helper v1")
	got := one(f, "/usr/libexec/gsd-backlight-helper")
	if got.Status != PkgOK || len(got.Records) != 1 || got.Records[0] != (FileDigest{Path: "/usr/libexec/gsd-backlight-helper", Digest: sha("helper v1")}) {
		t.Fatalf("%+v", got)
	}
}

func TestPkgChangedDigest(t *testing.T) {
	f := newFakeSys(t)
	f.install("gnome", "/usr/libexec/h", "AAAA")
	f.write("/usr/libexec/h", "BBBB") // the same size, another content
	if got := one(f, "/usr/libexec/h"); got.Status != PkgChanged || got.Records != nil {
		t.Fatalf("%+v", got)
	}
}

// dpkg's md5sums records no size: a file of another size has another MD5.
func TestPkgChangedSizeUnderDpkg(t *testing.T) {
	f := newFakeSys(t)
	f.install("gnome", "/usr/libexec/h", "AAAA")
	f.write("/usr/libexec/h", "AAAAA")
	if got := one(f, "/usr/libexec/h"); got.Status != PkgChanged {
		t.Fatalf("%+v", got)
	}
}

// fakeBackend answers from a table, for the rules dpkg's records can't
// show (a recorded size, a recorded link target, another manager).
type fakeBackend struct {
	name    string
	entries map[string]PkgEntry
	none    bool
	err     error
	// lockAfter is what the probe after the reading says
	lockAfter error
}

func (b *fakeBackend) Name() string                   { return b.name }
func (b *fakeBackend) WaitLock(context.Context) error { return nil }
func (b *fakeBackend) LockFree() error                { return b.lockAfter }
func (b *fakeBackend) Lookup(_ context.Context, ps []string) (map[string]PkgEntry, error) {
	if b.none {
		return nil, ErrPkgNone
	}
	if b.err != nil {
		return nil, b.err
	}
	out := map[string]PkgEntry{}
	for _, p := range ps {
		if e, ok := b.entries[p]; ok {
			out[p] = e
		}
	}
	return out, nil
}

// A manager that records a size has it compared even when the digest
// matches (the size is "digest or size", §11.4), and a recorded link target
// is compared.
func TestPkgSizeAndRecordedLinkTargetAreCompared(t *testing.T) {
	f := newFakeSys(t)
	f.write(polkitdPath, "polkitd")
	f.write("/usr/libexec/h", "AAAA")
	f.link("/usr/libexec/l", "h")
	tgt := "h"
	other := "elsewhere"
	be := &fakeBackend{name: "fake", entries: map[string]PkgEntry{
		polkitdPath:       {Owners: []string{"p"}, Algo: "sha256", Sum: sha("polkitd"), Size: 7},
		"/usr/libexec/h":  {Owners: []string{"p"}, Algo: "sha256", Sum: sha("AAAA"), Size: 4},
		"/usr/libexec/l":  {Owners: []string{"p"}, Target: &tgt},
		"/usr/libexec/h2": {Owners: []string{"p"}, Algo: "sha256", Sum: sha("AAAA"), Size: 5}, // right digest, wrong size
		"/usr/libexec/l2": {Owners: []string{"p"}, Target: &other},
	}}
	f.write("/usr/libexec/h2", "AAAA")
	f.link("/usr/libexec/l2", "h")
	c := &PkgChecker{Root: f.root, Backends: []PkgBackend{be}, Polkitd: []string{polkitdPath}}
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}, {Path: "/usr/libexec/l"}, {Path: "/usr/libexec/h2"}, {Path: "/usr/libexec/l2"}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []PkgStatus{PkgOK, PkgOK, PkgChanged, PkgChanged} {
		if files[i].Status != want {
			t.Errorf("%s: %s, want %s", files[i].Path, files[i].Status, want)
		}
	}
}

// A changed time or mode alone is not a change (§11.4).
func TestPkgTimeOnlyChangeIsFine(t *testing.T) {
	f := newFakeSys(t)
	f.install("gnome", "/usr/libexec/h", "AAAA")
	old := time.Unix(1_000_000, 0)
	if err := os.Chtimes(filepath.Join(f.root, "usr/libexec/h"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(f.root, "usr/libexec/h"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := one(f, "/usr/libexec/h"); got.Status != PkgOK {
		t.Fatalf("%+v", got)
	}
}

func TestPkgUnownedFile(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/local/share/polkit-1/actions/x.policy", "x")
	if got := one(f, "/usr/local/share/polkit-1/actions/x.policy"); got.Status != PkgUnowned || got.Records != nil {
		t.Fatalf("%+v", got)
	}
}

func TestPkgNoRecordedDigest(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/libexec/a", "a")
	f.own("p", "/usr/libexec/a", "a", false) // no md5sums at all
	f.write("/usr/libexec/b", "b")
	f.own("q", "/usr/libexec/b", "b", false)
	f.sums["q"] = []string{strings.Repeat("0", 32) + "  usr/libexec/other"} // md5sums without b
	f.flush()
	for _, p := range []string{"/usr/libexec/a", "/usr/libexec/b"} {
		if got := one(f, p); got.Status != PkgNoDigest {
			t.Errorf("%s: %+v", p, got)
		}
	}
}

func TestPkgFileMoreThanOnePackageClaims(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/libexec/a", "a")
	f.own("q", "/usr/libexec/a", "a", true)
	if got := one(f, "/usr/libexec/a"); got.Status != PkgMultiple {
		t.Fatalf("%+v", got)
	}
}

func TestPkgLinkAndItsTarget(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/share/real/x.policy", "policy")
	f.link("/usr/share/polkit-1/x.policy", "../real/x.policy")
	f.own("p", "/usr/share/polkit-1/x.policy", "", false)
	got := one(f, "/usr/share/polkit-1/x.policy")
	if got.Status != PkgOK || got.Final != "/usr/share/real/x.policy" {
		t.Fatalf("%+v", got)
	}
	want := []FileDigest{
		{Path: "/usr/share/polkit-1/x.policy", Digest: sha("../real/x.policy"), Link: "../real/x.policy"},
		{Path: "/usr/share/real/x.policy", Digest: sha("policy")},
	}
	if fmt.Sprint(got.Records) != fmt.Sprint(want) {
		t.Fatalf("%v, want %v", got.Records, want)
	}
	// Retargeted at a file with the same content: the record differs, so a
	// later comparison sees it (dpkg records no target).
	f.install("p", "/usr/share/real/y.policy", "policy")
	os.Remove(filepath.Join(f.root, "usr/share/polkit-1/x.policy"))
	f.link("/usr/share/polkit-1/x.policy", "../real/y.policy")
	again := one(f, "/usr/share/polkit-1/x.policy")
	if again.Status != PkgOK || fmt.Sprint(again.Records) == fmt.Sprint(want) || again.Records[0].Link != "../real/y.policy" {
		t.Fatalf("%+v", again)
	}
}

func TestPkgLinkNotListedByAPackage(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/share/real/x.policy", "policy")
	f.link("/usr/share/polkit-1/x.policy", "../real/x.policy") // nobody lists the link
	if got := one(f, "/usr/share/polkit-1/x.policy"); got.Status != PkgUnowned {
		t.Fatalf("%+v", got)
	}
}

// A folder on the way that is a link must be listed too.
func TestPkgFolderLinkOnTheWay(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/real/x", "x")
	f.link("/alias", "usr/real")
	if got := one(f, "/alias/x"); got.Status != PkgUnowned {
		t.Fatalf("%+v", got)
	}
	f.own("p", "/alias", "", false)
	if got := one(f, "/alias/x"); got.Status != PkgOK || got.Records[0].Link != "usr/real" {
		t.Fatalf("%+v", got)
	}
}

func TestPkgLinkLoopAndDangling(t *testing.T) {
	f := newFakeSys(t)
	f.link("/usr/libexec/a", "b")
	f.link("/usr/libexec/b", "a")
	f.link("/usr/libexec/dangling", "nowhere")
	if got := one(f, "/usr/libexec/a"); got.Status != PkgLoop {
		t.Fatalf("%+v", got)
	}
	if got := one(f, "/usr/libexec/dangling"); got.Status != PkgUnowned { // a link no package lists
		t.Fatalf("%+v", got)
	}
	f.withSums("p")
	f.own("p", "/usr/libexec/dangling", "", false)
	if got := one(f, "/usr/libexec/dangling"); got.Status != PkgAbsent {
		t.Fatalf("%+v", got)
	}
	if got := one(f, "/usr/libexec/missing"); got.Status != PkgAbsent {
		t.Fatalf("%+v", got)
	}
}

func TestPkgNotARegularFile(t *testing.T) {
	f := newFakeSys(t)
	f.mkdir("usr/libexec/d")
	f.own("p", "/usr/libexec/d", "", false)
	if got := one(f, "/usr/libexec/d"); got.Status != PkgUnreadable {
		t.Fatalf("%+v", got)
	}
}

// The lock is held by another process: a helper process of this test binary.
func TestPkgLockHolder(t *testing.T) {
	p := os.Getenv("VETTID_TEST_PKG_LOCK")
	if p == "" {
		return
	}
	// VETTID_TEST_PKG_LOCK_READ=1: a read lock on a file opened for reading,
	// as any user can take one on a world-readable lock file
	flags, typ := unix.O_RDWR|unix.O_CREAT, int16(unix.F_WRLCK)
	if os.Getenv("VETTID_TEST_PKG_LOCK_READ") == "1" {
		flags, typ = unix.O_RDONLY, int16(unix.F_RDLCK)
	}
	fd, err := unix.Open(p, flags, 0o644)
	if err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
	fl := unix.Flock_t{Type: typ}
	if err := unix.FcntlFlock(uintptr(fd), unix.F_SETLK, &fl); err != nil {
		fmt.Println("error", err)
		os.Exit(1)
	}
	fmt.Println("locked")
	_, _ = bufio.NewReader(os.Stdin).ReadByte() // until the test closes our stdin
	os.Exit(0)
}

func holdLock(t *testing.T, f *fakeSys) (release func()) {
	t.Helper()
	return holdLockOn(t, f, "lock-frontend")
}

func holdLockOn(t *testing.T, f *fakeSys, name string) (release func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run", "^TestPkgLockHolder$")
	cmd.Env = append(os.Environ(), "VETTID_TEST_PKG_LOCK="+filepath.Join(f.root, "var/lib/dpkg", name))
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

func TestPkgLockHeldThenReleased(t *testing.T) {
	f := newFakeSys(t)
	d := f.dpkg()
	d.LockWait = 10 * time.Second
	release := holdLock(t, f)
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- d.WaitLock(context.Background()) }()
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
	if time.Since(start) < 300*time.Millisecond {
		t.Fatal("did not wait")
	}
}

func TestPkgLockNeverReleased(t *testing.T) {
	f := newFakeSys(t)
	holdLock(t, f)
	d := f.dpkg()
	start := time.Now()
	if err := d.WaitLock(context.Background()); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
	if e := time.Since(start); e < 250*time.Millisecond || e > 5*time.Second {
		t.Fatalf("waited %v", e)
	}
	// The whole check is not made, and says why.
	c := f.checker()
	c.Backends = []PkgBackend{d}
	if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/x"}}); !errors.Is(err, ErrPkgLocked) {
		t.Fatalf("%v", err)
	}
}

func TestPkgLockFileAbsentOrFree(t *testing.T) {
	f := newFakeSys(t)
	if err := f.dpkg().WaitLock(context.Background()); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(f.root, "var/lib/dpkg/lock-frontend"), "")
	if err := f.dpkg().WaitLock(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPkgDatabaseCannotBeRead(t *testing.T) {
	cases := map[string]func(f *fakeSys){
		"a list of another mode": func(f *fakeSys) { os.Chmod(filepath.Join(f.root, "var/lib/dpkg/info/gnome.list"), 0o600) },
		"a folder in its place":  func(f *fakeSys) { os.Mkdir(filepath.Join(f.root, "var/lib/dpkg/info/zz.list"), 0o755) },
		"a list that is a link":  func(f *fakeSys) { os.Symlink("gnome.list", filepath.Join(f.root, "var/lib/dpkg/info/zz.list")) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFakeSys(t)
			f.install("gnome", "/usr/libexec/h", "AAAA")
			c := f.checker()
			mutate(f)
			if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}}); err == nil {
				t.Fatal("a database that can't be read was read")
			}
		})
	}
}

func TestPkgNoManagerOrMany(t *testing.T) {
	f := newFakeSys(t)
	f.write(polkitdPath, "p")
	owned := map[string]PkgEntry{polkitdPath: {Owners: []string{"x"}, Algo: "md5", Size: -1}}
	for name, tc := range map[string]struct {
		bs   []PkgBackend
		want error
	}{
		"no backend":         {nil, ErrPkgNoManager},
		"database not there": {[]PkgBackend{&fakeBackend{name: "a", none: true}}, ErrPkgNoManager},
		"does not own":       {[]PkgBackend{&fakeBackend{name: "a"}}, ErrPkgNoManager},
		"two own":            {[]PkgBackend{&fakeBackend{name: "a", entries: owned}, &fakeBackend{name: "b", entries: owned}}, ErrPkgManyManager},
		"one owns":           {[]PkgBackend{&fakeBackend{name: "a", entries: owned}, &fakeBackend{name: "b", none: true}}, nil},
		"unreadable one":     {[]PkgBackend{&fakeBackend{name: "a", entries: owned}, &fakeBackend{name: "b", err: errUnread}}, errUnread},
	} {
		c := &PkgChecker{Root: f.root, Backends: tc.bs, Polkitd: []string{polkitdPath}}
		if _, err := c.Manager(context.Background()); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// No polkitd program at all.
	c := &PkgChecker{Root: f.root, Backends: []PkgBackend{&fakeBackend{name: "a", entries: owned}}, Polkitd: []string{"/nowhere"}}
	if _, err := c.Manager(context.Background()); !errors.Is(err, ErrPkgNoManager) {
		t.Errorf("%v", err)
	}
}

func TestPkgRecordsOfAreOnePerPath(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/real/x", "x")
	f.link("/usr/a", "real/x")
	f.link("/usr/b", "real/x")
	f.own("p", "/usr/a", "", false)
	f.own("p", "/usr/b", "", false)
	files := f.check(PkgInput{Path: "/usr/a"}, PkgInput{Path: "/usr/b"}, PkgInput{Path: "/usr/real/x"})
	recs := RecordsOf(files)
	var ps []string
	for _, r := range recs {
		ps = append(ps, r.Path)
	}
	if !sort.StringsAreSorted(ps) || strings.Join(ps, " ") != "/usr/a /usr/b /usr/real/x" {
		t.Fatalf("%v", ps)
	}
}
