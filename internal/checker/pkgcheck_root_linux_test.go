//go:build linux

package checker

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These run against the real dpkg database of the machine (Ubuntu or
// Debian), as root, with VETTID_TEST_LINUX_ROOT=1.

func realDpkg(t *testing.T) *PkgChecker {
	t.Helper()
	rootTest(t)
	if _, err := os.Stat("/var/lib/dpkg/info"); err != nil {
		t.Skip("not a dpkg system")
	}
	c := NewPkgChecker()
	d := c.Backends[0].(*Dpkg)
	d.LockWait = 20 * time.Second // a boot-time update may hold it; five tests, so at most 100 s of the binary's 600
	return c
}

func TestRootPkgManagerIsDpkg(t *testing.T) {
	c := realDpkg(t)
	b, err := c.Manager(context.Background())
	if err != nil || b.Name() != "dpkg" {
		t.Fatalf("%v %v", b, err)
	}
}

// Polkit's own files and the allowed helpers of a stock machine check clean:
// polkitd's program, every `.policy` file under /usr/share (yes or not), and
// each allowed helper that is installed.
//
// A `.policy` file that is a link into /etc/alternatives (Debian's firewalld,
// once installed) is judged by the file it leads to, not by the link, which
// update-alternatives makes and no package lists: the path unit is taken to
// watch /etc/alternatives, as install writes it where the folder exists.
func TestRootPkgStockFilesCheckClean(t *testing.T) {
	c := realDpkg(t)
	c.AltWatched = func() bool { return true }
	dirs := append(actionsDirs(DefaultInputs()), DefaultInputs().RulesDirs()...)
	var in []PkgInput
	for _, p := range PolkitdPrograms {
		in = append(in, PkgInput{Path: p, Kind: PkgHelper})
	}
	ents, _ := os.ReadDir("/usr/share/polkit-1/actions")
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".policy") {
			in = append(in, PkgInput{Path: path.Join("/usr/share/polkit-1/actions", e.Name()), Kind: PkgPolicy, LinkDirs: dirs})
		}
	}
	for _, h := range HelperPrograms() {
		in = append(in, PkgInput{Path: h, Kind: PkgHelper})
	}
	b, files, err := c.Check(context.Background(), in)
	if err != nil || b.Name() != "dpkg" {
		t.Fatalf("%v %v", b, err)
	}
	checked := 0
	for _, f := range files {
		switch f.Status {
		case PkgOK:
			checked++
		case PkgAbsent:
		default:
			t.Errorf("%s: %s (final %s)", f.Path, f.Status, f.Final)
		}
	}
	if checked == 0 {
		t.Fatal("nothing was checked")
	}
	t.Logf("%d of %d paths present and clean", checked, len(files))
}

func TestRootPkgStockPolicyPartHasNoFinding(t *testing.T) {
	c := realDpkg(t)
	c.AltWatched = func() bool { return true } // install's unit has the line where /etc/alternatives is there
	p := c.PackagePolicy(stubBase, DefaultInputs(), HelperPrograms())(context.Background())
	if p.Result != ResultNotChecked || len(p.Admin) != 0 || len(p.Reported) != 0 || len(p.NotChecked) != 1 || p.NotChecked[0] != CodePolicyCheck {
		t.Fatalf("%+v", p)
	}
	af := AdminFile{V: 1, Result: ResultNotChecked, Policy: p}
	af.Parts = AdminParts{Groups: UnbuiltPart("groups", 0), Kubernetes: UnbuiltPart("kubernetes", 0), Pam: UnbuiltPart("pam", 0), Snapd: UnbuiltPart("snapd", 0), Sudo: UnbuiltPart("sudo", 0)}
	if _, err := af.Canon().Marshal(); err != nil {
		t.Fatalf("not in the format: %v", err)
	}
}

// A file no package owns, in a folder polkitd reads, is unowned on the real
// database.
func TestRootPkgUnownedFileOnTheRealDatabase(t *testing.T) {
	c := realDpkg(t)
	base := rootTempBase(t)
	t.Cleanup(func() { os.RemoveAll(base) })
	p := filepath.Join(base, "x.policy")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, files, err := c.Check(context.Background(), []PkgInput{{Path: p, Kind: PkgPolicy}})
	if err != nil || files[0].Status != PkgUnowned {
		t.Fatalf("%v %+v", err, files)
	}
}

func TestRootPkgRealLockIsFreeOnAnIdleMachine(t *testing.T) {
	c := realDpkg(t)
	if err := c.Backends[0].WaitLock(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// The merged-/usr aliases of the real machine are links with exactly the
// target usr/<name>, and pass as link steps on the real database.
func TestRootPkgMergedUsrAliasesPassOnTheRealDatabase(t *testing.T) {
	c := realDpkg(t)
	n := 0
	for a := range mergedAliases {
		target, err := os.Readlink(a)
		if err != nil {
			continue // not a link here
		}
		n++
		m, err := c.Backends[0].Lookup(context.Background(), []string{a})
		if err != nil {
			t.Fatal(err)
		}
		if linkReplacesSomething(linkStep{a, target}, m[a]) {
			t.Errorf("%s -> %s is a change (%+v)", a, target, m[a])
		}
		// /bin, /sbin and /lib are listed on every merged-/usr system; an
		// architecture's own alias (/lib32, /lib64, ...) may be made by
		// another package's maintainer script and listed by none, which the
		// check judges as unowned only if a checked path goes through it.
		if len(m[a].Owners) == 0 {
			if a == "/bin" || a == "/sbin" || a == "/lib" {
				t.Errorf("%s is listed by no package", a)
			} else {
				t.Logf("%s is listed by no package", a)
			}
		}
	}
	if n == 0 {
		t.Skip("no merged-/usr alias here")
	}
}
