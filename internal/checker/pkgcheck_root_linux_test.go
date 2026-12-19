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
	d.LockWait = 2 * time.Minute // a boot-time update may hold it
	return c
}

func TestRootPkgManagerIsDpkg(t *testing.T) {
	c := realDpkg(t)
	b, err := c.Manager()
	if err != nil || b.Name() != "dpkg" {
		t.Fatalf("%v %v", b, err)
	}
}

// Polkit's own files and the allowed helpers of a stock machine check clean:
// polkitd's program, every `.policy` file under /usr/share (yes or not), and
// each allowed helper that is installed.
func TestRootPkgStockFilesCheckClean(t *testing.T) {
	c := realDpkg(t)
	var in []PkgInput
	for _, p := range PolkitdPrograms {
		in = append(in, PkgInput{Path: p, Kind: PkgHelper})
	}
	ents, _ := os.ReadDir("/usr/share/polkit-1/actions")
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".policy") {
			in = append(in, PkgInput{Path: path.Join("/usr/share/polkit-1/actions", e.Name()), Kind: PkgPolicy})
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
