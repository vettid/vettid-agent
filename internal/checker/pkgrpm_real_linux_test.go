//go:build linux && rpmdiff

package checker

// The rpm backend against the machine's real rpm database, as root, on a
// throwaway Fedora (a container, or a VM): the real NewRpm, not the fake. It
// runs only with VETTID_TEST_RPM_REAL=1 (the rpm-real job). It shows:
//
//   - a file changed after install (this test changes it) is "changed";
//   - a %ghost file is "not checked" (no digest);
//   - a %ghost link on a path (FirewallD's .policy, when firewalld is
//     installed, as the job does) counts as listed by its package, and the
//     file it leads to is checked. Whether the link has a recorded target
//     depends on the package, not on rpm's version: on AlmaLinux 10.3
//     FirewallD's path is an ordinary link, not a %ghost;
//   - a `.policy` file no package owns is "unowned";
//
// and compares a sample of the whole image with `rpm -Va`: the files that
// rpm reports with a changed size or digest are the files this reports
// changed, and the files this says are ok are not reported. It prints
// nothing of any file's content.

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// rpmRealMinShare is the least percentage of the sampled files that have a
// digest that must be ok (95; measured 99.7 to 99.8, see below).
const rpmRealMinShare = 95

func rpmReal(args ...string) ([]byte, error) {
	cmd := exec.Command("/usr/bin/rpm", args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin"}
	var o bytes.Buffer
	cmd.Stdout = &o
	if err := cmd.Run(); err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return nil, err
		}
	}
	return o.Bytes(), nil
}

func TestRpmRealDatabase(t *testing.T) {
	if os.Getenv("VETTID_TEST_RPM_REAL") != "1" {
		t.Skip("the real-database test: VETTID_TEST_RPM_REAL=1, as root, on a throwaway Fedora")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root on a throwaway system")
	}
	ver, _ := rpmReal("--version")
	fmt.Printf("RPM %s\n", strings.TrimSpace(string(ver)))
	rp := NewRpm()
	c := &PkgChecker{Backends: []PkgBackend{rp}, Polkitd: []string{"/usr/bin/rpm"}}
	check := func(p string) PkgFile {
		t.Helper()
		_, fs, err := c.Check(context.Background(), []PkgInput{{Path: p, Kind: PkgHelper}})
		if err != nil {
			t.Fatalf("the check of %s was not made: %v", p, err)
		}
		return fs[0]
	}

	// the program itself is owned and unchanged
	if f := check("/usr/bin/rpm"); f.Status != PkgOK {
		t.Errorf("/usr/bin/rpm: %s", f.Status)
	}

	// the image's regular files, with their flags
	out, err := rpmReal("-qa", "--qf", "[%{FILENAMES}\x1f%{FILEFLAGS}\x1f%{FILEMODES}\x1f%{FILESTATES}\x1f%{FILEVERIFYFLAGS}\x1f%{FILEDIGESTS}\n]")
	if err != nil {
		t.Fatal(err)
	}
	var plain, ghosts []string
	// the files rpm does not verify the digest of (%verify(not filedigest))
	// or that have none recorded: "not checked" is the right answer for them
	noDigest := map[string]bool{}
	seen := map[string]int{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, "\x1f")
		if len(f) != 6 || !plainText(f[0]) || !strings.HasPrefix(f[0], "/") || filepath.Clean(f[0]) != f[0] {
			continue
		}
		seen[f[0]]++
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Split(l, "\x1f")
		if len(f) != 6 || seen[f[0]] != 1 {
			continue
		}
		fi, err := os.Lstat(f[0])
		if err != nil || !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		var flags uint64
		fmt.Sscan(f[1], &flags)
		switch {
		case flags&rpmfileGhost != 0:
			ghosts = append(ghosts, f[0])
		case f[3] == "0":
			plain = append(plain, f[0])
			var vf uint64
			fmt.Sscan(f[4], &vf)
			if vf&rpmverifyFileDigest == 0 || f[5] == "" {
				noDigest[f[0]] = true
			}
		}
	}
	sort.Strings(plain)
	sort.Strings(ghosts)
	if len(plain) < 50 || len(ghosts) == 0 {
		t.Fatalf("the image has %d regular files and %d ghosts that exist: too few", len(plain), len(ghosts))
	}

	// a sample of the image, and three files this changes
	var sample []string
	step := len(plain)/1500 + 1
	for i := 0; i < len(plain); i += step {
		sample = append(sample, plain[i])
	}
	tampered := tamperRpm(t, plain, check)
	for _, p := range tampered {
		if f := check(p); f.Status != PkgChanged {
			t.Errorf("changed file %s: %s", p, f.Status)
		}
	}
	fmt.Printf("CASE changed=%s status=changed (%d files changed)\n", tampered[0], len(tampered))

	// a ghost file that is there: owned, no digest, not checked
	gp := ghosts[0]
	if f := check(gp); f.Status != PkgNoDigest {
		t.Errorf("ghost %s: %s", gp, f.Status)
	}
	fmt.Printf("CASE ghost=%s status=%s\n", gp, check(gp).Status)

	// FirewallD's .policy, when it is a link (a %ghost one in some packagings)
	const fw = "/usr/share/polkit-1/actions/org.fedoraproject.FirewallD1.policy"
	fwSeen := false
	if fi, err := os.Lstat(fw); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		fwSeen = true
		tgt, _ := os.Readlink(fw)
		f := check(fw)
		m, err := rp.Lookup(context.Background(), []string{fw})
		if err != nil || len(m[fw].Owners) != 1 || m[fw].State != "" || m[fw].Regular || m[fw].Target != nil && *m[fw].Target != tgt {
			t.Errorf("FirewallD's link: %+v %v", m[fw], err)
		}
		if f.Status != PkgOK || len(f.Records) != 2 {
			t.Errorf("FirewallD's .policy: %s, %d records", f.Status, len(f.Records))
		}
		fmt.Printf("CASE firewalld=%s -> %s owners=%v lookup-state=%q status=%s final=%s\n", fw, tgt, m[fw].Owners, m[fw].State, f.Status, f.Final)
	} else if os.Getenv("VETTID_TEST_RPM_REAL_FIREWALLD") == "1" {
		t.Errorf("firewalld is meant to be installed: %s is not a link", fw)
	}

	// a file no package owns
	foreign := "/usr/share/polkit-1/actions/vettid-foreign.policy"
	if err := os.MkdirAll(filepath.Dir(foreign), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(foreign, []byte("<policyconfig/>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(foreign)
	if f := check(foreign); f.Status != PkgUnowned {
		t.Errorf("foreign file: %s", f.Status)
	}
	fmt.Printf("CASE foreign=%s status=%s\n", foreign, check(foreign).Status)

	// the sample against rpm -Va
	va, err := rpmReal("-Va")
	if err != nil {
		t.Fatal(err)
	}
	rpmChanged := map[string]bool{}
	for _, l := range strings.Split(string(va), "\n") {
		if len(l) > 12 && (l[0] == 'S' || l[2] == '5') {
			if i := strings.Index(l[9:], " /"); i >= 0 {
				rpmChanged[l[9+i+1:]] = true
			}
		}
	}
	for _, p := range tampered {
		sample = append(sample, p)
	}
	var inputs []PkgInput
	for _, p := range sample {
		inputs = append(inputs, PkgInput{Path: p, Kind: PkgHelper})
	}
	_, verdicts, err := c.Check(context.Background(), inputs)
	if err != nil {
		t.Fatalf("the sample check was not made: %v", err)
	}
	hist := map[PkgStatus]int{}
	agree, changed, excluded := 0, 0, 0
	okWithDigest := 0 // ok among the files that have a digest: the numerator of the share
	for i, f := range verdicts {
		p := sample[i]
		hist[f.Status]++
		if noDigest[p] {
			excluded++
			if f.Status == PkgOK { // a file with no digest to compare can't be read as ok
				t.Errorf("%s has no digest to compare and comes out ok", p)
			}
		} else if f.Status == PkgOK {
			okWithDigest++
		} else if f.Status != PkgChanged {
			// a file that has a digest is ok or changed (and rpm -Va agrees
			// below): anything else is named
			t.Errorf("%s has a digest and comes out %s", p, f.Status)
		}
		switch {
		case f.Status == PkgAbsent:
		case f.Status == PkgOK && !rpmChanged[p], f.Status == PkgChanged && rpmChanged[p]:
			agree++
			if rpmChanged[p] {
				changed++
			}
		case (f.Status == PkgNoDigest || f.Status == PkgMultiple || f.Status == PkgUnreadable) && !rpmChanged[p]:
			// not checked, and rpm -V says nothing of its size or digest
		default:
			t.Errorf("%s: we say %s, rpm -Va says changed=%v", p, f.Status, rpmChanged[p])
		}
	}
	if changed < 3 {
		t.Errorf("only %d changed files seen: the comparison proves little", changed)
	}
	// Most of the sample must be read: a run that is mostly "not checked"
	// proves little. The share is of the files that have a digest to compare:
	// the files with %verify(not filedigest) (nearly all of
	// selinux-policy-targeted's) and those with no digest are left out of the
	// denominator, as "not checked" is the right answer for them. The limit is
	// ok * 100 >= withDigest * rpmRealMinShare (measured: every file with a digest was ok or changed, 1422 of
	// 1425 ok on Fedora 45 with rpm 6.1.0 and 1377 of 1382 on AlmaLinux 10.3 with
	// rpm 4.19.1.1, the rest the files this test changes; the limit is 95 percent).
	withDigest := len(sample) - excluded
	if withDigest <= 0 || okWithDigest*100 < withDigest*rpmRealMinShare {
		t.Errorf("only %d of %d sampled files with a digest are ok", okWithDigest, withDigest)
	}
	keys := make([]string, 0, len(hist))
	for k, n := range hist {
		keys = append(keys, fmt.Sprintf("%s=%d", k, n))
	}
	sort.Strings(keys)
	fmt.Printf("IMAGE files=%d ghosts=%d sample=%d withdigest=%d excluded=%d agree=%d changed=%d statuses=%s\n", len(plain), len(ghosts), len(sample), withDigest, excluded, agree, changed, strings.Join(keys, ","))
	if !t.Failed() {
		fmt.Printf("PASS rpm-real: firewalld=%v sample=%d withdigest=%d excluded=%d agree=%d changed=%d ok=%d\n", fwSeen, len(sample), withDigest, excluded, agree, changed, okWithDigest)
	}
}

// tamperRpm changes three files that are not configuration files (one
// appended to, one of the same size with other bytes, one emptied) so that
// rpm -Va and the lookup both have changed files to agree on. They are
// throwaway files.
func tamperRpm(t *testing.T, plain []string, check func(string) PkgFile) []string {
	var done []string
	for _, p := range plain {
		if len(done) >= 3 {
			break
		}
		if !strings.HasPrefix(p, "/usr/share/") {
			continue
		}
		if f := check(p); f.Status != PkgOK { // not one an earlier run changed
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || fi.Size() < 8 || fi.Size() > 1<<16 {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		switch len(done) {
		case 0:
			b = append(b, 'x')
		case 1:
			b[0] ^= 0xff
		case 2:
			b = nil
		}
		if os.WriteFile(p, b, fi.Mode().Perm()) == nil {
			done = append(done, p)
		}
	}
	if len(done) < 3 {
		t.Fatalf("tamper: %d files", len(done))
	}
	return done
}

// TestRpmRealOddNames builds a package whose files have a space, a quote, a
// backslash, UTF-8, a dollar sign and a semicolon in their names (rpmbuild
// refuses a control character in a name), a link and a %ghost, installs it,
// and checks each as the real rpm prints it. It needs rpmbuild, and runs only
// with VETTID_TEST_RPM_REAL_BUILD=1.
func TestRpmRealOddNames(t *testing.T) {
	if os.Getenv("VETTID_TEST_RPM_REAL") != "1" || os.Getenv("VETTID_TEST_RPM_REAL_BUILD") != "1" {
		t.Skip("VETTID_TEST_RPM_REAL=1 and VETTID_TEST_RPM_REAL_BUILD=1, as root, on a throwaway Fedora with rpm-build")
	}
	if os.Geteuid() != 0 {
		t.Fatal("run as root on a throwaway system")
	}
	names := []string{"with space", `q"uote`, `back\slash`, "utf8-é", "dollar$x", "semi;colon", "plain", "comma,name", "brace{x}", "star*", "-dash", "[bracket]"}
	top := t.TempDir()
	var list, spec strings.Builder
	for _, n := range names {
		list.WriteString("/opt/vt/" + n + "\n")
		spec.WriteString(`"/opt/vt/` + strings.ReplaceAll(n, `"`, `\"`) + "\"\n")
	}
	for _, d := range []string{"SOURCES", "SPECS", "BUILD", "RPMS", "SRPMS"} {
		if err := os.MkdirAll(filepath.Join(top, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for n, c := range map[string]string{"SOURCES/filelist.txt": list.String(), "SOURCES/files.spec": spec.String(),
		"SPECS/t.spec": `Name: vttest
Version: 1.0~rc1
Release: 1
Epoch: 2
Summary: t
License: MIT
BuildArch: noarch
%description
t
%install
mkdir -p %{buildroot}/opt/vt
while IFS= read -r f; do printf "%%s" "content of $f" > "%{buildroot}$f"; done < %{_sourcedir}/filelist.txt
ln -s "with space" "%{buildroot}/opt/vt/lnk"
%files -f %{_sourcedir}/files.spec
/opt/vt/lnk
%ghost /opt/vt/ghostfile
`} {
		if err := os.WriteFile(filepath.Join(top, n), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"/usr/bin/rpmbuild", "--define", "_topdir " + top, "-bb", filepath.Join(top, "SPECS/t.spec")}} {
		cmd := exec.Command(args[0], args[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("rpmbuild: %v\n%s", err, out)
		}
	}
	pk, _ := filepath.Glob(filepath.Join(top, "RPMS/noarch/vttest-*.rpm"))
	if len(pk) != 1 {
		t.Fatalf("built %v", pk)
	}
	if out, err := exec.Command("/usr/bin/rpm", "-i", "--nodeps", "--noscripts", "--nosignature", pk[0]).CombinedOutput(); err != nil {
		t.Fatalf("rpm -i: %v\n%s", err, out)
	}
	defer exec.Command("/usr/bin/rpm", "-e", "--nodeps", "--noscripts", "vttest").Run()
	rp := NewRpm()
	c := &PkgChecker{Backends: []PkgBackend{rp}, Polkitd: []string{"/usr/bin/rpm"}}
	var inputs []PkgInput
	for _, n := range names {
		inputs = append(inputs, PkgInput{Path: "/opt/vt/" + n, Kind: PkgHelper})
	}
	inputs = append(inputs, PkgInput{Path: "/opt/vt/lnk", Kind: PkgHelper})
	_, fs, err := c.Check(context.Background(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Status != PkgOK {
			t.Errorf("%q: %s", f.Path, f.Status)
		}
	}
	// a changed file, the same size
	if err := os.WriteFile("/opt/vt/with space", []byte("Content of /opt/vt/with space"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, fs, err = c.Check(context.Background(), inputs[:1])
	if err != nil || fs[0].Status != PkgChanged {
		t.Errorf("changed: %v %+v", err, fs)
	}
	// the ghost is not there; make it, and it is not checked
	if err := os.WriteFile("/opt/vt/ghostfile", []byte("g"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, fs, err = c.Check(context.Background(), []PkgInput{{Path: "/opt/vt/ghostfile", Kind: PkgHelper}})
	if err != nil || fs[0].Status != PkgNoDigest {
		t.Errorf("ghost: %v %+v", err, fs)
	}
	m, err := rp.Lookup(context.Background(), []string{"/opt/vt/plain"})
	if err != nil || len(m["/opt/vt/plain"].Owners) != 1 || m["/opt/vt/plain"].Owners[0] != "vttest-2:1.0~rc1-1.noarch" {
		t.Errorf("owner: %v %+v", err, m)
	}
	if !t.Failed() {
		fmt.Printf("PASS rpm-real-names: names=%d\n", len(names))
	}
}
