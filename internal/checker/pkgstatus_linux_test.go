//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An owner counts only when dpkg's status file says `install ok installed`.
func TestPkgOwnerStateFromTheStatusFile(t *testing.T) {
	for _, tc := range []struct {
		line string
		want PkgStatus
	}{
		{"install ok installed", PkgOK},
		{"install ok half-installed", "half_installed"},
		{"install ok unpacked", "unpacked"},
		{"deinstall ok config-files", "config_files"},
		{"install ok half-configured", "half_configured"},
		{"install ok triggers-awaited", "triggers_awaited"},
		{"install ok triggers-pending", "triggers_pending"},
		{"install ok not-installed", "not_installed"},
		{"hold ok installed", PkgOK}, // a hold is a selection, not a state
		{"deinstall ok installed", "want_deinstall_ok"},
		{"purge ok installed", "want_purge_ok"},
		{"install reinstreq installed", "want_install_reinstreq"},
		{"-", "no_status"}, // no Status line
	} {
		f := newFakeSys(t)
		f.install("gnome", "/usr/libexec/h", "AAAA")
		f.status["gnome"] = tc.line
		f.flush()
		if got := one(f, "/usr/libexec/h"); got.Status != tc.want || (tc.want != PkgOK && got.Records != nil) {
			t.Errorf("%q: %+v, want %s", tc.line, got, tc.want)
		}
	}
	// A package with no stanza at all.
	f := newFakeSys(t)
	f.install("gnome", "/usr/libexec/h", "AAAA")
	f.install("other", "/usr/libexec/o", "o")
	f.pkgs["ghost"] = []string{"/usr/libexec/g"}
	f.write("/usr/libexec/g", "g")
	f.flush()
	// ghost is in the status file as installed by flush; take its stanza out
	f.status["ghost"] = "-"
	f.flush()
	if got := one(f, "/usr/libexec/g"); got.Status != "no_status" {
		t.Errorf("%+v", got)
	}
}

func TestPkgStateOfALinkOwner(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/real/x", "x")
	f.link("/usr/l", "real/x")
	f.own("lnk", "/usr/l", "", false)
	f.status["lnk"] = "install ok unpacked"
	f.flush()
	if got := one(f, "/usr/l"); got.Status != "unpacked" {
		t.Fatalf("%+v", got)
	}
}

func TestPkgStatusFileMissingOrUnreadable(t *testing.T) {
	for name, set := range map[string]func(*fakeSys){
		"missing":     func(f *fakeSys) { f.noStatus = true },
		"unparseable": func(f *fakeSys) { f.badStatus = true },
		"odd Status":  func(f *fakeSys) { f.status["gnome"] = "install ok" },
		"odd word":    func(f *fakeSys) { f.status["gnome"] = "install ok Installed2" },
	} {
		f := newFakeSys(t)
		f.install("gnome", "/usr/libexec/h", "AAAA")
		f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
		c := f.checker()
		set(f)
		f.flush()
		if _, _, err := c.Check(context.Background(), []PkgInput{{Path: "/usr/libexec/h"}}); err == nil {
			t.Errorf("%s: read", name)
		}
		p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
		if !slicesHas(p.NotChecked, CodePkgDatabase) || len(p.Files) != 0 {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

func TestPackagePolicyHalfInstalledOwnerIsNotChecked(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	f.install("p", "/usr/libexec/gsd-backlight-helper", "h")
	f.status["polkit"] = "install ok half-installed"
	f.status["p"] = "install ok unpacked"
	f.flush()
	// polkitd's own package is "polkitd"; leave it installed
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if !slicesHas(p.NotChecked, "pkg_half_installed:ok.policy") || len(p.Admin) != 0 || len(presentRecords(p.Files)) != 0 ||
		strings.Join(p.Reported, " ") != "pkg_helper:gsd-backlight-helper" {
		t.Fatalf("%+v", p)
	}
}

// A leftover stanza of another architecture or version: exactly one installed
// and the others only config-files or not-installed passes; any other mix is
// not checked.
func TestPkgUnqualifiedNameWithLeftoverStanzas(t *testing.T) {
	cases := []struct {
		name  string
		other string // the second stanza's Status
		want  PkgStatus
	}{
		{"config-files leftover", "deinstall ok config-files", PkgOK},
		{"not-installed leftover", "deinstall ok not-installed", PkgOK},
		{"two installed", "install ok installed", PkgOK},
		{"half-installed other", "install ok half-installed", "half_installed"},
		{"unpacked other", "install ok unpacked", "unpacked"},
	}
	for _, tc := range cases {
		f := newFakeSys(t)
		f.install("foo", "/usr/libexec/h", "AAAA")
		f.flush()
		appendStanza(t, f, "foo", "i386", tc.other)
		if got := one(f, "/usr/libexec/h"); got.Status != tc.want {
			t.Errorf("%s: %+v, want %s", tc.name, got, tc.want)
		}
	}
	// No stanza of it installed: not checked.
	f := newFakeSys(t)
	f.install("foo", "/usr/libexec/h", "AAAA")
	f.status["foo"] = "deinstall ok config-files"
	f.flush()
	appendStanza(t, f, "foo", "i386", "deinstall ok config-files")
	if got := one(f, "/usr/libexec/h"); got.Status != "config_files" {
		t.Errorf("none installed: %+v", got)
	}
}

func appendStanza(t *testing.T, f *fakeSys, pkg, arch, status string) {
	t.Helper()
	f.checker() // makes polkitd's package first: that rewrites the status file
	p := filepath.Join(f.root, "var/lib/dpkg/status")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	put(t, p, string(b)+"Package: "+pkg+"\nArchitecture: "+arch+"\nStatus: "+status+"\n\n")
}

// What shows a regular file where a link stands: a Conffiles entry, or a
// package with no md5sums file at all.
func TestPkgLinkReplacingAConffileOrAFileOfAPackageWithoutMd5sums(t *testing.T) {
	// a conffile: its sum is in the status file, not in md5sums
	f := newFakeSys(t)
	f.install("p", "/usr/bin/bash", "bash")
	f.write("/etc/conf", "c")
	f.own("p", "/etc/conf", "c", false)
	f.write("/usr/real", "r")
	f.own("p", "/usr/real", "r", true)
	f.link("/etc/lnk", "/usr/bin/bash")
	f.own("p", "/etc/lnk", "", false)
	os.Remove(filepath.Join(f.root, "etc/conf"))
	f.link("/etc/conf", "/usr/bin/bash")
	f.conf["p"] = []string{"/etc/conf"}
	f.flush()
	if got := one(f, "/etc/conf"); got.Status != PkgChanged {
		t.Errorf("conffile: %+v", got)
	}
	// without the Conffiles entry the same link passes (no evidence): the
	// link /etc/lnk, and /etc/conf too
	if got := one(f, "/etc/lnk"); got.Status != PkgOK {
		t.Errorf("a packaged link: %+v", got)
	}
	f.conf["p"] = nil
	f.flush()
	if got := one(f, "/etc/conf"); got.Status != PkgOK {
		t.Errorf("no evidence: %+v", got)
	}
	// a package with no md5sums file: every path may be regular
	g := newFakeSys(t)
	g.install("q", "/usr/bin/bash", "bash")
	g.link("/usr/libexec/h", "/usr/bin/bash")
	g.own("nosums", "/usr/libexec/h", "", false)
	if got := one(g, "/usr/libexec/h"); got.Status != PkgChanged {
		t.Errorf("no md5sums: %+v", got)
	}
}

// The stated limit: a packaged empty folder (a listed path with nothing
// listed below it, no md5sums entry and no conffile entry) is not told from a
// link's path, so a link put there passes as a link step. It takes root, and
// leaves the content genuine (what the link leads to is still checked).
func TestPkgEmptyPackagedFolderIsAStatedLimit(t *testing.T) {
	f := newFakeSys(t)
	f.install("p", "/usr/real/x", "x")
	f.withSums("p")
	f.own("p", "/usr/share/emptydir", "", false)
	f.link("/usr/share/emptydir", "../real")
	if got := one(f, "/usr/share/emptydir/x"); got.Status != PkgOK {
		t.Fatalf("documented limit: %+v", got)
	}
}
