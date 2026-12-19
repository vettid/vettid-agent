//go:build linux

package checker

import (
	"context"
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
		{"hold ok installed", "want_hold_ok"},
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
	if !slicesHas(p.NotChecked, "pkg_half_installed:ok.policy") || len(p.Admin) != 0 || len(p.Files) != 0 ||
		strings.Join(p.Reported, " ") != "pkg_helper:gsd-backlight-helper" {
		t.Fatalf("%+v", p)
	}
}
