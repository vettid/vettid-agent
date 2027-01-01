//go:build linux

package checker

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func policyXML(id, any, inactive, active string, annotations ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN" "http://www.freedesktop.org/standards/PolicyKit/1.0/policyconfig.dtd">
<policyconfig><vendor>x</vendor><action id="` + id + `"><description>d</description>
<defaults><allow_any>` + any + `</allow_any><allow_inactive>` + inactive + `</allow_inactive><allow_active>` + active + `</allow_active></defaults>
` + strings.Join(annotations, "\n") + `</action></policyconfig>`
}

func TestPolicyHasYes(t *testing.T) {
	for name, tc := range map[string]struct {
		xml  string
		want bool
	}{
		"auth_admin only":                    {policyXML("a.b", "auth_admin", "auth_admin", "auth_admin_keep"), false},
		"yes for active":                     {policyXML("a.b", "no", "no", "yes"), true},
		"yes for any":                        {policyXML("a.b", "yes", "no", "no"), true},
		"yes, an action that always refuses": {policyXML("org.freedesktop.systemd1.manage-units", "yes", "yes", "yes"), false},
		"yes, exec.path not allowed":         {policyXML("a.b", "yes", "yes", "yes", `<annotate key="org.freedesktop.policykit.exec.path">/bin/sh</annotate>`), false},
		"yes, exec.path allowed":             {policyXML("a.b", "no", "no", "yes", `<annotate key="org.freedesktop.policykit.exec.path">/usr/libexec/gsd-backlight-helper</annotate>`), true},
		"not xml":                            {"<policyconfig><action", true},
		"two actions":                        {`<policyconfig><action id="a"><defaults><allow_any>no</allow_any></defaults></action><action id="b"><defaults><allow_active>yes</allow_active></defaults></action></policyconfig>`, true},
	} {
		if got := policyHasYes([]byte(tc.xml)); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func stubBase(context.Context) AdminPolicy {
	return AdminPolicy{AdminPart: AdminPart{Result: ResultNotChecked}, Rules: AdminRules{Verdict: RulesNone}, Scan: AdminScan{Verdict: ScanClean}, Build: testBuild, D: strings.Repeat("a", 64), M: strings.Repeat("d", 64), Subgid: strings.Repeat("b", 64), Nsswitch: strings.Repeat("c", 64), GroupSrc: strings.Repeat("e", 64)}
}

const actionsDir = "/usr/share/polkit-1/actions"

func TestPackagePolicy(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	f.install("polkit", actionsDir+"/changed.policy", policyXML("changed.act", "no", "no", "yes"))
	f.write(actionsDir+"/changed.policy", policyXML("changed.act", "yes", "no", "yes")) // another content
	f.write(actionsDir+"/unowned.policy", policyXML("unowned.act", "no", "no", "yes"))
	f.write(actionsDir+"/unowned-no-yes.policy", policyXML("noyes.act", "auth_admin", "auth_admin", "auth_admin"))
	f.install("polkit", "/usr/libexec/gsd-backlight-helper", "backlight")
	f.install("polkit", "/usr/libexec/gsd-wacom-oled-helper", "oled")
	f.write("/usr/libexec/gsd-wacom-oled-helper", "oled changed")
	f.write("/usr/libexec/gvfsd-admin", "unowned helper")
	f.write("/usr/libexec/not-a-policy", "x")
	c := f.checker()
	p := c.PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	if p.Result != ResultAdmin {
		t.Fatalf("%+v", p)
	}
	if strings.Join(p.Admin, " ") != "polkit_changed:changed.policy polkit_unowned:unowned.policy" && strings.Join(sortedUnique(p.Admin), " ") != "polkit_changed:changed.policy polkit_unowned:unowned.policy" {
		t.Errorf("admin %v", p.Admin)
	}
	if len(p.NotChecked) != 0 { // an admin result holds no not-checked code
		t.Errorf("not checked %v", p.NotChecked)
	}
	if got := strings.Join(sortedUnique(p.Reported), " "); got != "pkg_helper:gsd-wacom-oled-helper pkg_helper:gvfsd-admin" {
		t.Errorf("reported %q", got)
	}
	var paths []string
	for _, r := range presentRecords(p.Files) {
		paths = append(paths, r.Path)
	}
	if got := strings.Join(paths, " "); got != "/usr/libexec/gsd-backlight-helper "+actionsDir+"/ok.policy" {
		t.Errorf("files %q", got)
	}
	// the helpers that are not there are recorded absent, and only they
	if got, want := absentPaths(p.Files), missingHelpers(t, f); !slices.Equal(got, want) {
		t.Errorf("absent %q, want %q", got, want)
	}
	// What the part holds is in the format.
	af := AdminFile{V: 1, Result: ResultAdmin, Policy: p}
	af.Parts = AdminParts{Groups: UnbuiltPart("groups", 0), Kubernetes: UnbuiltPart("kubernetes", 0), Pam: UnbuiltPart("pam", 0), Snapd: UnbuiltPart("snapd", 0), Sudo: UnbuiltPart("sudo", 0)}
	if _, err := af.Canon().Marshal(); err != nil {
		t.Errorf("not in the format: %v", err)
	}
}

func TestPackagePolicyClean(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), HelperPrograms())(context.Background())
	// Everything is found as it should be: the part is clear (decideClear).
	if p.Result != ResultClear || len(p.Admin) != 0 || len(p.Reported) != 0 || len(presentRecords(p.Files)) != 1 || len(p.NotChecked) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestPackagePolicyCannotCheck(t *testing.T) {
	f := newFakeSys(t)
	f.install("polkit", actionsDir+"/ok.policy", policyXML("ok.act", "no", "no", "yes"))
	c := f.checker()
	holdLock(t, f)
	p := c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if len(p.Files) != 0 || !slicesHas(p.NotChecked, CodePkgLocked) || p.Result != ResultNotChecked {
		t.Fatalf("%+v", p)
	}
	c.Polkitd = []string{"/nowhere"}
	p = c.PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if !slicesHas(p.NotChecked, CodePkgNoManager) {
		t.Fatalf("%+v", p)
	}
}

// A `.policy` file that is a link, and one, that no package has a digest for
// are "could not check", not a grant.
func TestPackagePolicyLinkAndNoDigest(t *testing.T) {
	f := newFakeSys(t)
	f.write("/usr/share/other/x.policy", policyXML("x.act", "no", "no", "yes"))
	f.withSums("polkit")
	f.own("polkit", "/usr/share/other/x.policy", "", false)
	f.link(actionsDir+"/x.policy", "../../other/x.policy")
	f.own("polkit", actionsDir+"/x.policy", "", false)
	f.write(actionsDir+"/y.policy", policyXML("y.act", "no", "no", "yes"))
	f.own("polkit", actionsDir+"/y.policy", "", false)
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	got := strings.Join(sortedUnique(p.NotChecked), " ")
	// x.policy leads out of the folders the path unit watches, so it is a
	// code of its own, with the place in the detail.
	if !strings.Contains(got, "pkg_no_digest:y.policy") || strings.Contains(got, "x.policy") || !slicesHas(p.NotChecked, CodePkgLinkOutside) || len(p.Admin) != 0 {
		t.Fatalf("%v %v", p.NotChecked, p.Admin)
	}
	if p.Detail != "/usr/share/other/x.policy" {
		t.Errorf("detail %q", p.Detail)
	}
}
