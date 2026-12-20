//go:build linux

package checker

import (
	"context"
	"testing"
)

func act(inner string) string {
	return `<?xml version="1.0"?><policyconfig>` + inner + `</policyconfig>`
}

// The plain-text rule: a default or an annotate counts only as one piece of
// non-empty text equal to its trimmed value, once for each kind in an action.
func TestPolicyHasYesPlainTextRule(t *testing.T) {
	d := func(x string) string { return `<action id="a.b"><defaults>` + x + `</defaults></action>` }
	for name, xml := range map[string]string{
		"an empty default after a yes":              act(d(`<allow_any>yes</allow_any><allow_any/>`)),
		"an empty default alone":                    act(d(`<allow_any></allow_any>`)),
		"a kind twice":                              act(d(`<allow_active>no</allow_active><allow_active>auth_admin</allow_active>`)),
		"a kind in two defaults":                    act(`<action id="a.b"><defaults><allow_active>no</allow_active></defaults><defaults><allow_active>no</allow_active></defaults></action>`),
		"padded":                                    act(d(`<allow_any> no </allow_any>`)),
		"a newline in the text":                     act(d("<allow_any>no\nyes</allow_any>")),
		"a trailing newline":                        act(d("<allow_any>no\n</allow_any>")),
		"a character reference":                     act(d(`<allow_any>n&#111;</allow_any>`)),
		"a comment between defaults":                act(d(`<allow_any>no</allow_any><!-- x -->`)),
		"an annotate split by a newline":            act(`<action id="a.b"><defaults><allow_active>yes</allow_active></defaults><annotate key="org.freedesktop.policykit.exec.path">/bin/sh` + "\n" + `/usr/libexec/gsd-backlight-helper</annotate></action>`),
		"an empty annotate":                         act(`<action id="a.b"><defaults><allow_active>no</allow_active></defaults><annotate key="k"/></action>`),
		"an unknown element directly in the action": act(`<action id="a.b"><defaults><allow_active>no</allow_active></defaults><foo/></action>`),
		"an element inside a default":               act(d(`<allow_any>no<b/></allow_any>`)),
	} {
		if !policyHasYes([]byte(xml)) {
			t.Errorf("%s: says no", name)
		}
	}
	// and the plain ones are what they say
	plain := act(`<action id="a.b"><defaults><allow_any>no</allow_any><allow_inactive>auth_admin</allow_inactive><allow_active>auth_admin_keep</allow_active></defaults><annotate key="k">v</annotate></action>`)
	if policyHasYes([]byte(plain)) {
		t.Error("a plain file with no yes says yes")
	}
	if !policyHasYes([]byte(act(`<action id="a.b"><defaults><allow_active>yes</allow_active></defaults></action>`))) {
		t.Error("a plain yes says no")
	}
}

// Outside <defaults>, <annotate> and the action's own children the unusual is
// nothing: a description with an &amp;, a comment between elements.
func TestPolicyHasYesIgnoresTheUnusualElsewhere(t *testing.T) {
	for name, xml := range map[string]string{
		"an entity in a description":          act(`<action id="a.b"><description>a &amp; b</description><defaults><allow_active>auth_admin</allow_active></defaults></action>`),
		"a comment in a description":          act(`<action id="a.b"><description>a<!-- c -->b</description><defaults><allow_active>auth_admin</allow_active></defaults></action>`),
		"a comment between elements":          act(`<!-- c --><action id="a.b"><!-- c --><defaults><allow_active>auth_admin</allow_active></defaults><!-- d --></action><!-- e -->`),
		"a prefixed element in a description": act(`<action id="a.b"><description><x:b xmlns:x="u"/></description><defaults><allow_active>auth_admin</allow_active></defaults></action>`),
		"CDATA in a message":                  act(`<action id="a.b"><message><![CDATA[x]]></message><defaults><allow_active>auth_admin</allow_active></defaults></action>`),
	} {
		if policyHasYes([]byte(xml)) {
			t.Errorf("%s: says yes", name)
		}
	}
	// the same file, unowned, is no grant
	f := newFakeSys(t)
	f.write(actionsDir+"/fair.policy", act(`<action id="a.b"><description>a &amp; b<!-- c --></description><defaults><allow_active>auth_admin</allow_active></defaults></action>`))
	p := f.checker().PackagePolicy(stubBase, InputsUnder(""), nil)(context.Background())
	if len(p.Admin) != 0 || len(p.Files) != 0 {
		t.Fatalf("%+v", p)
	}
}

// What is nested under an unknown element is unknown, whatever its name.
func TestPolicyHasYesUnknownParentMakesChildrenUnknown(t *testing.T) {
	x := `<policyconfig><foo><policyconfig><action id="a.b"><defaults><allow_active>yes</allow_active></defaults></action></policyconfig></foo></policyconfig>`
	// polkit loads nothing from it, and a no says no here too
	if policyHasYes([]byte(x)) {
		t.Error("a yes nobody loads counted")
	}
}
