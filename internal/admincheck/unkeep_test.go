package admincheck

import (
	"strings"
	"testing"
)

// A kept authorization on an action that refuses whatever its defaults is
// judged as the yes that another action granted to the same subject implies
// for it (AGENT-LINUX-RUNTIME §11.1, "Reported, not counted"): polkitd looks
// at its kept authorizations before it follows an implication, so the kept
// one would otherwise hide that yes.
func TestJudgeKeptAuthorizationUnderAnImplyingGrant(t *testing.T) {
	const (
		units   = "org.freedesktop.systemd1.manage-units" // refuses whatever its defaults
		implier = "org.x.implier"
		other   = "org.x.other"
		helper  = "org.gtk.vfs.file-operations-helper"
		ops     = "org.gtk.vfs.file-operations"
		pkexec  = "org.freedesktop.policykit.exec" // refuses whatever its defaults, and nothing implies it
	)
	actions := map[string]Action{
		units:   {ID: units, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdminKeep},
		implier: {ID: implier, Any: No, Inactive: No, Active: Yes, Implies: []string{units, helper}},
		other:   {ID: other, Any: No, Inactive: No, Active: Yes},
		helper:  {ID: helper, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdminKeep, ExecPath: "/usr/libexec/gvfsd-admin"},
		ops:     {ID: ops, Any: No, Inactive: No, Active: AuthAdminKeep},
		pkexec:  {ID: pkexec, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdmin},
	}
	kept := func(id string) Answer {
		return Answer{Action: id, Kind: Active, Subject: "s", Authorized: true, Temporary: true}
	}
	granted := func(subject, id string) Answer {
		return Answer{Action: id, Kind: Active, Subject: subject, Authorized: true}
	}
	refused := func(subject, id string) Answer {
		return Answer{Action: id, Kind: Active, Subject: subject, Challenge: true}
	}
	verdict := func(vs []Verdict, id string, k Kind) Verdict {
		for _, v := range vs {
			if v.Subject == "s" && v.Action == id && v.Kind == k {
				return v
			}
		}
		t.Fatalf("no verdict for %s", id)
		return Verdict{}
	}
	for _, c := range []struct {
		name    string
		answers []Answer
		id      string
		want    Result
		reason  string
	}{
		{"kept, and implied by a grant with no kept authorization", []Answer{kept(units), granted("s", implier)}, units, Refuse, "implied by " + implier},
		{"kept, and nothing implies it", []Answer{kept(pkexec), granted("s", other), granted("s", implier)}, pkexec, Report, "a kept authorization"},
		{"kept, and the implier only kept too", []Answer{kept(units), kept(implier)}, units, Report, "a kept authorization"},
		{"kept, and the implier refused", []Answer{kept(units), refused("s", implier)}, units, Report, "a kept authorization"},
		{"kept, and the implier granted to another subject only", []Answer{kept(units), refused("s", implier), granted("t", implier)}, units, Report, "a kept authorization"},
		{"kept, and the implier not asked", []Answer{kept(units)}, units, NotChecked, "whether " + implier},
		{"granted with no kept authorization, and the implier not asked", []Answer{granted("s", units)}, units, Refuse, "starts units as root"},
		{"kept, and the implier an error", []Answer{kept(units), {Action: implier, Kind: Active, Subject: "s", Err: "timeout"}}, units, NotChecked, "whether " + implier},
		// the gated helper: judged as the implied yes, it then goes through
		// the gate's rule as any refusal does
		{"the gated helper kept, implied, and operations granted", []Answer{kept(helper), granted("s", implier), granted("s", ops)}, helper, Refuse, "implied by " + implier},
		{"the gated helper kept, implied, while operations ask", []Answer{kept(helper), granted("s", implier), refused("s", ops)}, helper, Report, "gvfs's admin backend"},
		{"the gated helper kept, nothing implying it granted", []Answer{kept(helper), refused("s", implier), granted("s", ops)}, helper, Report, "a kept authorization"},
	} {
		v := verdict(Judge(actions, c.answers, met), c.id, Active)
		if v.Result != c.want || !strings.Contains(v.Reason, c.reason) {
			t.Errorf("%s: %s (%s), want %s with %q", c.name, v.Result, v.Reason, c.want, c.reason)
		}
	}
	// A grant of either kind is judged once for each kind, and the
	// implication is followed within each kind.
	vs := Judge(actions, []Answer{
		{Action: units, Kind: Either, Subject: "s", Authorized: true, Temporary: true},
		{Action: implier, Kind: Either, Subject: "s", Authorized: true},
	}, met)
	for _, k := range kinds {
		if v := verdict(vs, units, k); v.Result != Refuse {
			t.Errorf("either kind, %v: %s (%s)", k, v.Result, v.Reason)
		}
	}
	// One level, as polkitd follows an implication: a kept authorization
	// judged again is no grant that implies a further one.
	chain := map[string]Action{
		implier: {ID: implier, Any: No, Inactive: No, Active: Yes, Implies: []string{units}},
		units:   {ID: units, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdminKeep, Implies: []string{pkexec}},
		pkexec:  {ID: pkexec, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdmin},
	}
	vs = Judge(chain, []Answer{kept(units), kept(pkexec), granted("s", implier)}, met)
	if v := verdict(vs, units, Active); v.Result != Refuse {
		t.Errorf("the first of a chain: %s (%s)", v.Result, v.Reason)
	}
	if v := verdict(vs, pkexec, Active); v.Result != Report {
		t.Errorf("the second of a chain: %s (%s)", v.Result, v.Reason)
	}
	// Two actions imply it, one granted and one that can't be told: the
	// grant decides.
	two := map[string]Action{
		"org.x.a": {ID: "org.x.a", Any: No, Inactive: No, Active: Yes, Implies: []string{units}},
		"org.x.b": {ID: "org.x.b", Any: No, Inactive: No, Active: Yes, Implies: []string{units}},
		units:     {ID: units, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdminKeep},
	}
	for _, ans := range [][]Answer{
		{kept(units), {Action: "org.x.a", Kind: Active, Subject: "s", Err: "timeout"}, granted("s", "org.x.b")},
		{kept(units), granted("s", "org.x.a"), {Action: "org.x.b", Kind: Active, Subject: "s", Err: "timeout"}},
	} {
		if v := verdict(Judge(two, ans, met), units, Active); v.Result != Refuse {
			t.Errorf("one implier granted, the other an error: %s (%s)", v.Result, v.Reason)
		}
	}
	// The implier of another kind's subject: looked up within the kind.
	inactive := func(id string, temp bool) Answer {
		return Answer{Action: id, Kind: Inactive, Subject: "s", Authorized: true, Temporary: temp}
	}
	if v := verdict(Judge(actions, []Answer{inactive(units, true), inactive(implier, false)}, met), units, Inactive); v.Result != Refuse {
		t.Errorf("an inactive subject: %s (%s)", v.Result, v.Reason)
	}
	// An allowlisted action whose condition isn't met refuses as a plain yes,
	// and no implied grant lifts it: kept, it is judged again as well.
	const hostname = "org.freedesktop.hostname1.set-hostname"
	cond := map[string]Action{
		hostname: {ID: hostname, Any: AuthAdminKeep, Inactive: AuthAdminKeep, Active: AuthAdminKeep},
		implier:  {ID: implier, Any: No, Inactive: No, Active: Yes, Implies: []string{hostname}},
	}
	if v := verdict(Judge(cond, []Answer{kept(hostname), granted("s", implier)}, Conditions{}), hostname, Active); v.Result != Refuse || !strings.Contains(v.Reason, "allowlisted only while not") {
		t.Errorf("an allowlisted action, its condition unmet: %s (%s)", v.Result, v.Reason)
	}
	if v := verdict(Judge(cond, []Answer{kept(hostname), granted("s", implier)}, met), hostname, Active); v.Result != Report {
		t.Errorf("an allowlisted action, its condition met: %s (%s)", v.Result, v.Reason)
	}
	// A recorded-yes action is reported as a plain yes: kept, it stays as it
	// is, and it accepts nothing it implies.
	const register = "org.freedesktop.machine1.register-machine"
	rec := map[string]Action{
		register:      {ID: register, Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdminKeep, Implies: []string{"org.x.admin"}},
		implier:       {ID: implier, Any: No, Inactive: No, Active: Yes, Implies: []string{register}},
		"org.x.admin": {ID: "org.x.admin", Any: AuthAdmin, Inactive: AuthAdmin, Active: AuthAdmin},
	}
	vs = Judge(rec, []Answer{kept(register), granted("s", implier), granted("s", "org.x.admin")}, met)
	if v := verdict(vs, register, Active); v.Result != Report || v.Reason != "a kept authorization (a caching window)" {
		t.Errorf("a recorded-yes action kept: %s (%s)", v.Result, v.Reason)
	}
	if v := verdict(vs, "org.x.admin", Active); v.Result != Refuse {
		t.Errorf("what a kept recorded-yes action implies: %s (%s)", v.Result, v.Reason)
	}
	// An action that doesn't refuse whatever its defaults stays reported
	// when kept, even with a granted implier: its own judgment would lift it.
	actions["org.x.plain"] = Action{ID: "org.x.plain", Any: No, Inactive: No, Active: AuthAdminKeep}
	actions[implier] = Action{ID: implier, Any: No, Inactive: No, Active: Yes, Implies: []string{units, helper, "org.x.plain"}}
	if v := verdict(Judge(actions, []Answer{kept("org.x.plain"), granted("s", implier)}, met), "org.x.plain", Active); v.Result != Report {
		t.Errorf("a kept authorization on an action that doesn't always refuse: %s (%s)", v.Result, v.Reason)
	}
	if v := verdict(Judge(actions, []Answer{kept("org.x.plain")}, met), "org.x.plain", Active); v.Result != Report || v.Reason != "a kept authorization (a caching window)" {
		t.Errorf("a kept authorization on an action that doesn't always refuse, its implier not asked: %s (%s)", v.Result, v.Reason)
	}
}
