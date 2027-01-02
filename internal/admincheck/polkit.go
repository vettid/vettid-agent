// Package admincheck holds the administrator checks of the
// separate-account mode: on Linux those of AGENT-LINUX-RUNTIME §11, on
// Windows the administrator-only rule of AGENT-PLAN §4.9 (sd_windows.go).
// This file is §11.4's polkit rule: given the
// actions polkit lists and polkitd's answers for the member's subjects,
// which grants refuse the member, which are reported, and which say
// nothing. It is pure; gathering the answers is the caller's (the run
// helper, install and the elevated status; for now the measurement test).
package admincheck

import (
	"maps"
	"slices"
	"sort"
	"strings"
)

// Default is one of polkit's implicit authorizations.
type Default string

// The implicit authorizations (polkit's `allow_*` values).
const (
	No            Default = "no"
	Yes           Default = "yes"
	AuthSelf      Default = "auth_self"
	AuthSelfKeep  Default = "auth_self_keep"
	AuthAdmin     Default = "auth_admin"
	AuthAdminKeep Default = "auth_admin_keep"
)

func (d Default) admin() bool { return d == AuthAdmin || d == AuthAdminKeep }

// unkept is the default without its keep: the two judge alike, and a
// challenge doesn't tell them apart.
func (d Default) unkept() Default {
	switch d {
	case AuthAdminKeep:
		return AuthAdmin
	case AuthSelfKeep:
		return AuthSelf
	}
	return d
}

// Kind is the kind of subject polkit judged an answer for.
type Kind int

// The kinds of subject (§11.4), by the default polkit judges them by: an
// active local session (allow_active), an inactive local one
// (allow_inactive), and none or one that isn't local, having no seat
// (allow_any).
const (
	Active Kind = iota
	Inactive
	NoSession
	// Either is a subject whose kind is not known to be one of the three:
	// the member's service-manager subject when logind names no display
	// session for it, or one that is not among the member's sessions
	// (AGENT-LINUX-RUNTIME §11.4), where polkitd may judge it by allow_any
	// or by a session's kind. Judge takes each of its answers as an answer
	// of every kind and so refuses a grant that any of them would refuse
	// (chosen; not in the spec).
	Either
)

// kinds are the three kinds polkit judges by.
var kinds = [...]Kind{Active, Inactive, NoSession}

func (k Kind) String() string {
	return [...]string{"active", "inactive", "any", "either"}[k]
}

// Action is one action polkit lists, with its shipped defaults, its
// `org.freedesktop.policykit.exec.path` annotation, if any, and the
// actions its `org.freedesktop.policykit.imply` annotation names (a
// subject authorized for it is authorized for them too).
type Action struct {
	ID                    string
	Any, Inactive, Active Default
	ExecPath              string
	ExecArgv1             string // org.freedesktop.policykit.exec.argv1
	Implies               []string
}

func (a Action) defaultFor(k Kind) Default {
	switch k {
	case Active:
		return a.Active
	case Inactive:
		return a.Inactive
	}
	return a.Any
}

// Answer is polkitd's answer to CheckAuthorization, with no user
// interaction, for one action and one subject.
type Answer struct {
	Action     string
	Kind       Kind   // the kind of subject polkit judged
	Subject    string // for the report: the session id, or "no session"
	Authorized bool
	Challenge  bool
	Temporary  bool // the details carry polkit.temporary_authorization_id
	Err        string
}

// Result is what one answer means for the member.
type Result string

// The results: a grant that makes the member an administrator, one that
// is reported, one that could not be checked, and nothing.
const (
	Refuse     Result = "refuse"
	Report     Result = "report"
	NotChecked Result = "not_checked"
	Nothing    Result = "nothing"
)

// Verdict is the result for one answer, with its reason.
type Verdict struct {
	Answer
	Result Result
	Reason string
	// adminDefault: refused only as an administrator's action granted
	// with no password, so a grant implied by an accepted one may lift it.
	adminDefault bool
	// accepted: granted, and accepted on its own: its default for the
	// subject is yes, or it is allowlisted or recorded yes for that kind.
	accepted bool
}

// Conditions are the facts the conditional entries of §11.4's allowlist
// need. The zero value meets none of them, so those entries refuse.
type Conditions struct {
	// FwupdOnlyTrusted: fwupd's OnlyTrusted isn't off.
	FwupdOnlyTrusted bool
	// LocalSudoRules: nsswitch.conf names no network source (LDAP, sssd)
	// for sudo rules, so every host-scoped rule can be read (and §11.1
	// counts a NOPASSWD rule for any host).
	LocalSudoRules bool
}

// conditional names the allowlist entries that hold only under a
// condition (§11.4), with that condition's name for the report.
var conditional = map[string]func(Conditions) (bool, string){
	"org.freedesktop.fwupd.update-internal":                 func(c Conditions) (bool, string) { return c.FwupdOnlyTrusted, "fwupd's OnlyTrusted is off" },
	"org.freedesktop.hostname1.set-hostname":                func(c Conditions) (bool, string) { return c.LocalSudoRules, "sudo rules come from the network" },
	"org.freedesktop.hostname1.set-static-hostname":         func(c Conditions) (bool, string) { return c.LocalSudoRules, "sudo rules come from the network" },
	"org.freedesktop.NetworkManager.settings.modify.system": func(c Conditions) (bool, string) { return c.LocalSudoRules, "sudo rules come from the network" },
}

// Judge applies §11.4 to every answer, under the allowlist's conditions.
// An unknown action (one the list doesn't hold) is not checked. The
// upgrade-only condition of the allowlisted updates is a release's stock
// test (§13), not an input here.
func Judge(actions map[string]Action, answers []Answer, c Conditions) []Verdict {
	out := make([]Verdict, 0, len(answers))
	for _, ans := range answers {
		if ans.Kind == Either {
			for _, k := range kinds {
				ans.Kind = k
				out = append(out, judge(actions, ans, c))
			}
			continue
		}
		out = append(out, judge(actions, ans, c))
	}
	unkeep(actions, out, c)
	lift(actions, out)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Result != out[j].Result {
			return rank(out[i].Result) < rank(out[j].Result)
		}
		return out[i].Action < out[j].Action
	})
	return out
}

func rank(r Result) int {
	return map[Result]int{Refuse: 0, NotChecked: 1, Report: 2, Nothing: 3}[r]
}

func judge(actions map[string]Action, ans Answer, c Conditions) Verdict {
	v := Verdict{Answer: ans}
	a, known := actions[ans.Action]
	switch {
	case ans.Err != "":
		v.Result, v.Reason = NotChecked, "polkitd: "+ans.Err
		return v
	case !known:
		v.Result, v.Reason = NotChecked, "an action polkit doesn't list"
		return v
	case !ans.Authorized:
		v.Result, v.Reason = Nothing, "not granted without a password"
		return v
	case ans.Temporary:
		v.Result, v.Reason = Report, "a kept authorization (a caching window)"
		return v
	}
	def := a.defaultFor(ans.Kind)
	if why, ok := alwaysRefuses(a); ok {
		if RecordedYes[a.ID][ans.Kind] {
			v.Result, v.Reason, v.accepted = Report, "runs code as root, but its recorded default for "+ans.Kind.String()+" is yes", true
			return v
		}
		v.Result, v.Reason = Refuse, why
		return v
	}
	// An administrator's default, no, or the member's own password:
	// granted with no password, each is a grant the stock defaults don't
	// make (a grant over auth_self can change the member's password, say,
	// and then sudo needs only that).
	if def.admin() || def == No || def == AuthSelf || def == AuthSelfKeep {
		if why, ok := Allowlist[a.ID]; ok {
			if cond, ok := conditional[a.ID]; ok {
				if met, unmet := cond(c); !met {
					v.Result, v.Reason = Refuse, "allowlisted only while not: "+unmet
					return v
				}
			}
			v.Result, v.Reason, v.accepted = Report, "allowlisted: "+why, true
			return v
		}
		v.Result, v.Reason = Refuse, "an administrator's action ("+string(def)+" for "+ans.Kind.String()+") granted with no password"
		switch def {
		case No:
			v.Reason = "an action refused by default (no for " + ans.Kind.String() + ") granted with no password"
		case AuthSelf, AuthSelfKeep:
			v.Reason = "an action that asks for the member's password (" + string(def) + " for " + ans.Kind.String() + ") granted with no password"
		}
		v.adminDefault = true
		return v
	}
	v.Result, v.Reason = Nothing, "its default for "+ans.Kind.String()+" is "+string(def)
	v.accepted = def == Yes
	return v
}

// unkeep judges again a kept authorization (polkit.temporary_authorization_id)
// on an action whose plain yes would refuse the member and that no implied
// grant lifts: judged as a yes, it gives Refuse and is not adminDefault (an
// action that refuses whatever its defaults, the ExecPathIf helpers among
// them, or an allowlisted one whose condition isn't met). An action whose
// plain yes is reported, or refused only as an administrator's default that
// lift may lift, is left as it is. polkitd looks in its store of kept
// authorizations before it follows `org.freedesktop.policykit.imply`, so a
// kept one hides the yes that another action granted to the same subject
// implies for it (AGENT-LINUX-RUNTIME §11.1, "Reported, not counted", the
// exception). For each action that implies it, one level as polkitd follows
// an implication:
//   - granted to the same subject, of the same kind, with no temporary id: the
//     kept one is judged as that yes, as if it had no temporary id;
//   - not asked for that subject and kind, or answered with an error: it can't
//     be told, and the kept one is not checked;
//   - refused, or itself only kept: nothing, and the kept one stays reported.
//
// It runs before lift, on the first verdicts only, so that a refusal it makes
// goes through lift's rules as any refusal does.
//
// A limit, on the side of refusing: where A implies B and B implies C, A is
// granted, B is granted only through A and C is kept, C is refused as implied
// by B, though polkitd follows one level only and C's yes comes from the kept
// authorization. The result is an administrator, never a clear, and it ends
// with the kept authorization.
func unkeep(actions map[string]Action, vs []Verdict, c Conditions) {
	type key struct {
		subject, action string
		kind            Kind
	}
	at := map[key]int{}
	for i, v := range vs {
		at[key{v.Subject, v.Action, v.Kind}] = i
	}
	first := append([]Verdict(nil), vs...)
	for i, v := range first {
		if _, known := actions[v.Action]; !known || v.Err != "" || !v.Authorized || !v.Temporary {
			continue
		}
		plain := v.Answer
		plain.Temporary = false
		w := judge(actions, plain, c)
		if w.Result != Refuse || w.adminDefault {
			continue
		}
		var by, doubt string
		for _, id := range slices.Sorted(maps.Keys(actions)) {
			if !implies(actions[id], v.Action) {
				continue
			}
			j, asked := at[key{v.Subject, id, v.Kind}]
			switch {
			case !asked || first[j].Err != "":
				if doubt == "" {
					doubt = id
				}
			case first[j].Authorized && !first[j].Temporary:
				if by == "" {
					by = id
				}
			}
		}
		switch {
		case by != "":
			w.Reason = "a kept authorization, and implied by " + by + " granted without one: " + w.Reason
			vs[i] = w
		case doubt != "":
			vs[i].Result, vs[i].Reason = NotChecked, "a kept authorization, and whether "+doubt+" (which implies it) is granted is not known"
		}
	}
}

// lift reports two kinds of refusal that follow from other answers
// (proposed for §11.4):
//   - an administrator's action granted only because a grant for the same
//     subject implies it (`org.freedesktop.policykit.imply`) is reported
//     when that grant is accepted on its own: its default for the subject
//     is yes, or it is allowlisted or recorded yes. One level only, as
//     polkitd follows an implication (it doesn't check the implying
//     action's own implications);
//   - an exec.path helper in ExecPathIf runs as root but checks each
//     caller against another action: it is reported while that action
//     asks for an administrator (auth_admin*) of the same subject and
//     grants no other subject asked without one (it asks for an
//     administrator, or refuses outright), since the helper's caller may
//     be any process of the member's.
func lift(actions map[string]Action, vs []Verdict) {
	type key struct{ subject, action string }
	at := map[key]int{}
	for i, v := range vs {
		at[key{v.Subject, v.Action}] = i
	}
	// From the first pass's verdicts only: a lifted grant implies nothing.
	var lifted []int
	for i := range vs {
		v := &vs[i]
		if v.Result != Refuse || !v.adminDefault {
			continue
		}
		for _, a := range actions {
			j, ok := at[key{v.Subject, a.ID}]
			if !ok || !vs[j].accepted {
				continue
			}
			if implies(a, v.Action) {
				v.Reason = "implied by " + a.ID + " (" + string(vs[j].Result) + ")"
				lifted = append(lifted, i)
				break
			}
		}
	}
	for _, i := range lifted {
		vs[i].Result, vs[i].adminDefault = Report, false
	}
	for i := range vs {
		v := &vs[i]
		gate, ok := ExecPathIf[actions[v.Action].ExecPath]
		ok = ok && gate.id == v.Action
		if v.Result != Refuse || !ok {
			continue
		}
		j, asked := at[key{v.Subject, gate.action}]
		if !asked {
			continue
		}
		adminAsks := func(w Verdict) bool {
			return w.Err == "" && !w.Authorized && w.Challenge && actions[gate.action].defaultFor(w.Kind).admin()
		}
		asks := adminAsks(vs[j])
		for _, w := range vs {
			if w.Action == gate.action && !adminAsks(w) && (w.Err != "" || w.Authorized || w.Challenge) {
				asks = false
			}
		}
		if asks {
			v.Result, v.Reason = Report, gate.why+", while "+gate.action+" asks"
		}
	}
}

// KindFrom is the kind of subject polkitd judged one subject's answers
// by, of the candidates, read from its refusals only: a refusal is
// explained by a kind whose default for the action is no (an outright
// refusal) or auth_* (a challenge). Grants are never counted, so a rule's
// grants can't vote for the kind under which they say nothing. A kind is
// taken only when, against every other candidate, it explains at least
// MinKindSignal refusals the other doesn't, and the other explains none
// it doesn't: a rule that refuses or asks where the defaults grant can
// make the evidence mixed, and then it is not ok (the run fails rather
// than guess). Candidates whose defaults, and recorded yes defaults, agree
// on every action answered are one: the choice between them changes no
// verdict. excl[i][j] is the
// refusals candidate i explains and j doesn't, for the candidates kept.
// When ok is false, k is NoSession.
//
// The actions the rules file covers (RulesFile) are left out: with the
// file in place their answers follow the file, not the stock defaults, so
// a stock yes that now asks would count as evidence against the kind.
func KindFrom(actions map[string]Action, answers []Answer, all []Kind) (k Kind, candidates []Kind, excl [][]int, ok bool) {
	stock := answers[:0:0]
	for _, a := range answers {
		if !RulesFile[a.Action] {
			stock = append(stock, a)
		}
	}
	answers = stock
	for _, c := range all {
		same := false
		for _, d := range candidates {
			agree := true
			for _, a := range answers {
				if act, known := actions[a.Action]; known && (act.defaultFor(c).unkept() != act.defaultFor(d).unkept() || RecordedYes[a.Action][c] != RecordedYes[a.Action][d]) {
					agree = false
					break
				}
			}
			same = same || agree
		}
		if !same {
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 1 && len(all) > 1 {
		return candidates[0], candidates, [][]int{{0}}, true
	}
	explains := func(c Kind, a Answer) bool {
		act, known := actions[a.Action]
		if !known || a.Err != "" || a.Authorized {
			return false
		}
		d := act.defaultFor(c)
		return (d == No && !a.Challenge) || (d.admin() || d == AuthSelf || d == AuthSelfKeep) && a.Challenge
	}
	excl = make([][]int, len(candidates))
	for i := range candidates {
		excl[i] = make([]int, len(candidates))
		for j := range candidates {
			for _, a := range answers {
				if i != j && explains(candidates[i], a) && !explains(candidates[j], a) {
					excl[i][j]++
				}
			}
		}
	}
	found := -1
	for i := range candidates {
		clean := true
		for j := range candidates {
			if i != j && (excl[i][j] < MinKindSignal || excl[j][i] != 0) {
				clean = false
			}
		}
		if clean {
			// (Two can't both be clean: i's needs excl[j][i] == 0, j's
			// excl[j][i] >= MinKindSignal. Kept as a guard.)
			if found >= 0 {
				return NoSession, candidates, excl, false
			}
			found = i
		}
	}
	if found < 0 || len(candidates) < 2 {
		return NoSession, candidates, excl, false
	}
	return candidates[found], candidates, excl, true
}

// MinKindSignal is the fewest refusals that must tell a kind from another.
const MinKindSignal = 5

func implies(a Action, id string) bool {
	for _, implied := range a.Implies {
		if implied == id {
			return true
		}
	}
	return false
}

// alwaysRefuses says whether a grant of a refuses whatever its defaults
// (§11.4): it runs code as root, makes a root service, or reaches the
// disk or the packages' trust.
func alwaysRefuses(a Action) (string, bool) {
	if why, ok := AlwaysRefuse[a.ID]; ok {
		return why, true
	}
	for prefix, why := range alwaysRefusePrefix {
		if strings.HasPrefix(a.ID, prefix) {
			return why, true
		}
	}
	if a.ExecPath != "" {
		if allow, ok := ExecActionAllow[a.ID]; ok && allow.path == a.ExecPath && allow.argv1 == a.ExecArgv1 {
			return "", false
		}
		if _, ok := ExecPathAllow[a.ExecPath]; ok {
			return "", false
		}
		return "runs " + a.ExecPath + " as root", true
	}
	return "", false
}

// AlwaysRefuses is alwaysRefuses for the package check's choice of which
// `.policy` files matter (§11.4: only the actions that don't refuse
// whatever their defaults).
func AlwaysRefuses(a Action) bool { _, ok := alwaysRefuses(a); return ok }

// AlwaysRefuse names the actions that refuse whatever their defaults.
var AlwaysRefuse = map[string]string{
	"org.freedesktop.policykit.exec":                       "pkexec: any program as root",
	"org.freedesktop.systemd1.manage-units":                "starts units as root",
	"org.freedesktop.systemd1.manage-unit-files":           "installs units",
	"org.freedesktop.systemd1.set-environment":             "sets root services' environment",
	"org.freedesktop.machine1.host-shell":                  "a root shell on the host",
	"org.freedesktop.machine1.host-login":                  "a login on the host",
	"org.freedesktop.machine1.shell":                       "a shell in a machine",
	"org.freedesktop.machine1.login":                       "a login in a machine",
	"org.freedesktop.machine1.manage-machines":             "manages machines",
	"org.freedesktop.machine1.manage-images":               "manages machine images",
	"org.freedesktop.portable1.attach-images":              "attaches portable services",
	"org.freedesktop.udisks2.open-device-system":           "raw access to a system disk",
	"org.freedesktop.udisks2.modify-device-system":         "modifies a system disk",
	"org.freedesktop.udisks2.modify-system-configuration":  "changes system disk configuration",
	"org.libvirt.unix.manage":                              "manages VMs as root",
	"org.freedesktop.packagekit.package-install-untrusted": "installs untrusted packages",
	"org.freedesktop.packagekit.package-downgrade":         "installs older packages",
	"org.freedesktop.packagekit.system-sources-configure":  "configures package sources",
	"org.freedesktop.packagekit.system-trust-signing-key":  "trusts a signing key",
	"org.freedesktop.packagekit.package-install":           "installs packages, whose scripts run as root (Fedora's B)",
	"org.freedesktop.packagekit.package-remove":            "removes packages (Fedora's B)",
	// PackageKit's offline Cancel checks the same action as the trigger
	// (pk-engine.c, pk_engine_offline_get_action_id_for_role), so a
	// repeated cancel could keep updates from installing (the owner,
	// GC #16914); clear-offline-update only clears the results message
	"org.freedesktop.packagekit.trigger-offline-update":       "triggers or cancels an offline update",
	"org.freedesktop.packagekit.trigger-offline-upgrade":      "triggers or cancels an offline upgrade",
	"org.debian.apt.install-file":                             "installs a package file",
	"org.debian.apt.install-or-remove-packages":               "installs or removes packages",
	"org.debian.apt.change-repository":                        "changes package sources",
	"io.snapcraft.snapd.manage":                               "manages snaps",
	"org.freedesktop.accounts.user-administration":            "administers accounts",
	"org.fedoraproject.FirewallD1.all":                        "firewall: everything",
	"org.fedoraproject.FirewallD1.config":                     "firewall: configuration as root",
	"org.fedoraproject.FirewallD1.direct":                     "firewall: raw rules as root",
	"org.fedoraproject.FirewallD1.policies":                   "firewall: policies",
	"org.opensuse.cupspkhelper.mechanism.all-edit":            "adds a printer from a file read as root",
	"org.opensuse.cupspkhelper.mechanism.printeraddremove":    "adds a printer from a file read as root",
	"org.opensuse.cupspkhelper.mechanism.printer-local-edit":  "adds a printer from a file read as root",
	"org.opensuse.cupspkhelper.mechanism.printer-remote-edit": "adds a printer from a file read as root",
	"org.opensuse.cupspkhelper.mechanism.server-settings":     "replaces cupsd.conf (chosen)",
	// proposed for §11.4: dnf5daemon's, which Fedora grants wheel
	"org.rpm.dnf.v0.rpm.execute_trusted_transaction": "installs packages, whose scripts run as root (dnf5daemon)",
	"org.rpm.dnf.v0.rpm.Repo.confirm_key":            "trusts a repository's signing key (dnf5daemon)",
	"org.rpm.dnf.v0.rpm.execute_transaction":         "installs packages, untrusted ones too (dnf5daemon)",
	"org.rpm.dnf.v0.rpm.Repo.conf_write":             "changes package sources (dnf5daemon)",
	"org.rpm.dnf.v0.base.Config.override":            "overrides the package manager's configuration (dnf5daemon)",
	"org.freedesktop.machine1.register-machine":      "registers a machine",
}

var alwaysRefusePrefix = map[string]string{
	"org.freedesktop.import1.":    "imports images as root",
	"org.freedesktop.sysupdate1.": "updates the system",
	"org.freedesktop.home1.":      "manages home areas",
}

// RecordedYes names the always-refusing actions whose recorded default is
// yes, and for which kinds of subject (§11.4): a grant of one for such a
// subject is reported, and for another kind refuses.
var RecordedYes = map[string]map[Kind]bool{
	"org.freedesktop.sysupdate1.check": {Active: true},
	// proposed for §11.4: upstream systemd 259's allow_active is yes
	"org.freedesktop.sysupdate1.update":          {Active: true},
	"org.freedesktop.machine1.host-login":        {Active: true},
	"org.freedesktop.home1.update-home-by-owner": {Active: true},
	// systemd 259's allow_active is yes
	"org.freedesktop.machine1.register-machine": {Active: true},
}

// ExecPathAllow names the fixed helpers an exec.path action may run (§11.4).
var ExecPathAllow = map[string]string{
	"/usr/libexec/gsd-backlight-helper":  "GNOME's backlight helper",
	"/usr/libexec/gsd-wacom-oled-helper": "GNOME's Wacom helper",
	"/usr/libexec/gsd-wacom-led-helper":  "GNOME's Wacom helper",
	// proposed for §11.4: a fixed script that only runs fuser on apt's
	// lock files
	"/usr/lib/update-notifier/package-system-locked": "update-notifier's lock check",
	// proposed for §11.4: GNOME 49 and later's backlight helper (mutter's)
	"/usr/libexec/mutter-backlight-helper": "mutter's backlight helper",
	// the same helper at Arch's path (GC #16724)
	"/usr/lib/mutter-backlight-helper": "mutter's backlight helper",
	// proposed for §11.4: writes only the XKB lines of
	// /etc/default/keyboard from arguments limited to [a-zA-Z0-9,_:-],
	// then reconfigures keyboard-configuration; locale1.set-keyboard's
	// effect
	"/usr/libexec/gnome-control-center-set-debian-keyboard": "GNOME's keyboard layout (Debian)",
	// §11.4 allowlists org.fedoraproject.thirdparty.opt-out
	"/usr/lib/fedora-third-party/fedora-third-party-opt-out": "Fedora's third-party repositories off",
}

// ExecActionAllow names exec.path actions allowed by id, where the
// helper's other modes (other argv1 values) are other actions that stay
// refused (proposed for §11.4).
// Each is pinned to its helper and its recorded exec.argv1: the same id
// with another program or mode refuses.
var ExecActionAllow = map[string]struct{ path, argv1, why string }{
	// gnome-software's dkms helper: --test-dkms and --test-akmods only run
	// mokutil --test-key on a fixed key file; --enroll-* stay refused
	"org.gnome.software.dkms-test":   {"/usr/libexec/gnome-software-dkms-helper", "--test-dkms", "tests whether DKMS's key is enrolled"},
	"org.gnome.software.akmods-test": {"/usr/libexec/gnome-software-dkms-helper", "--test-akmods", "tests whether akmods' key is enrolled"},
}

// ExecActionPaths are the programs ExecActionAllow pins, for the package
// check's list of allowed helper programs (§11.4).
func ExecActionPaths() []string {
	var out []string
	for _, a := range ExecActionAllow {
		out = append(out, a.path)
	}
	return out
}

// ExecPathIf names the exec.path helpers that run as root but check each
// caller against another action of their own (proposed for §11.4).
// Each is pinned to the one action id that runs it.
var ExecPathIf = map[string]struct{ id, action, why string }{
	"/usr/libexec/gvfsd-admin": {"org.gtk.vfs.file-operations-helper", "org.gtk.vfs.file-operations", "gvfs's admin backend"},
	// the same helper at Arch's path, under the same gate (GC #16724)
	"/usr/lib/gvfsd-admin": {"org.gtk.vfs.file-operations-helper", "org.gtk.vfs.file-operations", "gvfs's admin backend"},
}

// GateActions are the actions that gate an ExecPathIf helper: the `action`
// field of its entries, sorted and without repeats. One polkit question
// for each kind of subject asks them of every subject, never shares a
// kind's answer (AGENT-LINUX-RUNTIME §11.4 "One polkit question for each
// kind of subject", point 6).
func GateActions() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range ExecPathIf {
		if !seen[g.action] {
			seen[g.action] = true
			out = append(out, g.action)
		}
	}
	sort.Strings(out)
	return out
}

// RulesFile names the actions the rules file (testdata/40-vettid-agent.rules,
// §11.4) makes ask for an administrator (AUTH_ADMIN): 19 actions (GC
// #16894, #16914).
var RulesFile = map[string]bool{
	"org.freedesktop.packagekit.package-install":              true,
	"org.freedesktop.packagekit.package-remove":               true,
	"org.freedesktop.packagekit.trigger-offline-update":       true,
	"org.freedesktop.packagekit.trigger-offline-upgrade":      true,
	"org.rpm.dnf.v0.rpm.execute_trusted_transaction":          true,
	"org.rpm.dnf.v0.rpm.Repo.confirm_key":                     true,
	"org.fedoraproject.FirewallD1.all":                        true,
	"org.fedoraproject.FirewallD1.config":                     true,
	"org.fedoraproject.FirewallD1.direct":                     true,
	"org.fedoraproject.FirewallD1.policies":                   true,
	"org.opensuse.cupspkhelper.mechanism.all-edit":            true,
	"org.opensuse.cupspkhelper.mechanism.printeraddremove":    true,
	"org.opensuse.cupspkhelper.mechanism.printer-local-edit":  true,
	"org.opensuse.cupspkhelper.mechanism.printer-remote-edit": true,
	"org.opensuse.cupspkhelper.mechanism.server-settings":     true,
	"org.freedesktop.sysupdate1.cancel-check":                 true,
	"org.freedesktop.sysupdate1.cancel-update":                true,
	"org.freedesktop.sysupdate1.cancel-update-to-version":     true,
	"org.freedesktop.sysupdate1.cancel-vacuum":                true,
}

// Allowlist names the stock grants of an administrator's action measured
// not to run a program the member chooses as root (§11.4).
var Allowlist = map[string]string{
	"org.freedesktop.udisks2.filesystem-mount-system":         "mounts a system disk (nosuid)",
	"org.freedesktop.udisks2.encrypted-unlock-system":         "unlocks a system disk",
	"org.freedesktop.udisks2.filesystem-fstab":                "mounts an fstab entry",
	"org.freedesktop.timedate1.set-time":                      "the time",
	"org.freedesktop.timedate1.set-timezone":                  "the time zone",
	"org.freedesktop.timedate1.set-local-rtc":                 "the hardware clock",
	"org.freedesktop.timedate1.set-ntp":                       "network time",
	"org.gnome.controlcenter.datetime.configure":              "the date and time",
	"com.canonical.controlcenter.datetime.configure":          "the date and time",
	"org.kde.kcontrol.kcmclock.save":                          "the date and time",
	"org.mate.settingsdaemon.datetimemechanism.settime":       "the date and time",
	"org.freedesktop.locale1.set-locale":                      "the locale",
	"org.freedesktop.locale1.set-keyboard":                    "the keyboard",
	"org.freedesktop.bolt.enroll":                             "Thunderbolt devices",
	"org.freedesktop.bolt.authorize":                          "Thunderbolt devices",
	"org.freedesktop.bolt.manage":                             "Thunderbolt devices",
	"org.freedesktop.fwupd.update-internal":                   "signed firmware (while OnlyTrusted)",
	"org.freedesktop.login1.hibernate":                        "hibernation",
	"org.freedesktop.login1.handle-hibernate-key":             "hibernation",
	"org.freedesktop.login1.hibernate-multiple-sessions":      "hibernation",
	"org.freedesktop.upower.hibernate":                        "hibernation",
	"org.gnome.cpufreqselector":                               "the CPU frequency",
	"org.mate.cpufreqselector":                                "the CPU frequency",
	"com.ubuntu.whoopsiepreferences.change":                   "crash-report preferences",
	"org.opensuse.cupspkhelper.mechanism.class-edit":          "printer classes",
	"org.opensuse.cupspkhelper.mechanism.devices-get":         "lists printer devices",
	"org.opensuse.cupspkhelper.mechanism.job-edit":            "print jobs",
	"org.opensuse.cupspkhelper.mechanism.job-not-owned-edit":  "print jobs",
	"org.opensuse.cupspkhelper.mechanism.printer-enable":      "enables a printer",
	"org.opensuse.cupspkhelper.mechanism.printer-set-default": "the default printer",
	"org.freedesktop.hostname1.set-hostname":                  "the host name (with the any-host sudo rule)",
	"org.freedesktop.hostname1.set-static-hostname":           "the host name (with the any-host sudo rule)",
	"org.freedesktop.packagekit.upgrade-system":               "upgrades (upgrade-only)",
	"org.freedesktop.packagekit.system-update":                "updates (upgrade-only)",
	"org.debian.apt.upgrade-packages":                         "upgrades (upgrade-only)",
	"org.freedesktop.NetworkManager.settings.modify.system":   "system network settings (with local sudo rules)",
	"org.fedoraproject.thirdparty.opt-out":                    "third-party repositories off",
	"org.freedesktop.Flatpak.app-install":                     "Flatpak apps (sandboxed)",
	"org.freedesktop.Flatpak.runtime-install":                 "Flatpak runtimes (sandboxed)",
	"org.freedesktop.Flatpak.app-uninstall":                   "Flatpak apps",
	"org.freedesktop.Flatpak.runtime-uninstall":               "Flatpak runtimes",
	"org.fedoraproject.FirewallD1.info":                       "firewall status (read-only)",
	"org.fedoraproject.FirewallD1.config.info":                "firewall status (read-only)",
	"org.fedoraproject.FirewallD1.direct.info":                "firewall status (read-only)",
	"org.fedoraproject.FirewallD1.policies.info":              "firewall status (read-only)",
	// proposed for §11.4: libmalcontent's rule lets sudo read any
	// account's parental controls
	"com.endlessm.ParentalControls.AppFilter.ReadAny":     "parental controls (read-only)",
	"com.endlessm.ParentalControls.SessionLimits.ReadAny": "parental controls (read-only)",
	"org.freedesktop.Malcontent.WebFilter.ReadAny":        "parental controls (read-only)",
	// proposed for §11.4, with its fixed helper above
	"org.gnome.controlcenter.set-keyboard": "the keyboard layout (Debian)",
}
