package admincheck

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func pamFiles(m map[string]string) PamFiles {
	return func(name string, etcOnly bool) (string, bool, error) {
		t, ok := m[name]
		return t, ok, nil
	}
}

// The stock stacks of the measured distributions (§13): none counts.
const (
	debianCommonAuth = `
# here are the per-package modules (the "Primary" block)
auth	[success=1 default=ignore]	pam_unix.so nullok
# here's the fallback if no module succeeds
auth	requisite			pam_deny.so
# prime the stack with a positive return value if there isn't one already;
# this avoids us returning an error just because nothing sets a success code
# since the modules above will each just jump around
auth	required			pam_permit.so
# and here are more per-package modules (the "Additional" block)
auth	optional			pam_cap.so
`
	debianSudo       = "#%PAM-1.0\nsession    required   pam_env.so readenv=1 user_readenv=0\n@include common-auth\n@include common-account\n@include common-session-noninteractive\n"
	ubuntuSu         = "auth       sufficient pam_rootok.so\nsession       required   pam_env.so readenv=1\n@include common-auth\n@include common-account\n"
	fedoraSystemAuth = `
auth        required                                     pam_env.so
auth        required                                     pam_faildelay.so delay=2000000
auth        [default=1 ignore=ignore success=ok]         pam_usertype.so isregular
auth        [default=1 ignore=ignore success=ok]         pam_localuser.so
auth        sufficient                                   pam_unix.so nullok
auth        [default=1 ignore=ignore success=ok]         pam_usertype.so isregular
auth        sufficient                                   pam_sss.so forward_pass
auth        required                                     pam_deny.so
account     required                                     pam_unix.so
`
	fedoraSudo     = "auth       include      system-auth\naccount    include      system-auth\n"
	archSystemAuth = `
auth       required                    pam_faillock.so      preauth
auth       [success=2 default=ignore]  pam_unix.so          try_first_pass nullok
-auth      [success=1 default=ignore]  pam_systemd_home.so
auth       [default=die]               pam_faillock.so      authfail
auth       optional                    pam_permit.so
auth       required                    pam_env.so
auth       required                    pam_faillock.so      authsucc
`
	archSudo = "auth       include    system-auth\n"
	other    = "auth required pam_deny.so\n"
)

func stock(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func TestStockStacksDoNotCount(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"debian": {"sudo": debianSudo, "su": ubuntuSu, "common-auth": debianCommonAuth, "common-account": "account required pam_permit.so\n", "common-session-noninteractive": "session required pam_permit.so\n"},
		"fedora": {"sudo": fedoraSudo, "system-auth": fedoraSystemAuth},
		"arch":   {"sudo": archSudo, "system-auth": archSystemAuth},
	} {
		for _, svc := range []string{"sudo", "su"} {
			if _, ok := files[svc]; !ok {
				continue
			}
			r, err := WalkStack(pamFiles(files), svc, false, true)
			if err != nil || r.NoPassword {
				t.Errorf("%s %s: %+v %v", name, svc, r, err)
			}
			if !r.Nullok && name != "arch" && name != "fedora" {
				t.Errorf("%s %s: nullok not seen", name, svc)
			}
		}
	}
	// The Debian stack, as polkit would run it, is no different.
	r, err := WalkStack(pamFiles(map[string]string{"polkit-1": "@include common-auth\n", "common-auth": debianCommonAuth}), "polkit-1", true, true)
	if err != nil || r.NoPassword {
		t.Errorf("%+v %v", r, err)
	}
}

func TestStacksThatSkipThePassword(t *testing.T) {
	for _, c := range []struct {
		name    string
		svc     string
		files   map[string]string
		rootok  bool
		counted bool
	}{
		{"pam_permit sufficient first", "sudo", map[string]string{"sudo": "auth sufficient pam_permit.so\n@include common-auth\n", "common-auth": debianCommonAuth}, false, true},
		{"pam_permit alone", "sudo", map[string]string{"sudo": "auth required pam_permit.so\n"}, false, true},
		{"pam_deny alone", "sudo", map[string]string{"sudo": "auth required pam_deny.so\n"}, false, false},
		{"pam_wheel trust", "su", map[string]string{"su": "auth sufficient pam_wheel.so trust use_uid\n@include common-auth\n", "common-auth": debianCommonAuth}, false, true},
		{"pam_succeed_if sufficient", "su", map[string]string{"su": "auth sufficient pam_succeed_if.so user ingroup wheel\nauth required pam_deny.so\n"}, false, true},
		{"pam_ssh_agent_auth sufficient", "sudo", map[string]string{"sudo": "auth sufficient pam_ssh_agent_auth.so file=/etc/security/authorized_keys\nauth required pam_unix.so\n"}, false, true},
		{"pam_u2f userpresence=0", "sudo", map[string]string{"sudo": "auth sufficient pam_u2f.so userpresence=0\nauth required pam_unix.so\n"}, false, true},
		{"pam_u2f nouserok", "sudo", map[string]string{"sudo": "auth sufficient pam_u2f.so nouserok\nauth required pam_unix.so\n"}, false, true},
		{"pam_u2f plain", "sudo", map[string]string{"sudo": "auth sufficient pam_u2f.so\nauth required pam_unix.so\n"}, false, false},
		{"pam_rootok in sudo", "sudo", map[string]string{"sudo": "auth sufficient pam_rootok.so\nauth required pam_unix.so\n"}, false, false},
		{"pam_rootok in polkit-1", "polkit-1", map[string]string{"polkit-1": "auth sufficient pam_rootok.so\nauth required pam_unix.so\n"}, true, true},
		{"only a decider", "sudo", map[string]string{"sudo": "auth required pam_unix.so\n"}, false, false},
		{"decider or permit by control", "sudo", map[string]string{"sudo": "auth [success=ok default=ignore] pam_unix.so\nauth required pam_permit.so\n"}, false, true},
		{"permit after a jump over deny", "sudo", map[string]string{"sudo": "auth [success=1 default=ignore] pam_succeed_if.so user = x\nauth requisite pam_deny.so\nauth required pam_permit.so\n"}, false, true},
		// A jump leaves the status as it was and only skips modules
		// (Linux-PAM's pam_authenticate): a user who fails the test is
		// let in without the password.
		{"a failing jump skips the password", "su", map[string]string{"su": "auth required pam_env.so\nauth [success=ok default=1] pam_succeed_if.so user ingroup wheel\nauth required pam_unix.so\n"}, false, true},
		{"a succeeding jump skips the password", "su", map[string]string{"su": "auth required pam_env.so\nauth [success=1 default=ignore] pam_succeed_if.so user ingroup wheel\nauth required pam_unix.so\n"}, false, true},
		{"a jump over a module that fails the stack", "su", map[string]string{"su": "auth [success=1 default=ignore] pam_succeed_if.so user ingroup wheel\nauth required pam_deny.so\nauth required pam_permit.so\n"}, false, true},
		{"a failing jump is not a failure of the stack", "su", map[string]string{"su": "auth required pam_unix.so\nauth [success=ok default=1] pam_succeed_if.so user ingroup wheel\nauth required pam_permit.so\n"}, false, false},
		// `done` with a negative impression only acts as `ok`: the stack
		// goes on and a later reset can reach success.
		{"done after a bad goes on", "sudo", map[string]string{"sudo": "auth [default=bad] pam_deny.so\nauth sufficient pam_permit.so\nauth [success=reset] pam_permit.so\nauth required pam_permit.so\n"}, false, true},
		{"done after a bad, no reset", "sudo", map[string]string{"sudo": "auth [default=bad] pam_deny.so\nauth sufficient pam_permit.so\nauth required pam_permit.so\n"}, false, false},
		{"a substack that skips", "sudo", map[string]string{"sudo": "auth substack inner\n", "inner": "auth sufficient pam_permit.so\n"}, false, true},
		{"a substack that asks", "sudo", map[string]string{"sudo": "auth substack inner\nauth required pam_deny.so\n", "inner": "auth required pam_unix.so\n"}, false, false},
		{"done inside a substack ends only it", "sudo", map[string]string{"sudo": "auth substack inner\nauth required pam_unix.so\n", "inner": "auth sufficient pam_permit.so\n"}, false, false},
		// A substack's lines are walked against the lines before it: with
		// `required pam_wheel` before it, a substack whose only `sufficient
		// pam_unix` fails leaves the success of pam_wheel.
		{"substack walked against the parent's state", "su", map[string]string{"su": "auth required pam_wheel.so use_uid\nauth substack system-auth\n", "system-auth": "auth sufficient pam_unix.so nullok\n"}, false, true},
		{"substack with a deny after the sufficient", "su", map[string]string{"su": "auth required pam_wheel.so use_uid\nauth substack system-auth\n", "system-auth": "auth sufficient pam_unix.so nullok\nauth required pam_deny.so\n"}, false, false},
		{"die in a substack ends only it", "sudo", map[string]string{"sudo": "auth substack inner\nauth [success=reset] pam_permit.so\nauth required pam_permit.so\n", "inner": "auth [default=die] pam_deny.so\n"}, false, true},
		{"die in a substack still fails what follows", "sudo", map[string]string{"sudo": "auth substack inner\nauth required pam_permit.so\n", "inner": "auth [default=die] pam_deny.so\n"}, false, false},
		{"reset in a substack returns to its start", "sudo", map[string]string{"sudo": "auth required pam_wheel.so\nauth substack inner\n", "inner": "auth required pam_deny.so\nauth [success=reset] pam_permit.so\n"}, false, true},
		{"reset at the top clears", "sudo", map[string]string{"sudo": "auth required pam_wheel.so\nauth required pam_deny.so\nauth [success=reset] pam_permit.so\n"}, false, false},
		// PAM_IGNORE stays neutral for required and requisite (pam.conf(5)'s
		// ignore=ignore), and an ok or done on it sets no status.
		{"required ignore_unknown_user then permit", "sudo", map[string]string{"sudo": "auth required pam_sss.so ignore_unknown_user\nauth required pam_permit.so\n"}, false, true},
		{"requisite ignore then permit", "sudo", map[string]string{"sudo": "auth requisite pam_sss.so ignore_unknown_user\nauth required pam_permit.so\n"}, false, true},
		{"explicit ignore=ignore then permit", "sudo", map[string]string{"sudo": "auth [success=ok default=bad ignore=ignore] pam_sss.so\nauth required pam_permit.so\n"}, false, true},
		{"an ignored required is no success by itself", "sudo", map[string]string{"sudo": "auth required pam_sss.so ignore_unknown_user\n"}, false, false},
		{"a required failure after a sufficient is not undone", "sudo", map[string]string{"sudo": "auth required pam_deny.so\nauth sufficient pam_permit.so\n"}, false, false},
		{"include inlines the lines", "sudo", map[string]string{"sudo": "auth include inner\nauth required pam_deny.so\n", "inner": "auth sufficient pam_permit.so\n"}, false, true},
		{"optional pam_permit alone", "sudo", map[string]string{"sudo": "auth optional pam_permit.so\n"}, false, true},
		{"a dash module may be missing", "sudo", map[string]string{"sudo": "-auth [success=1 default=ignore] pam_systemd_home.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"}, false, false},
	} {
		r, err := WalkStack(pamFiles(c.files), c.svc, c.rootok, true)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if r.NoPassword != c.counted {
			t.Errorf("%s: counted %v, want %v", c.name, r.NoPassword, c.counted)
		}
	}
}

func TestPamUnknownAndBrokenFailClosed(t *testing.T) {
	r, err := WalkStack(pamFiles(map[string]string{"sudo": "auth required pam_unix.so\nauth required pam_google_authenticator.so\n"}), "sudo", false, true)
	if err == nil || r.Unknown != "pam_google_authenticator" {
		t.Errorf("%+v %v", r, err)
	}
	// An unknown module no path reaches is still told.
	r, err = WalkStack(pamFiles(map[string]string{"sudo": "auth requisite pam_deny.so\nauth required pam_mystery.so\n"}), "sudo", false, true)
	if err == nil || r.Unknown != "pam_mystery" {
		t.Errorf("unreachable: %+v %v", r, err)
	}
	for name, files := range map[string]map[string]string{
		"a missing include":   {"sudo": "auth include nothere\n"},
		"a loop":              {"sudo": "auth include sudo\n"},
		"an absolute include": {"sudo": "auth include /etc/pam.d/x\n"},
		"a short line":        {"sudo": "auth required\n"},
		"a bad type":          {"sudo": "wat required pam_unix.so\n"},
		"a bad control":       {"sudo": "auth maybe pam_unix.so\n"},
		"a bad bracket":       {"sudo": "auth [success=1 default=ignore pam_unix.so\n"},
		"a bad action":        {"sudo": "auth [success=jump default=ignore] pam_unix.so\n"},
		"a bad value":         {"sudo": "auth [nonsense=ok] pam_unix.so\n"},
	} {
		if _, err := WalkStack(pamFiles(files), "sudo", false, true); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPamTimestampIsWalkedAsFailingAndReported(t *testing.T) {
	r, err := WalkStack(pamFiles(map[string]string{"x": "auth sufficient pam_timestamp.so timestamp_timeout=300\nauth include system-auth\n", "system-auth": fedoraSystemAuth}), "x", false, true)
	if err != nil || r.NoPassword || !r.Timestamp {
		t.Errorf("%+v %v", r, err)
	}
}

func TestPamControlsTable(t *testing.T) {
	cases := map[string]struct {
		succ action
		fail []action
	}{
		"required":                   {action{kind: actOK}, []action{{kind: actBad}}},
		"requisite":                  {action{kind: actOK}, []action{{kind: actDie}}},
		"sufficient":                 {action{kind: actDone}, []action{{kind: actIgnore}}},
		"optional":                   {action{kind: actOK}, []action{{kind: actIgnore}}},
		"[success=2 default=ignore]": {action{kind: actJump, n: 2}, []action{{kind: actIgnore}}},
		"[default=die]":              {action{kind: actDie}, []action{{kind: actDie}}},
		"[default=bad]":              {action{kind: actBad}, []action{{kind: actBad}}},
		"[success=ok auth_err=die default=ignore]": {action{kind: actOK}, []action{{kind: actDie}, {kind: actIgnore}}},
		"[default=1 ignore=ignore success=ok]":     {action{kind: actOK}, []action{{kind: actJump, n: 1}}},
	}
	for in, want := range cases {
		s, f, _, err := parseControl(in)
		if err != nil || s != want.succ || !reflect.DeepEqual(f, want.fail) {
			t.Errorf("%s: %+v %+v %v", in, s, f, err)
		}
	}
}

// The module lists of §11.1 live in the code; this is the test that
// pins them.
func TestPamModuleClasses(t *testing.T) {
	want := map[string]moduleClass{
		"pam_permit": classPermit, "pam_deny": classDeny, "pam_rootok": classRootok, "pam_timestamp": classTimestamp,
		"pam_unix": classDecider, "pam_sss": classDecider, "pam_systemd_home": classDecider, "pam_fprintd": classDecider, "pam_u2f": classDecider,
	}
	for _, m := range []string{"pam_env", "pam_faildelay", "pam_faillock", "pam_usertype", "pam_localuser", "pam_cap", "pam_gnome_keyring", "pam_kwallet5", "pam_ecryptfs", "pam_succeed_if", "pam_wheel", "pam_ssh_agent_auth"} {
		want[m] = classBoth
	}
	if !reflect.DeepEqual(moduleClasses, want) {
		t.Errorf("%v", moduleClasses)
	}
}

func TestParsePamDetails(t *testing.T) {
	// A comment, a quoted bracket value and "account"
	// lines (not read).
	lines, err := ParsePam("# c\nauth  required   pam_unix.so  nullok\naccount required pam_unix.so\nauth [success=1 default=ignore] /lib/security/pam_succeed_if.so user = \"a b\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0].Module != "pam_unix" || lines[1].Module != "pam_succeed_if" {
		t.Errorf("%+v", lines)
	}
	if !strings.Contains(strings.Join(lines[0].Args, " "), "nullok") {
		t.Errorf("%+v", lines[0].Args)
	}
}

// A module given by a path outside the system's module folders is not one
// the code knows, whatever it is called.
func TestPamModuleByPath(t *testing.T) {
	for path, unknown := range map[string]bool{
		"/lib/security/pam_unix.so":                      false,
		"/usr/lib/x86_64-linux-gnu/security/pam_unix.so": false,
		"/usr/lib64/security/pam_unix.so":                false,
		"/lib/aarch64-linux-gnu/security/pam_unix.so":    false,
		"/opt/x/pam_unix.so":                             true,
		"/tmp/security/pam_unix.so":                      true,
		"/usr/lib/security/../x/pam_unix.so":             true,
		"../security/pam_unix.so":                        true,
		"/usr/lib/security/sub/pam_unix.so":              true,
	} {
		r, err := WalkStack(pamFiles(map[string]string{"sudo": "auth required " + path + "\n"}), "sudo", false, true)
		if (r.Unknown != "") != unknown || (err != nil) != unknown {
			t.Errorf("%s: %+v %v", path, r, err)
		}
	}
}

// A service with no `auth` line uses the stack of `other`.
func TestServiceWithNoAuthLinesUsesOther(t *testing.T) {
	account := "account required pam_permit.so\n"
	for _, c := range []struct {
		name    string
		files   map[string]string
		counted bool
		err     bool
	}{
		{"other permits", map[string]string{"svc": account, "other": "auth sufficient pam_permit.so\n"}, true, false},
		{"other denies", map[string]string{"svc": account, "other": other}, false, false},
		{"other asks", map[string]string{"svc": "# nothing\n", "other": "auth required pam_unix.so\n"}, false, false},
		{"an include with no auth lines", map[string]string{"svc": "auth include inner\n", "inner": account, "other": "auth sufficient pam_permit.so\n"}, true, false},
		{"no other file", map[string]string{"svc": account}, false, true},
		{"the service's own lines win", map[string]string{"svc": "auth required pam_deny.so\n", "other": "auth sufficient pam_permit.so\n"}, false, false},
	} {
		r, err := WalkStack(pamFiles(c.files), "svc", false, true)
		if (err != nil) != c.err || r.NoPassword != c.counted {
			t.Errorf("%s: %+v %v", c.name, r, err)
		}
	}
}

// A jump counts a substack as one module, as Linux-PAM does, however many
// lines it has; one past the end of the stack fails it, and one past the end
// of a substack is not judged.
func TestPamJumpCountsASubstackAsOneModule(t *testing.T) {
	skip := "auth [success=1 default=ignore] pam_succeed_if.so user ingroup wheel\n"
	for _, c := range []struct {
		name    string
		files   map[string]string
		counted bool
		err     error
	}{
		// A real libpam 1.7.2 false clear: the jump passes the whole substack.
		{"over a substack", map[string]string{"sudo": skip + "auth substack inner\nauth required pam_permit.so\n", "inner": "auth requisite pam_deny.so\nauth required pam_unix.so\n"}, true, nil},
		{"over a nested substack", map[string]string{"sudo": skip + "auth substack a\nauth required pam_permit.so\n", "a": "auth substack b\nauth required pam_unix.so\n", "b": "auth requisite pam_deny.so\nauth required pam_unix.so\n"}, true, nil},
		{"over a nested one inside a substack", map[string]string{"sudo": "auth required pam_permit.so\nauth substack a\n", "a": skip + "auth substack b\nauth required pam_unix.so\n", "b": "auth requisite pam_deny.so\nauth required pam_unix.so\n"}, false, nil},
		{"two over a substack and a line", map[string]string{"sudo": "auth [success=2 default=ignore] pam_succeed_if.so user ingroup wheel\nauth substack inner\nauth required pam_unix.so\nauth required pam_permit.so\n", "inner": "auth required pam_unix.so\nauth required pam_unix.so\n"}, true, nil},
		{"past the end of the stack fails it", map[string]string{"sudo": "auth required pam_permit.so\nauth [success=2 default=bad] pam_succeed_if.so user ingroup wheel\nauth required pam_permit.so\n"}, false, nil},
		{"to the end of the stack", map[string]string{"sudo": "auth required pam_permit.so\nauth [success=1 default=ignore] pam_succeed_if.so user ingroup wheel\nauth required pam_unix.so\n"}, true, nil},
		{"past the end of a substack", map[string]string{"sudo": "auth required pam_permit.so\nauth substack inner\nauth required pam_unix.so\n", "inner": "auth [success=2 default=ignore] pam_permit.so\nauth required pam_permit.so\n"}, false, errPamJump},
		// PAM_IGNORE under ok or done is not judged.
		{"ignore=ok", map[string]string{"sudo": "auth [success=bad default=bad ignore=ok] pam_succeed_if.so user = x\nauth required pam_permit.so\n"}, false, errPamIgnore},
		{"ignore=done", map[string]string{"sudo": "auth [success=bad default=bad ignore=done] pam_succeed_if.so user = x\nauth required pam_unix.so\n"}, false, errPamIgnore},
		{"default=ok", map[string]string{"sudo": "auth [success=bad default=ok] pam_succeed_if.so user = x\nauth required pam_permit.so\n"}, false, errPamIgnore},
		{"an unreached ignore=ok is not walked", map[string]string{"sudo": "auth requisite pam_deny.so\nauth [success=bad default=bad ignore=ok] pam_succeed_if.so user = x\n"}, false, nil},
	} {
		r, err := WalkStack(pamFiles(c.files), "sudo", false, true)
		if !errors.Is(err, c.err) || (c.err == nil && r.NoPassword != c.counted) {
			t.Errorf("%s: counted %v err %v, want %v / %v", c.name, r.NoPassword, err, c.counted, c.err)
		}
	}
}

// Two default= in one bracket: the first wins.
func TestPamFirstDefaultWins(t *testing.T) {
	s, f, ign, err := parseControl("[success=ok default=die default=ignore]")
	if err != nil || s.kind != actOK || len(f) != 1 || f[0].kind != actDie || ign.kind != actDie {
		t.Errorf("%+v %+v %+v %v", s, f, ign, err)
	}
}

// A module that can't be loaded returns MODULE_UNKNOWN, so the line's
// failure actions apply, and a leading "-" only silences the log
// (AGENT-LINUX-RUNTIME §11.1).
func TestMissingModuleTakesTheFailurePath(t *testing.T) {
	files := map[string]string{"sudo": "-auth [success=ignore default=1] pam_permit.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"}
	r, err := WalkStack(pamFiles(files), "sudo", false, true)
	if err != nil || !r.NoPassword {
		t.Errorf("a missing -auth module skips the deny: %+v %v", r, err)
	}
	files = map[string]string{"sudo": "auth [success=ignore default=1] pam_rootok.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n"}
	r, err = WalkStack(pamFiles(files), "sudo", true, true)
	if err != nil || !r.NoPassword {
		t.Errorf("a missing pam_rootok too: %+v %v", r, err)
	}
}

func TestJumpsAreOneTo999(t *testing.T) {
	for _, j := range []string{"0", "1000", "-1", "01x", "", "2147483648"} {
		files := map[string]string{"sudo": "auth [success=" + j + " default=ignore] pam_permit.so\nauth required pam_deny.so\n"}
		if _, err := WalkStack(pamFiles(files), "sudo", false, true); err == nil {
			t.Errorf("jump %q was accepted", j)
		}
	}
	files := map[string]string{"sudo": "auth [success=999 default=ignore] pam_permit.so\nauth required pam_deny.so\n"}
	if _, err := WalkStack(pamFiles(files), "sudo", false, true); errors.Is(err, errPam) {
		t.Errorf("jump 999 refused: %v", err)
	}
}

func TestAtIncludeOnlyWhereLibpamKnowsIt(t *testing.T) {
	files := map[string]string{"sudo": "@include common-auth\n", "common-auth": debianCommonAuth}
	if _, err := WalkStack(pamFiles(files), "sudo", false, false); !errors.Is(err, errPamAtInclude) {
		t.Errorf("@include judged where libpam may not know it: %v", err)
	}
	if _, err := WalkStack(pamFiles(files), "sudo", false, true); err != nil {
		t.Errorf("Debian: %v", err)
	}
	for text, want := range map[string]bool{
		"ID=debian\n": true, "ID=ubuntu\n": true, "ID=ubuntu\nID_LIKE=debian\n": true, "ID=\"linuxmint\"\nID_LIKE=\"ubuntu debian\"\n": false, "ID=\"debian\"\n": true,
		"ID=fedora\n": false, "ID=debian\nID=fedora\n": false, "ID=fedora\nID=debian\n": true, "ID=arch\n": false, "": false, "ID=debianish\n": false, "NAME=debian\n": false,
	} {
		if got := DebianLibpam(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestModuleNameNeedsSo(t *testing.T) {
	r, err := WalkStack(pamFiles(map[string]string{"sudo": "auth required pam_unix\n"}), "sudo", false, true)
	if err == nil || r.Unknown == "" {
		t.Errorf("a name without .so was judged: %+v %v", r, err)
	}
}

// Text that libpam might read differently is not judged, whichever way
// (AGENT-LINUX-RUNTIME §11.1): the filter covers every byte of every file,
// comments included. Each case is the smallest file that breaks one rule,
// otherwise a stack that judges clear, so only the rule refuses it.
func TestPlainTextOnly(t *testing.T) {
	const tail = "auth required pam_unix.so\n"
	long := func(n int) string { return "#" + strings.Repeat("a", n-1) + "\n" }
	for name, text := range map[string]string{
		"comment ending in a backslash":   "#auth sufficient pam_permit.so \\\n" + tail,
		"backslash in a comment":          "# a\\b\n" + tail,
		"backslash and a blank":           "auth optional pam_env.so \\ \n" + tail,
		"backslash at the very end":       tail + "# \\",
		"continuation at the end":         "auth optional pam_env.so \\\n",
		"carriage return":                 "# a\rb\n" + tail,
		"form feed":                       "\f# a\n" + tail,
		"vertical tab":                    "# a\vb\n" + tail,
		"DEL":                             "# a\x7fb\n" + tail,
		"NUL":                             "# a\x00b\n" + tail,
		"no-break space":                  "# a\u00a0b\n" + tail,
		"next line U+0085":                "# a\u0085b\n" + tail,
		"em space U+2003":                 "# a\u2003b\n" + tail,
		"a high byte":                     "# a\xffb\n" + tail,
		"blank line after a continuation": "auth optional pam_env.so \\\n\n" + tail,
		"comment after a continuation":    "auth optional pam_env.so \\\n# c\n" + tail,
		"line of 1000 bytes":              long(1000) + tail,
	} {
		if plainText(text) {
			t.Errorf("%s: passed the filter", name)
		}
		if _, err := ParsePam(text); !errors.Is(err, errPam) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := WalkStack(pamFiles(map[string]string{"sudo": text}), "sudo", false, true); err == nil {
			t.Errorf("%s: judged", name)
		}
	}
	// A line of 999 bytes, comments, tabs and a mid-line # are judged.
	for name, text := range map[string]string{
		"line of 999 bytes": long(999) + tail,
		"comments and tabs": "# c\n  # indented\nauth\trequired\tpam_unix.so\n",
	} {
		if _, err := WalkStack(pamFiles(map[string]string{"sudo": text}), "sudo", false, true); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The filter applies to an included file as well.
	files := map[string]string{"sudo": "@include common\n", "common": "auth required pam_unix.so \\\n"}
	if _, err := WalkStack(pamFiles(files), "sudo", false, true); err == nil {
		t.Error("a continuation at the end of an included file was judged")
	}
}

// Brackets in a module's name or arguments are read differently by libpam
// (it strips them at a word's start and splits inside a bracketed word).
func TestBracketsInArgumentsAreNotJudged(t *testing.T) {
	for name, text := range map[string]string{
		"pam_unix":           "auth required pam_unix.so [nullok]\n",
		"pam_u2f":            "auth sufficient pam_u2f.so authfile=[x] cue\n",
		"closing bracket":    "auth required pam_unix.so nullok]\n",
		"in the module name": "auth required pam_[x].so\n",
		"any module":         "auth required pam_env.so a=[b c]\n",
		"include line":       "auth include [x]\n",
	} {
		if _, err := ParsePam(text); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// The control field's own brackets stay.
	if _, err := ParsePam("auth [success=1 default=ignore] pam_unix.so nullok\n"); err != nil {
		t.Error(err)
	}
}

// Debian's patch takes a whole first word @include, and opens a relative
// name only as /etc/pam.d/<name>.
func TestAtIncludeForms(t *testing.T) {
	for _, text := range []string{"@includefoo\n", "@includefoo common-auth\n", "@include\n", "@includecommon-auth\nauth required pam_deny.so\n"} {
		files := map[string]string{"sudo": text, "foo": "auth required pam_deny.so\n", "common-auth": debianCommonAuth}
		if _, err := WalkStack(pamFiles(files), "sudo", false, true); err == nil {
			t.Errorf("%q: judged", text)
		}
	}
	// Two names after @include: the count alone refuses it.
	if _, err := ParsePam("@include a b\n"); !errors.Is(err, errPam) {
		t.Errorf("@include a b: %v", err)
	}
	if _, err := WalkStack(pamFiles(map[string]string{"sudo": "@INCLUDE common-auth\n", "common-auth": debianCommonAuth}), "sudo", false, true); err != nil {
		t.Errorf("any case: %v", err)
	}
	// On Debian's libpam every include is looked up in /etc/pam.d only, the
	// service itself in the three folders.
	var etc []bool
	f := func(name string, etcOnly bool) (string, bool, error) {
		etc = append(etc, etcOnly)
		if name == "sudo" {
			return "@include common-auth\nauth include other-file\n", true, nil
		}
		return "auth required pam_deny.so\n", true, nil
	}
	if _, err := WalkStack(f, "sudo", false, true); err != nil {
		t.Fatal(err)
	}
	if len(etc) != 3 || etc[0] || !etc[1] || !etc[2] {
		t.Errorf("lookups etc-only: %v", etc)
	}
}

func TestModulePathMustBeClean(t *testing.T) {
	for _, p := range []string{"/usr/lib/security/../../../tmp/pam_x.so", "/lib/security//pam_unix.so", "/lib/security/./pam_unix.so"} {
		r, err := WalkStack(pamFiles(map[string]string{"sudo": "auth required " + p + "\n"}), "sudo", false, true)
		if err == nil || r.Unknown == "" {
			t.Errorf("%s: %+v %v", p, r, err)
		}
	}
}

func TestNullokForms(t *testing.T) {
	for _, a := range []string{"nullok", "nullok_secure", "nullresetok", "nullok=1"} {
		r, err := WalkStack(pamFiles(map[string]string{"sudo": "auth required pam_unix.so " + a + "\n"}), "sudo", false, true)
		if err != nil || !r.Nullok {
			t.Errorf("%s: %+v %v", a, r, err)
		}
	}
	r, _ := WalkStack(pamFiles(map[string]string{"sudo": "auth required pam_unix.so try_first_pass\n"}), "sudo", false, true)
	if r.Nullok {
		t.Error("nullok without an argument")
	}
}

// libpam ends a line at a `#` and strips an @include name's brackets, so
// it reads `common#strict` as `common` and `[f1]` as `f1`; the walk would
// open the other file. Such a name, and any `#` after a line's start, is
// not judged: with both files present it would be a false clear.
func TestIncludeNamesLibpamReadsOtherwise(t *testing.T) {
	clear := "auth sufficient pam_permit.so\n"
	deny := "auth required pam_deny.so\n"
	for _, c := range []struct{ name, text string }{
		{"include with #", "auth include common#strict\n"},
		{"substack with #", "auth substack common#strict\n"},
		{"include ending in #", "auth include common#\n"},
		{"@include with #", "@include f1#x\n"},
		{"@include with brackets", "@include [f1]\n"},
	} {
		files := map[string]string{
			"sudo": c.text, "common": deny, "common#strict": clear, "common#": clear,
			"f1": deny, "f1#x": clear, "[f1]": clear,
		}
		if _, err := ParsePam(c.text); !errors.Is(err, errPam) {
			t.Errorf("%s: parsed: %v", c.name, err)
		}
		if _, err := WalkStack(pamFiles(files), "sudo", false, true); err == nil {
			t.Errorf("%s: judged", c.name)
		}
	}
	for _, text := range []string{
		"auth required pam_deny.so # x\n",
		"-auth optional pam_deny.so # x\n",
		"@include common-auth # x\n",
		"auth#x required pam_permit.so\n",
		"session#x optional pam_mail.so\n",
		"auth required pam_unix.so try_first_pass#nullok\n",
		"auth include common-auth#\n",
		"@include ..\n",
		"auth include .\n",
		"auth include a/b\n",
	} {
		if _, err := ParsePam(text); !errors.Is(err, errPam) {
			t.Errorf("%q: parsed: %v", text, err)
		}
	}
	// Plain names, and a comment line, are judged as before.
	for _, text := range []string{
		"# a comment\nauth include common-auth\n",
		"  # indented comment\nauth substack system_auth.d-1\n",
		"@include common-auth\n",
	} {
		if _, err := ParsePam(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// A `#` after the type field of an account, session or password line does
// not matter: the walk skips the line.
func TestInlineHashOnLinesTheWalkSkips(t *testing.T) {
	for _, text := range []string{
		"session optional pam_mail.so # [1]\n",
		"account required pam_unix.so # x\n",
		"password required pam_unix.so obscure # x\n",
		"session optional pam_mail.so # [1]\nauth required pam_deny.so\n",
	} {
		lines, err := ParsePam(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
		}
		for _, l := range lines {
			if l.Module != "" && l.Module != "pam_deny" {
				t.Errorf("%q: a skipped line was read: %+v", text, l)
			}
		}
	}
}
