package admincheck

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "sudo", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// subject fxuser: in users and fxgrp.
func fxSubject() Subject {
	return Subject{User: User{Name: "fxuser", UID: 1001, GID: 1001}, GIDs: []uint32{1001, 100, 1002}, Groups: []string{"fxuser", "users", "fxgrp"}}
}

func TestParseSudoV(t *testing.T) {
	v := ParseSudoV(fixture(t, "Vroot.txt"))
	if !v.Original || v.TimeoutMinutes != 15 || v.SudoersPath != "/etc/sudoers" {
		t.Errorf("%+v", v)
	}
	for in, other := range map[string]string{
		"sudo-rs 0.2.4\n":       "sudo_rs",
		"Sudo version 1.8.31\n": "old",
		"something else\n":      "unknown",
		"":                      "unknown",
		"Sudo version 2.0.1\nAuthentication timestamp timeout: 5.0 minutes\n": "",
	} {
		got := ParseSudoV(in)
		if got.Other != other || got.Original != (other == "") {
			t.Errorf("%q: %+v", in, got)
		}
	}
	if got := ParseSudoV("Sudo version 1.9.1\nAuthentication timestamp timeout: 5.0 minutes\n"); got.TimeoutMinutes != 5 {
		t.Errorf("%+v", got)
	}
	// A version output that does not give the timeout says -1.
	if got := ParseSudoV(fixture(t, "V.txt")); got.TimeoutMinutes != -1 || !got.Original {
		t.Errorf("%+v", got)
	}
}

func TestParseLLFixtures(t *testing.T) {
	cases := []struct {
		file                         string
		notAllowed                   bool
		defaults, cmdDefaults, rules int
		firstOptions                 []string
	}{
		{"none.ll", true, 0, 0, 0, nil},
		{"nopasswd.ll", false, 4, 0, 1, []string{"!authenticate"}},
		{"group.ll", false, 4, 0, 1, nil},
		{"defaults.ll", false, 8, 2, 1, []string{"setenv", "noexec"}},
		{"opts.ll", false, 4, 1, 2, nil},
		{"stock_alice.ll", false, 4, 0, 1, []string{"!authenticate"}},
	}
	for _, c := range cases {
		ll, err := ParseLL(strings.TrimSuffix(strings.TrimSuffix(fixture(t, c.file), "\n"), "exit=0"))
		if err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		if ll.NotAllowed != c.notAllowed || len(ll.Defaults) != c.defaults || len(ll.CmdDefaults) != c.cmdDefaults || len(ll.Rules) != c.rules {
			t.Errorf("%s: %v %d %d %d (%+v)", c.file, ll.NotAllowed, len(ll.Defaults), len(ll.CmdDefaults), len(ll.Rules), ll)
		}
		if c.firstOptions != nil {
			var got []string
			for _, e := range ll.Rules[0].Options {
				n := e.Name
				if e.Neg {
					n = "!" + n
				}
				got = append(got, n)
			}
			if !reflect.DeepEqual(got, c.firstOptions) {
				t.Errorf("%s: options %v, want %v", c.file, got, c.firstOptions)
			}
		}
	}
}

func TestParseLLRefusesWhatItCannotClassify(t *testing.T) {
	good := "User u may run the following commands on h:\n\nSudoers entry: /etc/sudoers\n    RunAsUsers: ALL\n    Commands:\n\tALL\n"
	if _, err := ParseLL(good); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string]string{
		"a stray line":        "hello\n",
		"an unknown field":    strings.Replace(good, "RunAsUsers: ALL", "Surprise: ALL", 1),
		"no commands":         strings.Replace(good, "    Commands:\n\tALL\n", "", 1),
		"a bad Defaults name": "Matching Defaults entries for u on h:\n    Env Reset\n",
		"an odd runas block":  "Runas and Command-specific defaults for u:\n    nothing here\n",
		"allowed and not":     "User u is not allowed to run sudo on h.\n" + good,
		"a bad operator":      "Matching Defaults entries for u on h:\n    a*b\n",
	} {
		if _, err := ParseLL(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A value with a comma inside quotes and an escaped colon stay one entry.
func TestParseLLEntries(t *testing.T) {
	ll, err := ParseLL("Matching Defaults entries for u on h:\n    env_keep+=\"A, B\", secure_path=/usr/bin\\:/bin,\n    !authenticate, timestamp_timeout=-1\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []entry{
		{Name: "env_keep", Op: "+=", Value: "A, B"},
		{Name: "secure_path", Op: "=", Value: "/usr/bin:/bin"},
		{Neg: true, Name: "authenticate"},
		{Name: "timestamp_timeout", Op: "=", Value: "-1"},
	}
	if !reflect.DeepEqual(ll.Defaults, want) {
		t.Errorf("%+v", ll.Defaults)
	}
}

type findings struct{ admin, nc, rep []string }

func judgeLL(t *testing.T, ll *LL, f Facts) (findings, *sudoJudge) {
	t.Helper()
	c := &Collector{}
	j := &sudoJudge{f: f, c: c}
	j.ll(ll)
	return findings{c.admin, c.notChecked, c.reported}, j
}

func facts() Facts {
	return Facts{Subject: fxSubject(), DefaultTimeout: 15, DirChangeable: func(d string) (bool, error) { return d == "/tmp/ts", nil }}
}

func TestJudgeLLFixtures(t *testing.T) {
	for _, c := range []struct {
		file  string
		admin []string
	}{
		{"none.ll", nil},
		{"group.ll", nil},
		{"nopasswd.ll", []string{"sudo_nopasswd"}},
		{"stock_alice.ll", []string{"sudo_nopasswd"}},
		{"opts.ll", []string{"sudo_nopasswd"}}, // a command's own Defaults !authenticate, and the rule's tag
		{"defaults.ll", []string{"sudo_exempt_group", "sudo_nopasswd", "sudo_timeout"}},
	} {
		ll, err := ParseLL(strings.TrimSuffix(fixture(t, c.file), "exit=0\n"))
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		got, _ := judgeLL(t, ll, facts())
		a := &Collector{}
		a.admin = got.admin
		if !reflect.DeepEqual(sorted(got.admin), c.admin) {
			t.Errorf("%s: admin %v, want %v", c.file, got.admin, c.admin)
		}
		if len(got.nc) != 0 {
			t.Errorf("%s: not checked %v", c.file, got.nc)
		}
	}
}

func TestJudgeEntries(t *testing.T) {
	for _, c := range []struct {
		in    string
		admin string
		nc    string
		rep   string
	}{
		{in: "env_reset"},
		{in: "mail_badpass"},
		{in: "secure_path=/usr/bin"},
		{in: "use_pty"},
		{in: "!lecture"},
		{in: "!visiblepw"},
		{in: "visiblepw", nc: "unknown_entry:visiblepw"},
		{in: "always_set_home"},
		{in: "match_group_by_gid"},
		{in: "log_output"},
		{in: "syslog=authpriv"},
		{in: "authenticate"},
		{in: "!authenticate", admin: "sudo_nopasswd"},
		{in: "rootpw"},
		{in: "targetpw"},
		{in: "runaspw"},
		{in: "exempt_group=fxgrp", admin: "sudo_exempt_group"},
		{in: "exempt_group=admins"},
		{in: "exempt_group=\"admins fxgrp\"", admin: "sudo_exempt_group"},
		{in: "exempt_group=#1002", admin: "sudo_exempt_group"},
		{in: "timestamp_timeout=-1", admin: "sudo_timeout"},
		{in: "timestamp_timeout=1441", admin: "sudo_timeout"},
		{in: "timestamp_timeout=2880", admin: "sudo_timeout"},
		{in: "timestamp_timeout=1440", rep: "timestamp_timeout_long"},
		{in: "timestamp_timeout=60", rep: "timestamp_timeout_long"},
		{in: "timestamp_timeout=15"},
		{in: "timestamp_timeout=0"},
		{in: "timestamp_timeout=abc", nc: "unknown_entry:timestamp_timeout"},
		{in: "timestamp_timeout=NaN", nc: "unknown_entry:timestamp_timeout"},
		{in: "timestamp_type=global", rep: "timestamp_type_global"},
		{in: "timestamp_type=ppid", rep: "timestamp_type_global"},
		{in: "timestamp_type=tty"},
		{in: "timestamp_type=weird", nc: "unknown_entry:timestamp_type"},
		{in: "!tty_tickets", rep: "no_tty_tickets"},
		{in: "tty_tickets"},
		{in: "timestampdir=/tmp/ts", admin: "sudo_timestamp:dir"},
		{in: "timestampdir=/var/lib/ts"},
		{in: "timestampowner=fxuser", admin: "sudo_timestamp:owner"},
		{in: "timestampowner=#1001", admin: "sudo_timestamp:owner"},
		{in: "timestampowner=root"},
		{in: "fakeentry", nc: "unknown_entry:fakeentry"},
		{in: "pam_service=sudo-x", nc: "unknown_entry:pam_service"},
		{in: "pam_login_service=x", nc: "unknown_entry:pam_login_service"},
		{in: "pam_askpass_service=x", nc: "unknown_entry:pam_askpass_service"},
	} {
		e, err := parseEntry(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		col := &Collector{}
		j := &sudoJudge{f: facts(), c: col}
		j.entry(e)
		wantA, wantN, wantR := []string{}, []string{}, []string{}
		if c.admin != "" {
			wantA = []string{c.admin}
		}
		if c.nc != "" {
			wantN = []string{c.nc}
		}
		if c.rep != "" {
			wantR = []string{c.rep}
		}
		if got := append([]string{}, col.admin...); !reflect.DeepEqual(got, wantA) {
			t.Errorf("%s: admin %v, want %v", c.in, got, wantA)
		}
		if got := append([]string{}, col.notChecked...); !reflect.DeepEqual(got, wantN) {
			t.Errorf("%s: not checked %v, want %v", c.in, got, wantN)
		}
		if got := append([]string{}, col.reported...); !reflect.DeepEqual(got, wantR) {
			t.Errorf("%s: reported %v, want %v", c.in, got, wantR)
		}
	}
}

func TestJudgeFlagsForOtherPasswords(t *testing.T) {
	col := &Collector{}
	j := &sudoJudge{f: facts(), c: col}
	for _, s := range []string{"rootpw", "!targetpw", "runaspw", "runas_default=bob"} {
		e, _ := parseEntry(s)
		j.entry(e)
	}
	if !j.rootpw || j.targetpw || !j.runaspw || j.runasDefault != "bob" {
		t.Errorf("%+v", j)
	}
}

func TestParseRulesJSON(t *testing.T) {
	for _, c := range []struct {
		file  string
		admin []string
		holds bool // a rule applies to fxuser
	}{
		{"nopasswd.json", []string{"sudo_nopasswd"}, true},
		{"defaults.json", []string{"sudo_exempt_group", "sudo_nopasswd", "sudo_timeout"}, true},
		{"alias.json", []string{"sudo_nopasswd"}, true},
	} {
		r, err := ParseRulesJSON([]byte(fixture(t, c.file)))
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		col := &Collector{}
		j := &sudoJudge{f: facts(), c: col}
		if err := r.judgeInto(j); err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if !reflect.DeepEqual(sorted(col.admin), c.admin) || len(col.notChecked) != 0 {
			t.Errorf("%s: admin %v nc %v, want %v", c.file, col.admin, col.notChecked, c.admin)
		}
		if h, err := r.Holds(fxSubject()); err != nil || h != c.holds {
			t.Errorf("%s: holds %v %v", c.file, h, err)
		}
	}
}

// The rule for another host counts (§11.1): nopasswd.json's group rule
// names "otherhost", and its NOPASSWD tag is judged whatever the host.
func TestRulesOfOtherHostsCount(t *testing.T) {
	doc := `{"User_Specs":[{"User_List":[{"usergroup":"fxgrp"}],"Host_List":[{"hostname":"otherhost"}],
	"Cmnd_Specs":[{"Options":[{"authenticate":false}],"Commands":[{"command":"ALL"}]}]}]}`
	r, err := ParseRulesJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	col := &Collector{}
	if err := r.judgeInto(&sudoJudge{f: facts(), c: col}); err != nil || !reflect.DeepEqual(col.admin, []string{"sudo_nopasswd"}) {
		t.Errorf("%v %v", col.admin, err)
	}
	// Not the member's group: nothing.
	col = &Collector{}
	other := Subject{User: User{Name: "bob", UID: 1005}, GIDs: []uint32{1005}, Groups: []string{"bob"}}
	if err := r.judgeInto(&sudoJudge{f: Facts{Subject: other}, c: col}); err != nil || len(col.admin) != 0 {
		t.Errorf("%v %v", col.admin, err)
	}
}

func TestRulesMatching(t *testing.T) {
	s := fxSubject()
	rule := func(users string) string {
		return `{"User_Specs":[{"User_List":[` + users + `],"Host_List":[{"hostname":"ALL"}],"Cmnd_Specs":[{"Options":[{"authenticate":false}]}]}]}`
	}
	for _, c := range []struct {
		name  string
		users string
		want  bool
	}{
		{"by name", `{"username":"fxuser"}`, true},
		{"another name", `{"username":"bob"}`, false},
		{"a name in other case", `{"username":"FXUSER"}`, true},
		{"a group in other case", `{"usergroup":"USERS"}`, true},
		{"a negation in other case excludes nobody", `{"username":"ALL"},{"username":"FXUSER","negated":true}`, true},
		{"a group negation in other case excludes nobody", `{"username":"ALL"},{"usergroup":"USERS","negated":true}`, true},
		{"a negation in the same case excludes", `{"username":"ALL"},{"usergroup":"users","negated":true}`, false},
		{"ALL", `{"username":"ALL"}`, true},
		{"ALL but the member", `{"username":"ALL"},{"username":"fxuser","negated":true}`, false},
		{"the member after a negation", `{"username":"fxuser","negated":true},{"username":"fxuser"}`, true},
		{"a group", `{"usergroup":"users"}`, true},
		{"another group", `{"usergroup":"wheel"}`, false},
		{"a uid", `{"userid":1001}`, true},
		{"another uid", `{"userid":1002}`, false},
		{"a gid", `{"usergid":1002}`, true},
		{"a netgroup counts", `{"netgroup":"anyone"}`, true},
		{"a non-Unix group counts", `{"nonunixgroup":"x"}`, true},
		{"a negated netgroup excludes nobody", `{"username":"ALL"},{"netgroup":"anyone","negated":true}`, true},
		{"a negated non-Unix group excludes nobody", `{"username":"ALL"},{"nonunixgroup":"x","negated":true}`, true},
		{"a negation alone selects nobody", `{"netgroup":"anyone","negated":true}`, false},
	} {
		r, err := ParseRulesJSON([]byte(rule(c.users)))
		if err != nil {
			t.Fatal(err)
		}
		col := &Collector{}
		if err := r.judgeInto(&sudoJudge{f: Facts{Subject: s}, c: col}); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := len(col.admin) > 0; got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRulesJSONFailsClosed(t *testing.T) {
	for name, in := range map[string]string{
		"empty":            "",
		"whitespace":       "  \n",
		"not json":         "User_Specs",
		"trailing":         `{} {}`,
		"an unknown item":  `{"User_Specs":[{"User_List":[{"surprise":"x"}]}]}`,
		"two keys":         `{"User_Specs":[{"User_List":[{"username":"a","usergroup":"b"}]}]}`,
		"a bad option":     `{"User_Specs":[{"User_List":[{"username":"ALL"}],"Cmnd_Specs":[{"Options":[{"a":true,"b":true}]}]}]}`,
		"a bad operation":  `{"Defaults":[{"Options":[{"operation":"explode","env_keep":["A"]}]}]}`,
		"an object option": `{"Defaults":[{"Options":[{"x":{"y":1}}]}]}`,
	} {
		r, err := ParseRulesJSON([]byte(in))
		if err == nil {
			err = r.judgeInto(&sudoJudge{f: facts(), c: &Collector{}})
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An unknown Defaults entry in the JSON is "could not check".
	r, _ := ParseRulesJSON([]byte(`{"Defaults":[{"Options":[{"fakeentry":true}]}]}`))
	col := &Collector{}
	_ = r.judgeInto(&sudoJudge{f: facts(), c: col})
	if !reflect.DeepEqual(col.notChecked, []string{"unknown_entry:fakeentry"}) {
		t.Errorf("%v", col.notChecked)
	}
}

// A Defaults entry counts whatever it is bound to: the JSON shows a user
// binding (Defaults:name) and a run-as binding (Defaults>name) alike, and a
// run-as binding applies to the member whoever it names.
func TestDefaultsBindings(t *testing.T) {
	doc := func(binding string) string {
		return `{"Defaults":[{"Binding":[` + binding + `],"Options":[{"authenticate":false}]}]}`
	}
	for _, c := range []struct {
		binding string
		want    bool
	}{
		{`{"username":"fxuser"}`, true},
		{`{"username":"bob"}`, true},
		{`{"usergroup":"fxgrp"}`, true},
		{`{"hostname":"otherhost"}`, true},
		{`{"command":"/bin/ls"}`, true},
		{`{"username":"root"}`, true},
	} {
		r, err := ParseRulesJSON([]byte(doc(c.binding)))
		if err != nil {
			t.Fatal(err)
		}
		col := &Collector{}
		if err := r.judgeInto(&sudoJudge{f: facts(), c: col}); err != nil {
			t.Fatal(err)
		}
		if got := len(col.admin) > 0; got != c.want {
			t.Errorf("%s: %v", c.binding, got)
		}
	}
}

// §11.2's list of harmless entries grows only by a revision of the note:
// entries it does not list are not checked.
func TestEntriesOutsideTheListAreNotChecked(t *testing.T) {
	for _, n := range []string{"lecture_file", "lecture_status_dir", "env_check"} {
		col := &Collector{}
		(&sudoJudge{f: facts(), c: col}).entry(entry{Name: n, Op: "=", Value: "x"})
		if !reflect.DeepEqual(col.notChecked, []string{"unknown_entry:" + n}) {
			t.Errorf("%s: %v", n, col.notChecked)
		}
	}
}

// The service accounts' check (Holds) treats an unresolved negated group as
// excluding nobody too.
func TestHoldsNegatedUnresolvedGroupsExcludeNobody(t *testing.T) {
	s := Subject{User: User{Name: "svc", UID: 2000}}
	for _, users := range []string{`{"username":"ALL"},{"netgroup":"x","negated":true}`, `{"username":"ALL"},{"nonunixgroup":"x","negated":true}`} {
		r, err := ParseRulesJSON([]byte(`{"User_Specs":[{"User_List":[` + users + `],"Cmnd_Specs":[{"Options":[]}]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := r.Holds(s); err != nil || !ok {
			t.Errorf("%s: %v %v", users, ok, err)
		}
	}
}
