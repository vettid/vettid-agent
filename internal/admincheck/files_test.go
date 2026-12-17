package admincheck

import (
	"reflect"
	"testing"
)

func TestParseDoas(t *testing.T) {
	text := `# the stock file
permit persist keepenv :wheel
permit nopass fxuser as root cmd /usr/bin/id args -u
permit nopass setenv { PATH=/bin FOO } "odd user" \
   as root
deny fxuser
permit nolog 1001
`
	rules, err := ParseDoas(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []DoasRule{
		{Permit: true, Persist: true, Ident: ":wheel"},
		{Permit: true, Nopass: true, Ident: "fxuser"},
		{Permit: true, Nopass: true, Ident: "odd user"},
		{Ident: "fxuser"},
		{Permit: true, Ident: "1001"},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Errorf("%+v", rules)
	}
	s := fxSubject()
	for i, r := range rules {
		wantApplies := []bool{false, true, false, true, true}[i]
		if r.AppliesTo(s) != wantApplies {
			t.Errorf("rule %d applies %v", i, r.AppliesTo(s))
		}
	}
	for _, id := range []string{":fxgrp", ":users", ":1002"} {
		if !(DoasRule{Ident: id}).AppliesTo(s) {
			t.Errorf("%s does not apply", id)
		}
	}
	if (DoasRule{Ident: ":wheel"}).AppliesTo(s) || (DoasRule{Ident: ":1003"}).AppliesTo(s) {
		t.Error("another group applies")
	}
}

func TestParseDoasFailsClosed(t *testing.T) {
	for name, in := range map[string]string{
		"an unknown action": "allow nopass x\n",
		"no identity":       "permit nopass\n",
		"an unknown word":   "permit nopass x surprise\n",
		"as without a user": "permit x as\n",
		"cmd without one":   "permit x cmd\n",
		"an open quote":     "permit \"x\n",
		"setenv w/o brace":  "permit setenv x\n",
		"an unclosed brace": "permit setenv { A x\n",
		"trailing words":    "permit x as root cmd /bin/ls args -l extra { }\n",
	} {
		if r, err := ParseDoas(in); err == nil && name != "trailing words" {
			t.Errorf("%s: accepted %+v", name, r)
		}
	}
	// Everything after "args" is its arguments.
	if _, err := ParseDoas("permit x as root cmd /bin/ls args -l extra\n"); err != nil {
		t.Error(err)
	}
}

func TestJudgeSudoConf(t *testing.T) {
	for _, c := range []struct {
		in    string
		admin []string
		nc    []string
	}{
		{in: "# a comment\n\nPlugin sudoers_policy sudoers.so\nPlugin sudoers_io sudoers.so\nPlugin sudoers_audit sudoers.so\n"},
		{in: "Debug sudo /var/log/sudo_debug all@warn\nSet disable_coredump true\nPath askpass /usr/bin/x\nSet group_source dynamic\n"},
		{in: "Plugin evil_policy evil.so\n", admin: []string{"sudo_plugin"}},
		{in: "Plugin python_policy python_plugin.so\n", admin: []string{"sudo_plugin"}},
		{in: "Plugin group_plugin group_file.so\n", nc: []string{"unknown_entry:group_plugin"}},
		{in: "Plugin sudoers_policy sudoers.so sudoers_file=/tmp/x\n", nc: []string{"unknown_entry:sudoers_policy_args"}},
		{in: "Plugin sudoers_policy /usr/libexec/sudo/sudoers.so\n"},
		{in: "Plugin sudoers_policy /usr/lib/x86_64-linux-gnu/sudo/sudoers.so\n"},
		{in: "Plugin sudoers_policy /opt/evil/sudoers.so\n", admin: []string{"sudo_plugin"}},
		{in: "Plugin sudoers_policy evil.so\n", admin: []string{"sudo_plugin"}},
		{in: "Plugin sudoers_policy /usr/libexec/sudo/../x/sudoers.so\n", admin: []string{"sudo_plugin"}},
		{in: "Path plugin_dir /tmp\n", nc: []string{"unknown_entry:path_plugin_dir"}},
		{in: "Set developer_mode true\n", nc: []string{"unknown_entry:set_developer_mode"}},
		{in: "Plugin x\n", nc: []string{"unparsed:sudo_conf"}},
		{in: "Surprise x\n", nc: []string{"unparsed:sudo_conf"}},
	} {
		col := &Collector{}
		JudgeSudoConf(c.in, col)
		if !reflect.DeepEqual(col.admin, c.admin) || !reflect.DeepEqual(col.notChecked, c.nc) {
			t.Errorf("%q: admin %v nc %v", c.in, col.admin, col.notChecked)
		}
	}
}

func TestParseAccountsAndGroups(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nal:x:1000:1000::/home/al:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/sh\n"
	group := "root:x:0:\nal:x:1000:\nbob:x:1001:\nsudo:x:27:al\ndocker:x:998:bob\nwheelalias:x:998:\nlxd:x:110:\n"
	a, err := ParseAccounts(passwd, group)
	if err != nil {
		t.Fatal(err)
	}
	al, _ := a.SubjectByUID(1000)
	if !reflect.DeepEqual(al.Groups, []string{"al", "sudo"}) {
		t.Errorf("%v", al.Groups)
	}
	refusing := []string{"docker", "lxd", "disk"}
	if g := a.RefusingGroup(al, refusing); g != "" {
		t.Errorf("al: %q", g)
	}
	bob, _ := a.SubjectByUID(1001)
	if g := a.RefusingGroup(bob, refusing); g != "docker" {
		t.Errorf("bob: %q", g)
	}
	// A member by gid whose group has another name only: still refused
	// (the subject holds the gid of a group named docker).
	a2, _ := ParseAccounts(passwd, "root:x:0:\nbob:x:1001:\ndocker:x:998:\nalias:x:998:bob\n")
	bob2, _ := a2.SubjectByUID(1001)
	if g := a2.RefusingGroup(bob2, refusing); g != "docker" {
		t.Errorf("alias: %q", g)
	}
	// Primary group gid 0, whatever its name.
	a3, _ := ParseAccounts("x:x:5:0::/:/bin/sh\n", "wheelroot:x:0:\n")
	x, _ := a3.SubjectByUID(5)
	if g := a3.RefusingGroup(x, refusing); g != "root" {
		t.Errorf("gid 0: %q", g)
	}
	for name, in := range map[string][2]string{
		"NIS user":     {"+::::::\n", group},
		"NIS group":    {passwd, "+:::\n"},
		"short passwd": {"a:x:1:1\n", group},
		"bad uid":      {"a:x:q:1::/:/bin/sh\n", group},
		"short group":  {passwd, "a:x:1\n"},
		"empty member": {passwd, "a:x:1:b,,c\n"},
		"space name":   {" a:x:1:1::/:/bin/sh\n", group},
		"NUL":          {"a:x:1:1::/:/bin/sh\x00\n", group},
	} {
		if _, err := ParseAccounts(in[0], in[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A uid with two entries is not a subject.
	a4, _ := ParseAccounts("a:x:7:7::/:/bin/sh\nb:x:7:7::/:/bin/sh\n", "")
	if _, ok := a4.SubjectByUID(7); ok {
		t.Error("two entries")
	}
}

func TestEmptyPasswords(t *testing.T) {
	passwd := "root:x:0:0:::\nempty:x:1:1:::\nlocked:x:2:2:::\nnoshadow:x:3:3:::\ninpasswd::4:4:::\nstar:x:5:5:::\ndouble:x:6:6:::\nbang:x:8:8:::\n"
	a, err := ParseAccounts(passwd, "")
	if err != nil {
		t.Fatal(err)
	}
	sh, err := ParseShadow("root:$6$x:19000:0:99999:7:::\nempty::19000:0:99999:7:::\nlocked:!:1::::::\nstar:*:1\nbang:!$6$x:1\ndouble:$6$x:1\ndouble::1\n")
	if err != nil {
		t.Fatal(err)
	}
	got := EmptyPasswords(a, sh)
	want := map[string]bool{"empty": true, "noshadow": false, "inpasswd": true, "double": true}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %v", k, got[k])
		}
	}
	if len(got) != 3 {
		t.Errorf("%v", got)
	}
	// With no shadow file the passwd field decides: "x" is not empty.
	got = EmptyPasswords(a, nil)
	if got["empty"] || !got["inpasswd"] {
		t.Errorf("%v", got)
	}
	for _, bad := range []string{"onlyname\n", ":x\n", "a:b\x00\n"} {
		if _, err := ParseShadow(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// pam_unix reads the shadow line only when the passwd field is "x" or
// "##name"; an empty field counts wherever it is read.
func TestEmptyPasswordsAreJudgedAsPamUnixReadsThem(t *testing.T) {
	passwd := "alice::1000:1000:::\nbob:x:1001:1001:::\ncarol:##carol:1002:1002:::\ndave:$6$h:1003:1003:::\nerin:x:1004:1004:::\n"
	a, err := ParseAccounts(passwd, "")
	if err != nil {
		t.Fatal(err)
	}
	sh, err := ParseShadow("alice:$6$h:1\nbob::1\ncarol::1\ndave::1\nerin:$6$h:1\n")
	if err != nil {
		t.Fatal(err)
	}
	got := EmptyPasswords(a, sh)
	want := map[string]bool{"alice": true, "bob": true, "carol": true, "dave": false, "erin": false}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v, want %v", k, got[k], v)
		}
	}
}

func TestName(t *testing.T) {
	for in, want := range map[string]string{
		"pam_unix.so": "pam_unix", "Docker": "docker", "a b": "other", "": "other", "x/y": "other",
		"a:b": "other", "sudo-rs": "sudo-rs",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "other",
	} {
		if got := Name(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestCollectorVerdicts(t *testing.T) {
	c := &Collector{}
	if o := c.Outcome(); o.Result != OutClear || o.Reasons != nil {
		t.Errorf("%+v", o)
	}
	c.NotChecked(NTimeout, "")
	if o := c.Outcome(); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"timeout"}) {
		t.Errorf("%+v", o)
	}
	c.Admin(RGroup, "Docker")
	c.Admin(RGroup, "docker") // the same reason once
	c.Report("group", "adm")
	o := c.Outcome()
	if o.Result != OutAdmin || !reflect.DeepEqual(o.Reasons, []string{"group:docker"}) || !reflect.DeepEqual(o.Reported, []string{"group:adm"}) {
		t.Errorf("%+v", o)
	}
	if !o.MemberAdmin() {
		t.Error("not member admin")
	}
	c2 := &Collector{}
	c2.Admin(RSvcSudo, "")
	if o := c2.Outcome(); o.Result != OutAdmin || o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
}
