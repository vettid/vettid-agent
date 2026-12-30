package admincheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeFile struct {
	data  string
	chain []FileInfo
}

type fakeSys struct {
	files   map[string]fakeFile
	dirs    map[string][]string
	dirCh   map[string][]FileInfo
	stats   map[string]FileInfo
	setuid  map[string][]string // by program name
	rootBad map[string]bool
	exec    func(program string, args []string) (ExecResult, error)
	probes  func(t ProbeTarget) ProbeResult
	chain   func(p string) ([]FileInfo, error)
	read    map[string]error // a path that can't be read
	calls   []string
}

var rootChain = []FileInfo{{UID: 0, GID: 0, Mode: 0o755}, {UID: 0, GID: 0, Mode: 0o644}}

func (f *fakeSys) Input(p string, max int) ([]byte, []FileInfo, error) {
	if err := f.read[p]; err != nil {
		return nil, nil, err
	}
	ff, ok := f.files[p]
	if !ok {
		return nil, nil, fs.ErrNotExist
	}
	ch := ff.chain
	if ch == nil {
		ch = rootChain
	}
	return []byte(ff.data), ch, nil
}

func (f *fakeSys) InputDir(p string) ([]string, []FileInfo, error) {
	if err := f.read[p]; err != nil {
		return nil, nil, err
	}
	d, ok := f.dirs[p]
	if !ok {
		return nil, nil, fs.ErrNotExist
	}
	ch := f.dirCh[p]
	if ch == nil {
		ch = rootChain
	}
	return d, ch, nil
}

func (f *fakeSys) Chain(p string) ([]FileInfo, error) {
	if f.chain != nil {
		return f.chain(p)
	}
	return rootChain, nil
}

func (f *fakeSys) Stat(p string) (FileInfo, error) {
	if st, ok := f.stats[p]; ok {
		return st, nil
	}
	return FileInfo{}, fs.ErrNotExist
}

func (f *fakeSys) FindSetuid(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		out = append(out, f.setuid[n]...)
	}
	return out, nil
}

func (f *fakeSys) CheckRoot(p string) error {
	if f.rootBad[p] {
		return errors.New("not root's")
	}
	return nil
}

func (f *fakeSys) Exec(ctx context.Context, program string, args []string) (ExecResult, error) {
	f.calls = append(f.calls, program+" "+strings.Join(args, " "))
	return f.exec(program, args)
}

func (f *fakeSys) Probe(ctx context.Context, who Subject, targets []ProbeTarget) []ProbeResult {
	var out []ProbeResult
	for _, t := range targets {
		if f.probes != nil {
			out = append(out, f.probes(t))
		} else {
			out = append(out, ProbeResult{Target: t, Status: ProbeNo})
		}
	}
	return out
}

const (
	fxPasswd = "root:x:0:0:root:/root:/bin/bash\nfxuser:x:1001:1001::/home/fxuser:/bin/bash\nconn:x:2001:2001:::\nrun1:x:2002:2002:::\nrun2:x:2003:2003:::\nother:x:1003:1003:::\n"
	fxGroup  = "root:x:0:\nusers:x:100:fxuser\nfxuser:x:1001:\nfxgrp:x:1002:fxuser\nsudo:x:27:\ndocker:x:998:\nconn:x:2001:\nrun1:x:2002:\nrun2:x:2003:\nother:x:1003:\n"
)

func okExec(t *testing.T) func(string, []string) (ExecResult, error) {
	return func(program string, args []string) (ExecResult, error) {
		switch {
		case strings.HasSuffix(program, "cvtsudoers"):
			return ExecResult{Stdout: fixture(t, "stock.json")}, nil
		case len(args) == 1 && args[0] == "-V":
			return ExecResult{Stdout: fixture(t, "Vroot.txt")}, nil
		case len(args) == 3 && args[0] == "-ll":
			return ExecResult{Stdout: "User " + args[2] + " is not allowed to run sudo on testhost.\n"}, nil
		}
		return ExecResult{}, errors.New("unexpected call: " + program)
	}
}

func baseSys(t *testing.T) *fakeSys {
	return &fakeSys{
		files: map[string]fakeFile{
			"/etc/passwd":     {data: strings.Replace(fxPasswd, "other:x:1002:1002:::\n", "other:x:1003:1003:::\n", 1)},
			"/etc/group":      {data: strings.Replace(fxGroup, "other:x:1002x:\n", "other:x:1003:\n", 1)},
			"/etc/shadow":     {data: "root:!:1:::::\nfxuser:$6$x:1:::::\nconn:!:1\nrun1:!:1\nrun2:!:1\nother:!:1\n"},
			"/etc/sudoers":    {data: "Defaults env_reset\n@includedir /etc/sudoers.d\n"},
			"/etc/os-release": {data: "ID=ubuntu\nID_LIKE=debian\n"},
			"/etc/pam.d/sudo": {data: debianSudo}, "/etc/pam.d/su": {data: ubuntuSu},
			"/etc/pam.d/common-auth": {data: debianCommonAuth}, "/etc/pam.d/common-account": {data: "account required pam_permit.so\n"},
			"/etc/pam.d/common-session-noninteractive": {data: "session required pam_permit.so\n"},
			"/etc/pam.d/other":                         {data: other},
		},
		dirs:   map[string][]string{"/etc/sudoers.d": {"README", "90-x"}},
		setuid: map[string][]string{"sudo": {"/usr/bin/sudo"}},
		exec:   okExec(t),
	}
}

func baseCfg(s Sys) Config {
	return Config{Sys: s, MemberUID: 1001, Service: []uint32{2001, 2002, 2003}, Refusing: []string{"docker", "lxd", "disk"}, Report: true,
		// The policy checker's part: a clear one, as the tests are about the rest.
		External: func(context.Context) ExternalResult { return ExternalResult{} }}
}

func runCheck(t *testing.T, s *fakeSys, mod func(*Config)) Outcome {
	t.Helper()
	cf := baseCfg(s)
	if mod != nil {
		mod(&cf)
	}
	waitWorkerIdle(t)
	return cf.Run(context.Background())
}

func TestStockMemberIsClear(t *testing.T) {
	s := baseSys(t)
	o := runCheck(t, s, nil)
	if o.Result != OutClear {
		t.Fatalf("%+v", o)
	}
	// What was run, by path, and nothing else.
	want := []string{
		"/usr/bin/sudo -V",
		"/usr/bin/sudo -ll -U fxuser",
		"/usr/bin/cvtsudoers -f json -e /etc/sudoers",
		"/usr/bin/sudo -ll -U conn", "/usr/bin/sudo -ll -U run1", "/usr/bin/sudo -ll -U run2",
	}
	if !reflect.DeepEqual(s.calls, want) {
		t.Errorf("calls %v", s.calls)
	}
}

func adminReasons(o Outcome) []string {
	if o.Result != OutAdmin {
		return nil
	}
	return o.Reasons
}

func TestMemberUIDs(t *testing.T) {
	for uid, want := range map[uint32]string{0: "uid_zero", 65534: "uid_overflow"} {
		o := runCheck(t, baseSys(t), func(c *Config) { c.MemberUID = uid })
		if !reflect.DeepEqual(adminReasons(o), []string{want}) {
			t.Errorf("%d: %+v", uid, o)
		}
	}
}

func TestRefusingGroupsAndReported(t *testing.T) {
	s := baseSys(t)
	s.files["/etc/group"] = fakeFile{data: strings.Replace(fxGroup, "docker:x:998:", "docker:x:998:fxuser", 1)}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"group:docker"}) {
		t.Errorf("%+v", o)
	}
	s = baseSys(t)
	s.files["/etc/group"] = fakeFile{data: fxGroup + "adm:x:4:fxuser\nvideo:x:44:fxuser\ntty:x:5:fxuser\nsystemd-journal:x:990:fxuser\n"}
	o := runCheck(t, s, nil)
	if o.Result != OutClear || !reflect.DeepEqual(o.Reported, []string{"group:adm", "group:systemd-journal", "group:tty", "group:video"}) {
		t.Errorf("%+v", o)
	}
	// The reported settings are left out when not asked for.
	if o := runCheck(t, s, func(c *Config) { c.Report = false }); o.Reported != nil {
		t.Errorf("%+v", o)
	}
}

func TestUsrLocalWritable(t *testing.T) {
	for name, c := range map[string]struct {
		fi   FileInfo
		want bool
	}{
		"staff can write": {FileInfo{UID: 0, GID: 1002, Mode: 0o2775}, true},
		"group not held":  {FileInfo{UID: 0, GID: 50, Mode: 0o2775}, false},
		"group read only": {FileInfo{UID: 0, GID: 1002, Mode: 0o755}, false},
		"other writable":  {FileInfo{UID: 0, GID: 0, Mode: 0o757}, true},
		"member owns it":  {FileInfo{UID: 1001, GID: 0, Mode: 0o755}, true},
		"root only":       {FileInfo{UID: 0, GID: 0, Mode: 0o755}, false},
		"sticky other":    {FileInfo{UID: 0, GID: 0, Mode: 0o1777}, true},
	} {
		s := baseSys(t)
		s.stats = map[string]FileInfo{"/usr/local/bin": c.fi}
		o := runCheck(t, s, nil)
		got := reflect.DeepEqual(adminReasons(o), []string{"usr_local_writable"})
		if got != c.want || (!c.want && o.Result != OutClear) {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

func TestEmptyPasswordRules(t *testing.T) {
	for name, c := range map[string]struct {
		shadow string
		mod    func(*fakeSys)
		admin  []string
		rep    []string
	}{
		"the member's": {shadow: "root:!:1\nfxuser::1\n", admin: []string{"empty_password:member"}},
		"root's":       {shadow: "root::1\nfxuser:$6$x:1\n", admin: []string{"empty_password:root"}},
		"an empty password in no shadow line, from passwd": {shadow: "", mod: func(s *fakeSys) {
			delete(s.files, "/etc/shadow")
			s.files["/etc/passwd"] = fakeFile{data: strings.Replace(fxPasswd, "fxuser:x:", "fxuser::", 1)}
		}, admin: []string{"empty_password:member"}},
		"another account's, with nullok, in sudo": {shadow: "root:!:1\nother::1\nfxuser:$6$:1\n", mod: func(s *fakeSys) {
			s.files["/etc/group"] = fakeFile{data: fxGroup + "wheel:x:10:other\n"}
		}, admin: []string{"empty_password:other"}},
		"another account's, no admin group":     {shadow: "root:!:1\nother::1\n", rep: []string{"empty_password_other"}},
		"another account's, nullok but no rule": {shadow: "root:!:1\nother::1\n", rep: []string{"empty_password_other"}},
		"another uid 0 account, with nullok": {shadow: "root:!:1\ntoor::1\n", mod: func(s *fakeSys) {
			s.files["/etc/passwd"] = fakeFile{data: fxPasswd + "toor:x:0:0:::\n"}
		}, admin: []string{"empty_password:other"}},
		"another uid 0 account with a password": {shadow: "root:!:1\ntoor:$6$x:1\n", mod: func(s *fakeSys) {
			s.files["/etc/passwd"] = fakeFile{data: fxPasswd + "toor:x:0:0:::\n"}
		}, rep: []string{"uid_zero_other"}},
		"another uid 0 account, locked": {shadow: "root:!:1\ntoor:!:1\n", mod: func(s *fakeSys) {
			s.files["/etc/passwd"] = fakeFile{data: fxPasswd + "toor:x:0:0:::\n"}
		}, rep: []string{"uid_zero_other"}},
		"another account's, without nullok": {shadow: "root:!:1\nother::1\n", mod: func(s *fakeSys) {
			s.files["/etc/pam.d/common-auth"] = fakeFile{data: strings.Replace(debianCommonAuth, " nullok", "", 1)}
			s.files["/etc/group"] = fakeFile{data: fxGroup + "wheel:x:10:other\n"}
		}, rep: []string{"empty_password_other"}},
	} {
		s := baseSys(t)
		s.files["/etc/shadow"] = fakeFile{data: c.shadow}
		if c.mod != nil {
			c.mod(s)
		}
		o := runCheck(t, s, nil)
		if c.admin != nil {
			if !reflect.DeepEqual(adminReasons(o), c.admin) {
				t.Errorf("%s: %+v", name, o)
			}
		} else if o.Result != OutClear || !reflect.DeepEqual(o.Reported, c.rep) {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

// An account that holds a sudo rule with an empty password and nullok
// counts, through the rules of every host.
func TestEmptyPasswordOfASudoRuleHolder(t *testing.T) {
	s := baseSys(t)
	s.files["/etc/shadow"] = fakeFile{data: "root:!:1\nother::1\nfxuser:$6$:1\n"}
	json := `{"User_Specs":[{"User_List":[{"username":"other"}],"Host_List":[{"hostname":"ALL"}],"Cmnd_Specs":[{"Options":[]}]}]}`
	base := s.exec
	s.exec = func(p string, a []string) (ExecResult, error) {
		if strings.HasSuffix(p, "cvtsudoers") {
			return ExecResult{Stdout: json}, nil
		}
		return base(p, a)
	}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"empty_password:other"}) {
		t.Errorf("%+v", o)
	}
}

func TestEmptyPasswordWhenSudoAsksForAnotherPassword(t *testing.T) {
	for entry, want := range map[string]string{"targetpw": "empty_password:target", "runaspw": "empty_password:runas"} {
		s := baseSys(t)
		s.files["/etc/shadow"] = fakeFile{data: "root:$6$:1\nother::1\nfxuser:$6$:1\n"}
		if entry == "runaspw" {
			s.files["/etc/shadow"] = fakeFile{data: "root::1\nfxuser:$6$:1\n"}
		}
		base := s.exec
		s.exec = func(p string, a []string) (ExecResult, error) {
			if len(a) == 3 && a[0] == "-ll" && a[2] == "fxuser" {
				return ExecResult{Stdout: "Matching Defaults entries for fxuser on h:\n    " + entry + "\n\nUser fxuser may run the following commands on h:\n\nSudoers entry: /etc/sudoers\n    RunAsUsers: ALL\n    Commands:\n\tALL\n"}, nil
			}
			return base(p, a)
		}
		o := runCheck(t, s, nil)
		if !reflect.DeepEqual(adminReasons(o), []string{want}) && !(entry == "runaspw" && reflect.DeepEqual(adminReasons(o), []string{"empty_password:root"})) {
			t.Errorf("%s: %+v", entry, o)
		}
	}
}

func execWith(t *testing.T, s *fakeSys, ll string, jsonDoc string) {
	base := s.exec
	s.exec = func(p string, a []string) (ExecResult, error) {
		switch {
		case ll != "" && len(a) == 3 && a[0] == "-ll" && a[2] == "fxuser":
			return ExecResult{Stdout: ll}, nil
		case jsonDoc != "" && strings.HasSuffix(p, "cvtsudoers"):
			return ExecResult{Stdout: jsonDoc}, nil
		}
		return base(p, a)
	}
}

func TestSudoRulesFromTheFixtures(t *testing.T) {
	s := baseSys(t)
	execWith(t, s, strings.TrimSuffix(fixture(t, "nopasswd.ll"), "exit=0\n"), fixture(t, "nopasswd.json"))
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"sudo_nopasswd"}) {
		t.Errorf("%+v", o)
	}
	// A password-asking group rule keeps the tools.
	s = baseSys(t)
	execWith(t, s, strings.TrimSuffix(fixture(t, "group.ll"), "exit=0\n"), fixture(t, "group.json"))
	if o := runCheck(t, s, nil); o.Result != OutClear {
		t.Errorf("%+v", o)
	}
	// A rule for another host only, from the sudoers files.
	s = baseSys(t)
	execWith(t, s, "", fixture(t, "nopasswd.json"))
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"sudo_nopasswd"}) {
		t.Errorf("another host: %+v", o)
	}
}

const ownLine = "sudo: unable to resolve host x: Temporary failure in name resolution\n"

// ownNameOn makes sudo's call with the first argument print stderr and exit
// with code (the -V case keeps its output).
func ownNameOn(arg, stderr string, code int) func(*fakeSys) {
	return func(s *fakeSys) {
		b := s.exec
		s.exec = func(p string, a []string) (ExecResult, error) {
			if len(a) > 0 && a[0] == arg {
				r, err := b(p, a)
				r.Stderr, r.Code = stderr, code
				if arg == "-ll" && code == 0 {
					r.Stdout = "User fxuser is not allowed to run sudo on h.\n"
				}
				return r, err
			}
			return b(p, a)
		}
	}
}

func TestSudoFailuresAreNotChecked(t *testing.T) {
	for name, c := range map[string]struct {
		mod  func(*fakeSys)
		want []string
	}{
		"stderr on -ll": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Stderr: "sudo: warning\n", Stdout: "User fxuser is not allowed to run sudo on h.\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudo:stderr"}},
		// sudo's one warning for a name that does not resolve has a code of
		// its own, at the two places sudo prints it (-V and -ll); anything else stays
		"own name on -ll":                     {ownNameOn("-ll", ownLine, 0), []string{"sudo:own_name"}},
		"own name on -ll, no final line feed": {ownNameOn("-ll", "sudo: unable to resolve host x: Temporary failure in name resolution", 0), []string{"sudo:own_name"}},
		"own name and another line on -ll":    {ownNameOn("-ll", ownLine+"sudo: another\n", 0), []string{"sudo:stderr"}},
		"own name twice on -ll":               {ownNameOn("-ll", ownLine+ownLine, 0), []string{"sudo:stderr"}},
		"own name after another line on -ll":  {ownNameOn("-ll", "sudo: another\n"+ownLine, 0), []string{"sudo:stderr"}},
		"text before it on the line on -ll":   {ownNameOn("-ll", "x "+ownLine, 0), []string{"sudo:stderr"}},
		"a near miss on -ll":                  {ownNameOn("-ll", "sudo: unable to resolve host x y: Name\n", 0), []string{"sudo:stderr"}},
		"a near miss without a reason on -ll": {ownNameOn("-ll", "sudo: unable to resolve host x\n", 0), []string{"sudo:stderr"}},
		"a near miss: other program on -ll":   {ownNameOn("-ll", "doas: unable to resolve host x: y\n", 0), []string{"sudo:stderr"}},
		"own name with a failing exit on -ll": {ownNameOn("-ll", ownLine, 1), []string{"sudo:stderr"}},
		"own name on -V":                      {ownNameOn("-V", ownLine, 0), []string{"sudo:own_name"}},
		"own name and another line on -V":     {ownNameOn("-V", ownLine+"x\n", 0), []string{"sudo:v"}},
		"a near miss on -V":                   {ownNameOn("-V", "sudo: unable to resolve host : y\n", 0), []string{"sudo:v"}},
		"own name with a failing exit on -V":  {ownNameOn("-V", ownLine, 1), []string{"sudo:v"}},
		"a name with a tab on -ll":            {ownNameOn("-ll", "sudo: unable to resolve host x\ty: Name\n", 0), []string{"sudo:stderr"}},
		"an empty reason on -ll":              {ownNameOn("-ll", "sudo: unable to resolve host x: \n", 0), []string{"sudo:stderr"}},
		"an empty reason on -V":               {ownNameOn("-V", "sudo: unable to resolve host x: ", 0), []string{"sudo:v"}},
		"two lines of it on -V":               {ownNameOn("-V", ownLine+ownLine, 0), []string{"sudo:v"}},
		"own name on cvtsudoers": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if strings.HasSuffix(p, "cvtsudoers") {
					return ExecResult{Stderr: ownLine}, nil
				}
				return b(p, a)
			}
		}, []string{"sudoers_other_hosts"}}, // cvtsudoers never prints it (the plugin does); it is any stderr
		"own name and more on cvtsudoers": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if strings.HasSuffix(p, "cvtsudoers") {
					return ExecResult{Stderr: ownLine + "x\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudoers_other_hosts"}},
		"a failing exit": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Code: 1, Stdout: "who knows\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"unparsed:sudo_ll"}},
		"empty output with exit 0": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Code: 0, Stdout: "\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"unparsed:sudo_ll"}},
		"exit 0 with only defaults": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Code: 0, Stdout: "Matching Defaults entries for fxuser on h:\n    env_reset\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"unparsed:sudo_ll"}},
		"exit 0 with a header and no rules": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Code: 0, Stdout: "User fxuser may run the following commands on h:\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"unparsed:sudo_ll"}},
		"exit 1 with the allowed text": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Code: 1, Stdout: "User x is not allowed to run sudo on h.\n"}, nil
				}
				return b(p, a)
			}
		}, nil},
		"exit 2": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{Code: 2, Stdout: "User x is not allowed to run sudo on h.\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudo:exit"}},
		"a timeout": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{TimedOut: true}, context.DeadlineExceeded
				}
				return b(p, a)
			}
		}, []string{"sudo:timeout"}},
		"too much output": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{TooLong: true}, nil
				}
				return b(p, a)
			}
		}, []string{"sudo:output"}},
		"a run error": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) > 0 && a[0] == "-ll" {
					return ExecResult{}, errors.New("no such program")
				}
				return b(p, a)
			}
		}, []string{"sudo:run"}},
		"sudo -V stderr": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) == 1 && a[0] == "-V" {
					return ExecResult{Stdout: fixture(t, "Vroot.txt"), Stderr: "warning\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudo:v"}},
		"sudo-rs": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) == 1 && a[0] == "-V" {
					return ExecResult{Stdout: "sudo-rs 0.2.8\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudo_impl:sudo_rs"}},
		"an old sudo": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if len(a) == 1 && a[0] == "-V" {
					return ExecResult{Stdout: "Sudo version 1.8.31\n"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudo_impl:old"}},
		"a sudo in a folder others can change": {func(s *fakeSys) { s.rootBad = map[string]bool{"/usr/bin/sudo": true} }, []string{"input:sudo_path"}},
		"no cvtsudoers":                        {func(s *fakeSys) { s.rootBad = map[string]bool{"/usr/bin/cvtsudoers": true} }, []string{"sudoers_other_hosts"}},
		"cvtsudoers prints nothing": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if strings.HasSuffix(p, "cvtsudoers") {
					return ExecResult{}, nil
				}
				return b(p, a)
			}
		}, []string{"unparsed:sudoers_json"}},
		"cvtsudoers fails": {func(s *fakeSys) {
			b := s.exec
			s.exec = func(p string, a []string) (ExecResult, error) {
				if strings.HasSuffix(p, "cvtsudoers") {
					return ExecResult{Code: 1, Stderr: "boom"}, nil
				}
				return b(p, a)
			}
		}, []string{"sudoers_other_hosts"}},
		"an unknown Defaults entry": {func(s *fakeSys) {
			execWith(t, s, "Matching Defaults entries for fxuser on h:\n    fakeentry\n\nUser fxuser is not allowed to run sudo on h.\n", "")
		}, []string{"unknown_entry:fakeentry"}},
	} {
		s := baseSys(t)
		c.mod(s)
		o := runCheck(t, s, nil)
		if c.want == nil {
			if o.Result != OutClear {
				t.Errorf("%s: %+v", name, o)
			}
			continue
		}
		if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, c.want) {
			t.Errorf("%s: %+v, want %v", name, o, c.want)
		}
	}
}

func TestNoSetuidSudoMeansNoSudoRules(t *testing.T) {
	s := baseSys(t)
	s.setuid = nil
	if o := runCheck(t, s, nil); o.Result != OutClear || len(s.calls) != 0 {
		t.Errorf("%+v %v", o, s.calls)
	}
}

func TestSudoersIncludesAreInputs(t *testing.T) {
	s := baseSys(t)
	// An include file the member can write.
	s.files["/etc/sudoers.d/90-x"] = fakeFile{data: "", chain: []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o755}, {UID: 0, GID: 1002, Mode: 0o660}}}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"input_changeable:sudoers"}) {
		t.Errorf("%+v", o)
	}
	// An include file owned by another account.
	s = baseSys(t)
	s.files["/etc/sudoers.d/90-x"] = fakeFile{chain: []FileInfo{{UID: 0, Mode: 0o755}, {UID: 77, Mode: 0o644}}}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"input_changeable:sudoers"}) {
		t.Errorf("%+v", o)
	}
	// A folder the member can write.
	s = baseSys(t)
	s.dirCh = map[string][]FileInfo{"/etc/sudoers.d": {{UID: 0, Mode: 0o755}, {UID: 0, GID: 1002, Mode: 0o775}}}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"input_changeable:sudoers"}) {
		t.Errorf("%+v", o)
	}
	// A group the member isn't in, with group write, is fine.
	s = baseSys(t)
	s.files["/etc/sudoers.d/90-x"] = fakeFile{chain: []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, GID: 50, Mode: 0o660}}}
	if o := runCheck(t, s, nil); o.Result != OutClear {
		t.Errorf("%+v", o)
	}
	// Relative and nested includes, a name with a dot skipped, %h refused.
	s = baseSys(t)
	s.files["/etc/sudoers"] = fakeFile{data: "@include extra\n#include /etc/more\n#includedir /etc/sudoers.d\n@include /etc/%h.conf\n"}
	s.files["/etc/extra"] = fakeFile{data: "", chain: []FileInfo{{UID: 0, Mode: 0o755}, {UID: 5, Mode: 0o644}}}
	s.files["/etc/more"] = fakeFile{data: "Defaults env_reset\n"}
	s.dirs["/etc/sudoers.d"] = []string{"skipped.bak", "tilde~", "README"}
	s.files["/etc/sudoers.d/skipped.bak"] = fakeFile{chain: []FileInfo{{UID: 9}}}
	o := runCheck(t, s, nil)
	if o.Result != OutAdmin || !reflect.DeepEqual(o.Reasons, []string{"input_changeable:sudoers"}) {
		t.Errorf("%+v", o)
	}
	s.files["/etc/extra"] = fakeFile{data: ""}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unparsed:sudoers_include"}) {
		t.Errorf("%+v", o)
	}
	// An include loop ends as "could not check".
	s = baseSys(t)
	s.files["/etc/sudoers"] = fakeFile{data: "@include /etc/sudoers\n"}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked {
		t.Errorf("loop: %+v", o)
	}
}

func TestInputsTheMemberCanChange(t *testing.T) {
	for name, c := range map[string]struct {
		path  string
		chain []FileInfo
		class string
	}{
		"passwd":    {"/etc/passwd", []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, GID: 1002, Mode: 0o664}}, "passwd"},
		"sudo.conf": {"/etc/sudo.conf", []FileInfo{{UID: 0, Mode: 0o755}, {UID: 1001, Mode: 0o644}}, "sudo_conf"},
		"pam file":  {"/etc/pam.d/common-auth", []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o646}}, "pam"},
		"shadow":    {"/etc/shadow", []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o666}}, "shadow"},
	} {
		s := baseSys(t)
		f := s.files[c.path]
		if name == "sudo.conf" {
			f.data = "# nothing\n"
		}
		f.chain = c.chain
		s.files[c.path] = f
		o := runCheck(t, s, nil)
		if !reflect.DeepEqual(adminReasons(o), []string{"input_changeable:" + c.class}) {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

func TestUnreadableInputsAreNotChecked(t *testing.T) {
	for _, p := range []string{"/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers"} {
		s := baseSys(t)
		s.read = map[string]error{p: errors.New("EIO")}
		o := runCheck(t, s, nil)
		if o.Result != OutNotChecked {
			t.Errorf("%s: %+v", p, o)
		}
	}
	s := baseSys(t)
	delete(s.files, "/etc/passwd")
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unreadable:accounts"}) {
		t.Errorf("%+v", o)
	}
	s = baseSys(t)
	s.files["/etc/passwd"] = fakeFile{data: "+::::::\n"}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unparsed:accounts"}) {
		t.Errorf("%+v", o)
	}
	s = baseSys(t)
	s.files["/etc/shadow"] = fakeFile{data: "broken\n"}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unparsed:shadow"}) {
		t.Errorf("%+v", o)
	}
	// A member that is not in the user database exactly once.
	if o := runCheck(t, baseSys(t), func(c *Config) { c.MemberUID = 4242 }); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"groups"}) {
		t.Errorf("%+v", o)
	}
}

func TestSudoConfAndDoas(t *testing.T) {
	s := baseSys(t)
	s.files["/etc/sudo.conf"] = fakeFile{data: "Plugin evil_policy evil.so\n"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"sudo_plugin"}) {
		t.Errorf("%+v", o)
	}
	// doas: a nopass rule for a group of the member, where a setuid doas is
	// installed; the same file without the program says nothing.
	s = baseSys(t)
	s.files["/etc/doas.conf"] = fakeFile{data: "permit nopass :fxgrp\n"}
	if o := runCheck(t, s, nil); o.Result != OutClear {
		t.Errorf("no doas installed: %+v", o)
	}
	s.setuid["doas"] = []string{"/usr/bin/doas"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"doas_nopass"}) {
		t.Errorf("%+v", o)
	}
	s.files["/etc/doas.conf"] = fakeFile{data: "permit persist :fxgrp\npermit nopass bob\n"}
	if o := runCheck(t, s, nil); o.Result != OutClear || !reflect.DeepEqual(o.Reported, []string{"doas_persist"}) {
		t.Errorf("%+v", o)
	}
	delete(s.files, "/etc/doas.conf")
	s.files["/usr/local/etc/doas.conf"] = fakeFile{data: "permit nopass fxuser\n"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"doas_nopass"}) {
		t.Errorf("/usr/local/etc: %+v", o)
	}
	s.files["/usr/local/etc/doas.conf"] = fakeFile{data: "garbage here\n"}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unparsed:doas"}) {
		t.Errorf("%+v", o)
	}
}

func TestPamServices(t *testing.T) {
	s := baseSys(t)
	s.files["/etc/pam.d/sudo"] = fakeFile{data: "auth sufficient pam_permit.so\n"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"pam_nopassword:sudo"}) {
		t.Errorf("%+v", o)
	}
	// A console.apps service (Fedora's userhelper).
	s = baseSys(t)
	s.dirs["/etc/security/console.apps"] = []string{"vpnc", "config-util"}
	s.files["/etc/security/console.apps/vpnc"] = fakeFile{data: "USER=root\n"}
	s.files["/etc/security/console.apps/config-util"] = fakeFile{data: "USER=root\n"}
	s.files["/etc/pam.d/vpnc"] = fakeFile{data: "auth sufficient pam_timestamp.so\nauth include system-auth\n"}
	s.files["/etc/pam.d/config-util"] = fakeFile{data: "auth required pam_permit.so\n"}
	s.files["/etc/pam.d/system-auth"] = fakeFile{data: fedoraSystemAuth}
	o := runCheck(t, s, nil)
	if !reflect.DeepEqual(adminReasons(o), []string{"pam_nopassword:config-util"}) || !reflect.DeepEqual(o.Reported, []string{"pam_timestamp:vpnc"}) {
		t.Errorf("%+v", o)
	}
	// An unknown module in polkit-1, a name that is not a service name.
	s = baseSys(t)
	s.files["/etc/pam.d/polkit-1"] = fakeFile{data: "auth required pam_weird.so\n"}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unknown_pam:pam_weird"}) {
		t.Errorf("%+v", o)
	}
	s = baseSys(t)
	s.dirs["/etc/security/console.apps"] = []string{"../evil"}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unparsed:console_apps"}) {
		t.Errorf("%+v", o)
	}
	// polkit-1 with pam_rootok counts there only.
	s = baseSys(t)
	s.files["/etc/pam.d/polkit-1"] = fakeFile{data: "auth sufficient pam_rootok.so\nauth required pam_unix.so\n"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"pam_nopassword:polkit-1"}) {
		t.Errorf("%+v", o)
	}
	// A service with no file is judged by `other`; with none of that, skipped.
	s = baseSys(t)
	s.files["/etc/pam.d/other"] = fakeFile{data: "auth sufficient pam_permit.so\n"}
	o = runCheck(t, s, nil)
	if o.Result != OutAdmin {
		t.Errorf("other: %+v", o)
	}
	delete(s.files, "/etc/pam.d/other")
	if o := runCheck(t, s, nil); o.Result != OutClear {
		t.Errorf("no other: %+v", o)
	}
	// The next directories are tried.
	s = baseSys(t)
	s.files["/usr/lib/pam.d/doas"] = fakeFile{data: "auth required pam_permit.so\n"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"pam_nopassword:doas"}) {
		t.Errorf("/usr/lib: %+v", o)
	}
}

func TestProbes(t *testing.T) {
	s := baseSys(t)
	s.probes = func(t ProbeTarget) ProbeResult {
		r := ProbeResult{Target: t, Status: ProbeNo, Resolved: t.Path}
		switch t.Path {
		case "/run/docker.sock":
			r.Status, r.Resolved = ProbeReached, "/run/podman/podman.sock" // docker's link pointing at podman's
		case "/var/lib/incus/unix.socket":
			r.Status = ProbeCouldNot
		case "/etc/rancher/k3s/k3s.yaml":
			r.Status = ProbeReached
		}
		return r
	}
	o := runCheck(t, s, nil)
	if o.Result != OutAdmin || !reflect.DeepEqual(o.Reasons, []string{"root_service:kubernetes", "root_service:podman"}) {
		t.Errorf("%+v", o)
	}
	s = baseSys(t)
	s.probes = func(t ProbeTarget) ProbeResult {
		return ProbeResult{Target: t, Status: map[bool]ProbeStatus{true: ProbeCouldNot, false: ProbeNo}[t.Name == "incus"]}
	}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"probe:incus"}) {
		t.Errorf("%+v", o)
	}
}

func TestServiceAccountsAreHeldToMore(t *testing.T) {
	// A runner in sudo.
	s := baseSys(t)
	s.files["/etc/group"] = fakeFile{data: strings.Replace(fxGroup, "sudo:x:27:", "sudo:x:27:run1", 1)}
	o := runCheck(t, s, nil)
	// (The stock rules give the sudo group a rule too: both are told.)
	if o.Result != OutAdmin || !reflect.DeepEqual(o.Reasons, []string{"svc_group", "svc_sudo_rule"}) || o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
	// The connector in a refusing group.
	s = baseSys(t)
	s.files["/etc/group"] = fakeFile{data: strings.Replace(fxGroup, "docker:x:998:", "docker:x:998:conn", 1)}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"svc_group"}) || o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
	// A sudo rule for a runner, found by `sudo -ll -U`.
	s = baseSys(t)
	base := s.exec
	s.exec = func(p string, a []string) (ExecResult, error) {
		if len(a) == 3 && a[0] == "-ll" && a[2] == "run2" {
			return ExecResult{Stdout: "User run2 may run the following commands on h:\n\nSudoers entry: /etc/sudoers\n    RunAsUsers: ALL\n    Commands:\n\t/bin/true\n"}, nil
		}
		return base(p, a)
	}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"svc_sudo_rule"}) || o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
	// A rule for the connector in the sudoers files (a rule of another host).
	s = baseSys(t)
	execWith(t, s, "", `{"User_Specs":[{"User_List":[{"username":"conn"}],"Host_List":[{"hostname":"elsewhere"}],"Cmnd_Specs":[{"Options":[]}]}]}`)
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"svc_sudo_rule"}) {
		t.Errorf("%+v", o)
	}
	// A doas rule for a runner.
	s = baseSys(t)
	s.setuid["doas"] = []string{"/usr/bin/doas"}
	s.files["/etc/doas.conf"] = fakeFile{data: "permit run1\n"}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"svc_doas_rule"}) || o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
	// The member is also an administrator: the result is the member's.
	s = baseSys(t)
	s.files["/etc/group"] = fakeFile{data: strings.Replace(fxGroup, "docker:x:998:", "docker:x:998:fxuser,run1", 1)}
	o = runCheck(t, s, nil)
	if !o.MemberAdmin() || !reflect.DeepEqual(o.Reasons, []string{"group:docker", "svc_group"}) {
		t.Errorf("%+v", o)
	}
	// A service uid that is not in the database once is not checked.
	if o := runCheck(t, baseSys(t), func(c *Config) { c.Service = []uint32{9999} }); o.Result != OutNotChecked {
		t.Errorf("%+v", o)
	}
}

func TestExternalSeam(t *testing.T) {
	// The polkit and logind half comes from a result file in a later part;
	// until then a helper passes nil and nothing is added.
	o := runCheck(t, baseSys(t), func(c *Config) {
		c.External = func(context.Context) ExternalResult {
			return ExternalResult{Admin: []string{"polkit:x"}, NotChecked: []string{"external:stale"}, Reported: []string{"polkit_keep"}}
		}
	})
	if o.Result != OutAdmin || !reflect.DeepEqual(o.Reasons, []string{"polkit:x"}) || !reflect.DeepEqual(o.Reported, []string{"polkit_keep"}) {
		t.Errorf("%+v", o)
	}
	o = runCheck(t, baseSys(t), func(c *Config) {
		c.External = func(context.Context) ExternalResult { return ExternalResult{NotChecked: []string{"external:stale"}} }
	})
	if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"external:stale"}) {
		t.Errorf("%+v", o)
	}
}

// With no policy checker's result (a helper before the checker lands), the
// polkit and logind half is not checked: nothing reads as clear, and the
// outside source's codes go through Name.
func TestNoExternalResultIsNotChecked(t *testing.T) {
	o := runCheck(t, baseSys(t), func(c *Config) { c.External = nil })
	if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"external:polkit"}) {
		t.Errorf("%+v", o)
	}
	o = runCheck(t, baseSys(t), func(c *Config) {
		c.External = func(context.Context) ExternalResult {
			return ExternalResult{Admin: []string{"Polkit:Some Rule/x"}, NotChecked: []string{"external:" + strings.Repeat("a", 60)}, Reported: []string{"ok:fine.so"}}
		}
	})
	if !reflect.DeepEqual(o.Reasons, []string{"polkit:other"}) || !reflect.DeepEqual(o.Reported, []string{"ok:fine"}) {
		t.Errorf("%+v", o)
	}
}

// ExternalByCaller leaves the External part to the caller: Run neither calls
// it nor says "external:polkit" for its absence, and Merge gives what one
// run with the part in it would have.
func TestExternalByCallerAndMerge(t *testing.T) {
	called := false
	o := runCheck(t, baseSys(t), func(c *Config) {
		c.ExternalByCaller = true
		c.External = func(context.Context) ExternalResult { called = true; return ExternalResult{} }
	})
	if called || o.Result != OutClear {
		t.Errorf("called %v: %+v", called, o)
	}
	o = runCheck(t, baseSys(t), func(c *Config) { c.ExternalByCaller, c.External = true, nil })
	if o.Result != OutClear {
		t.Errorf("%+v", o)
	}
	// Merge equals a run with the part in it.
	for _, ex := range []ExternalResult{
		{},
		{Admin: []string{"polkit:x"}, Reported: []string{"polkit_keep"}},
		{NotChecked: []string{"checker:timeout"}},
		{Admin: []string{"Polkit:Some Rule/x"}, NotChecked: []string{"external:" + strings.Repeat("a", 60)}},
	} {
		for _, mod := range []func(*fakeSys){
			func(*fakeSys) {},
			func(s *fakeSys) {
				s.files["/etc/group"] = fakeFile{data: strings.Replace(fxGroup, "docker:x:998:", "docker:x:998:fxuser", 1)}
			},
			func(s *fakeSys) {
				s.files["/etc/group"] = fakeFile{data: strings.Replace(fxGroup, "docker:x:998:", "docker:x:998:run1", 1)}
			},
		} {
			mk := func() *fakeSys { s := baseSys(t); mod(s); return s }
			want := runCheck(t, mk(), func(c *Config) { c.External = func(context.Context) ExternalResult { return ex } })
			base := runCheck(t, mk(), func(c *Config) { c.ExternalByCaller = true })
			got := Merge(base, ex)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%+v: merged %+v, whole %+v", ex, got, want)
			}
		}
	}
}

func TestOverallBound(t *testing.T) {
	s := baseSys(t)
	s.exec = func(p string, a []string) (ExecResult, error) {
		time.Sleep(50 * time.Millisecond)
		return okExec(t)(p, a)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	waitWorkerIdle(t)
	o := baseCfg(s).Run(ctx)
	t.Cleanup(func() { waitWorkerIdle(t) })
	if o.Result != OutNotChecked || !contains(o.Reasons, "timeout") {
		t.Errorf("%+v", o)
	}
}

// waitWorkerIdle waits for the work of an earlier check that timed out to
// return (a check is refused while it has not).
func waitWorkerIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for slotBusy() {
		if time.Now().After(deadline) {
			t.Fatal("an earlier check's work did not return")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestChainChangeable(t *testing.T) {
	s := fxSubject()
	for name, c := range map[string]struct {
		chain []FileInfo
		want  bool
	}{
		"root's":                 {[]FileInfo{{Mode: 0o755}, {Mode: 0o644}}, false},
		"not root's":             {[]FileInfo{{Mode: 0o755}, {UID: 3, Mode: 0o644}}, true},
		"world writable":         {[]FileInfo{{Mode: 0o755}, {Mode: 0o666}}, true},
		"member's group writes":  {[]FileInfo{{Mode: 0o755}, {GID: 1002, Mode: 0o664}}, true},
		"another group writes":   {[]FileInfo{{Mode: 0o755}, {GID: 5, Mode: 0o664}}, false},
		"a folder member writes": {[]FileInfo{{Mode: 0o755}, {GID: 100, Mode: 0o775}, {Mode: 0o644}}, true},
		"the member owns":        {[]FileInfo{{UID: 1001, Mode: 0o644}}, true},
	} {
		if got := ChainChangeable(s, c.chain); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// An include that the reading can't take apart is "could not check", never
// skipped: an escaped space, a quote, a line continuation, a %h.
func TestUnparsableIncludesAreNotChecked(t *testing.T) {
	for name, text := range map[string]string{
		"an escaped space": "@include /etc/a\\ b\n",
		"a continuation":   "@include /etc/\\\nmore\n",
		"a quote inside":   "@include \"/etc/a b\"\n",
		"no argument":      "@include\n",
		"a bad dir":        "#includedir\n",
		"a joined name":    "#inc\\\nlude /etc/more\n",
	} {
		s := baseSys(t)
		s.files["/etc/sudoers"] = fakeFile{data: text}
		s.files["/etc/more"] = fakeFile{data: "Defaults env_reset\n"}
		o := runCheck(t, s, nil)
		if o.Result != OutNotChecked || !contains(o.Reasons, "unparsed:sudoers_include") {
			t.Errorf("%s: %+v", name, o)
		}
	}
	// A plain include and a comment that only starts alike are read.
	s := baseSys(t)
	s.files["/etc/sudoers"] = fakeFile{data: "#includes are explained in the manual\n@include /etc/more\n"}
	s.files["/etc/more"] = fakeFile{data: "Defaults env_reset\n"}
	if o := runCheck(t, s, nil); o.Result != OutClear {
		t.Errorf("%+v", o)
	}
}

func aclRaw(es ...[3]uint32) string {
	b := []byte{2, 0, 0, 0}
	for _, e := range es {
		b = append(b, byte(e[0]), byte(e[0]>>8), byte(e[1]), byte(e[1]>>8), byte(e[2]), byte(e[2]>>8), byte(e[2]>>16), byte(e[2]>>24))
	}
	return string(b)
}

const none = 0xFFFFFFFF

// An access list on an input or a folder on its way counts as the mode bits
// do; one that can't be judged is "could not check".
func TestAccessListsOfInputs(t *testing.T) {
	memberRW := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclUser, 6, 1001}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclMask, 6, none}, [3]uint32{aclOther, 4, none})
	maskedOff := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclUser, 6, 1001}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclMask, 4, none}, [3]uint32{aclOther, 4, none})
	groupW := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclGroup, 6, 1002}, [3]uint32{aclMask, 6, none}, [3]uint32{aclOther, 4, none})
	otherW := aclRaw([3]uint32{aclUserObj, 6, none}, [3]uint32{aclGroupObj, 4, none}, [3]uint32{aclOther, 6, none})
	for name, c := range map[string]struct {
		fi      FileInfo
		changed bool
		unknown bool
	}{
		"a named user with write":             {FileInfo{UID: 0, Mode: 0o644, ACL: memberRW}, true, false},
		"a named user cut off by the mask":    {FileInfo{UID: 0, Mode: 0o644, ACL: maskedOff}, false, false},
		"a named group the member is in":      {FileInfo{UID: 0, Mode: 0o664, ACL: groupW}, true, false},
		"other with write":                    {FileInfo{UID: 0, Mode: 0o646, ACL: otherW}, true, false},
		"an attribute that could not be read": {FileInfo{UID: 0, Mode: 0o644, ACLBad: true}, false, true},
		"an attribute that does not parse":    {FileInfo{UID: 0, Mode: 0o644, ACL: "junk"}, false, true},
	} {
		chain := []FileInfo{{UID: 0, Mode: 0o755}, c.fi}
		ch, unk := ChainState(Subject{User: User{Name: "fxuser", UID: 1001, GID: 1001}, GIDs: []uint32{1001, 1002}}, chain)
		if ch != c.changed || unk != c.unknown {
			t.Errorf("%s: changeable %v unknown %v", name, ch, unk)
		}
	}
	// In a run: the include file and its folder.
	s := baseSys(t)
	s.files["/etc/sudoers.d/90-x"] = fakeFile{chain: []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o644, ACL: memberRW}}}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"input_changeable:sudoers"}) {
		t.Errorf("a file with an access list: %+v", o)
	}
	s = baseSys(t)
	s.dirCh = map[string][]FileInfo{"/etc/sudoers.d": {{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o755, ACL: memberRW}}}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"input_changeable:sudoers"}) {
		t.Errorf("a folder with an access list: %+v", o)
	}
	s = baseSys(t)
	s.files["/etc/sudoers.d/90-x"] = fakeFile{chain: []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, Mode: 0o755, ACLBad: true}, {UID: 0, Mode: 0o644}}}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !contains(o.Reasons, "input:sudoers") {
		t.Errorf("an access list that can't be read: %+v", o)
	}
	// /usr/local and the time stamp folder.
	s = baseSys(t)
	s.stats = map[string]FileInfo{"/usr/local/bin": {UID: 0, Mode: 0o755, ACL: memberRW}}
	if o := runCheck(t, s, nil); !reflect.DeepEqual(adminReasons(o), []string{"usr_local_writable"}) {
		t.Errorf("/usr/local: %+v", o)
	}
	s = baseSys(t)
	s.stats = map[string]FileInfo{"/usr/local/bin": {UID: 0, Mode: 0o755, ACLBad: true}}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked || !contains(o.Reasons, "input:usr_local") {
		t.Errorf("/usr/local, unreadable list: %+v", o)
	}
}

// A result that is admin only through the service's accounts is that only
// when the member's part was complete and clear; otherwise the member's
// not-checked part stays (and the service's reasons ride along).
func TestServiceAdminDoesNotHideTheMembersNotChecked(t *testing.T) {
	c := &Collector{}
	c.Admin(RSvcGroup, "docker")
	c.NotChecked(NUnreadable, "pam")
	o := c.Outcome()
	if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"svc_group:docker", "unreadable:pam"}) {
		t.Errorf("%+v", o)
	}
	if o.MemberAdmin() || !reflect.DeepEqual(o.ServiceReasons(), []string{"svc_group:docker"}) {
		t.Errorf("%+v", o)
	}
	c = &Collector{}
	c.Admin(RSvcGroup, "docker")
	if o := c.Outcome(); o.Result != OutAdmin || o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
	// The member's own admin reason wins over not checked, as before.
	c = &Collector{}
	c.Admin(RGroup, "docker")
	c.NotChecked(NUnreadable, "pam")
	c.Admin(RSvcGroup, "docker")
	if o := c.Outcome(); o.Result != OutAdmin || !o.MemberAdmin() {
		t.Errorf("%+v", o)
	}
}

// Every setuid sudo is judged: a second one that reads other rules finds
// what the first does not (§11.2), and a sudo that reads the same file is
// not read twice.
func TestEverySudoIsJudged(t *testing.T) {
	s := baseSys(t)
	s.setuid["sudo"] = []string{"/usr/bin/sudo", "/usr/local/bin/sudo"}
	s.files["/usr/local/etc/sudoers"] = fakeFile{data: "Defaults env_reset\n"}
	base := s.exec
	s.exec = func(p string, a []string) (ExecResult, error) {
		switch {
		case p == "/usr/local/bin/sudo" && len(a) == 1:
			return ExecResult{Stdout: strings.Replace(fixture(t, "Vroot.txt"), "Sudoers path: /etc/sudoers", "Sudoers path: /usr/local/etc/sudoers", 1)}, nil
		case p == "/usr/local/bin/cvtsudoers":
			return ExecResult{Stdout: fixture(t, "nopasswd.json")}, nil
		case p == "/usr/local/bin/sudo" && a[0] == "-ll":
			return ExecResult{Stdout: "User " + a[2] + " is not allowed to run sudo on testhost.\n"}, nil
		}
		return base(p, a)
	}
	o := runCheck(t, s, nil)
	if o.Result != OutAdmin || !contains(o.Reasons, "sudo_nopasswd") {
		t.Errorf("%+v", o)
	}
	// The same file twice is read once.
	s = baseSys(t)
	s.setuid["sudo"] = []string{"/usr/bin/sudo", "/usr/bin/sudo.again"}
	n := 0
	base = s.exec
	s.exec = func(p string, a []string) (ExecResult, error) {
		if strings.HasSuffix(p, "cvtsudoers") {
			n++
		}
		if p == "/usr/bin/sudo.again" {
			p = "/usr/bin/sudo"
		}
		return base(p, a)
	}
	if o := runCheck(t, s, nil); o.Result != OutClear || n != 1 {
		t.Errorf("%+v, cvtsudoers called %d times", o, n)
	}
}

// A path reached by the link-resolved name of a hidden folder is as hidden
// as the name the unit uses.
func TestResolvedHidden(t *testing.T) {
	links := map[string]string{"/home": "/var/home", "/tmp": "/tmp", "/root": "/var/roothome"}
	got := ResolvedHidden(func(p string) (string, error) {
		if r, ok := links[p]; ok {
			return r, nil
		}
		return "", fs.ErrNotExist
	})
	if !reflect.DeepEqual(got, []string{"/var/home", "/var/roothome"}) {
		t.Errorf("%v", got)
	}
}

// blockedSys is a Sys whose read of one file does not return until released.
type blockedSys struct {
	*fakeSys
	path    string
	entered chan struct{}
	release chan struct{}
}

func (b *blockedSys) Input(p string, max int) ([]byte, []FileInfo, error) {
	if p == b.path {
		select {
		case b.entered <- struct{}{}:
		default:
		}
		<-b.release
	}
	return b.fakeSys.Input(p, max)
}

// A read that does not return does not hold the check past its bound: the
// caller gets not checked at the deadline, and every caller with it.
func TestOverallBoundHoldsWhileAReadIsBlocked(t *testing.T) {
	b := &blockedSys{fakeSys: baseSys(t), path: "/etc/shadow", entered: make(chan struct{}, 1), release: make(chan struct{})}
	waitWorkerIdle(t)
	t.Cleanup(func() { close(b.release); waitWorkerIdle(t) })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	res := make(chan Outcome, 3)
	for i := 0; i < 3; i++ {
		go func() { res <- baseCfg(b).Run(ctx) }()
	}
	for i := 0; i < 3; i++ {
		select {
		case o := <-res:
			if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"timeout"}) {
				t.Errorf("%+v", o)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the check did not return at its bound")
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	select {
	case <-b.entered:
	default:
		t.Error("the blocked read was never reached")
	}
}

// Includes that fan out are refused by a total limit on the work, not
// walked to the end.
func TestPamIncludeWalkHasATotalWorkLimit(t *testing.T) {
	files := map[string]string{}
	// Each file includes the next level twice: 2^8 reads by depth 8.
	for i := 0; i < 8; i++ {
		files[fmt.Sprintf("l%d", i)] = fmt.Sprintf("auth include l%d\nauth include l%d\n", i+1, i+1)
	}
	files["l8"] = "auth required pam_deny.so\n"
	reads := 0
	f := func(name string, _ bool) (string, bool, error) {
		reads++
		t, ok := files[name]
		return t, ok, nil
	}
	if _, err := WalkStack(f, "l0", false, true); err == nil || !errors.Is(err, errPamWork) {
		t.Errorf("a fan-out walked: %v", err)
	}
	if reads > maxPamReads+2 {
		t.Errorf("%d reads", reads)
	}
}

// A file that is not there can be made by whoever can change its folder:
// the folder's chain is judged for a missing input.
func TestMissingInputsFolderIsJudged(t *testing.T) {
	writable := []FileInfo{{UID: 0, Mode: 0o755}, {UID: 0, GID: 1002, Mode: 0o775}}
	// A missing PAM file in /etc/pam.d (found in another folder) and a
	// missing console.apps folder.
	for name, p := range map[string]string{
		"a missing console.apps folder": "/etc/security/console.apps",
		"a missing pam file":            "/etc/pam.d/doas",
		"a missing input file":          "/etc/doas.conf",
	} {
		s := baseSys(t)
		s.chain = func(q string) ([]FileInfo, error) {
			if q == p {
				return writable, nil
			}
			return rootChain, nil
		}
		s.files["/usr/lib/pam.d/doas"] = fakeFile{data: "auth required pam_deny.so\n"}
		s.setuid["doas"] = []string{"/usr/bin/doas"}
		o := runCheck(t, s, nil)
		if o.Result != OutAdmin {
			t.Errorf("%s: %+v", name, o)
		}
	}
	// A folder that can't be judged is not checked, not clear.
	s := baseSys(t)
	s.chain = func(q string) ([]FileInfo, error) {
		if q == "/etc/security/console.apps" {
			return nil, errors.New("boom")
		}
		return rootChain, nil
	}
	if o := runCheck(t, s, nil); o.Result != OutNotChecked {
		t.Errorf("%+v", o)
	}
	// And with every folder root's, a missing input changes nothing.
	if o := runCheck(t, baseSys(t), nil); o.Result != OutClear {
		t.Errorf("%+v", o)
	}
}

// A sudoers rule that can't be judged for an account with an empty
// password is not checked, never read as "holds nothing".
func TestEmptyPasswordWithAnUnjudgeableRuleIsNotChecked(t *testing.T) {
	s := baseSys(t)
	s.files["/etc/shadow"] = fakeFile{data: "root:!:1\nfxuser:$6$x:1\nconn:!:1\nrun1:!:1\nrun2:!:1\nother::1\n"}
	execWith(t, s, "", `{"User_Specs":[{"User_List":[{"hostname":"x"}],"Cmnd_Specs":[{"Options":[]}]}]}`)
	o := runCheck(t, s, nil)
	if o.Result != OutNotChecked || !contains(o.Reasons, "unparsed:sudoers_json") {
		t.Errorf("%+v", o)
	}
}

// The lines read in all are bounded too: a stack of more lines than the
// limit is refused, not walked.
func TestPamIncludeWalkHasALineLimit(t *testing.T) {
	text := strings.Repeat("auth required pam_permit.so\n", maxPamLines+1)
	if _, err := WalkStack(pamFiles(map[string]string{"svc": text}), "svc", false, true); !errors.Is(err, errPamWork) {
		t.Errorf("%v", err)
	}
}

// While a timed-out check's work has not returned, a new check is refused
// at once (not checked), so workers don't pile up; once it returns, checks
// run again.
func TestAbandonedWorkKeepsTheSlot(t *testing.T) {
	b := &blockedSys{fakeSys: baseSys(t), path: "/etc/shadow", entered: make(chan struct{}, 1), release: make(chan struct{})}
	waitWorkerIdle(t)
	t.Cleanup(func() { waitWorkerIdle(t) })
	released := false
	release := func() {
		if !released {
			released = true
			close(b.release)
		}
	}
	t.Cleanup(release)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if o := baseCfg(b).Run(ctx); o.Result != OutNotChecked {
		t.Fatalf("the blocked check: %+v", o)
	}
	// Refused without waiting for any bound, and without reading anything.
	start := time.Now()
	o := baseCfg(baseSys(t)).Run(context.Background())
	if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"timeout"}) || time.Since(start) > time.Second {
		t.Errorf("a check while the slot is held: %+v after %v", o, time.Since(start))
	}
	release()
	waitWorkerIdle(t)
	if o := baseCfg(baseSys(t)).Run(context.Background()); o.Result != OutClear {
		t.Errorf("after the work returned: %+v", o)
	}
}

// exitSys is a Sys whose read ends its goroutine, as a fake's t.Fatal does.
type exitSys struct{ *fakeSys }

func (e exitSys) Input(p string, max int) ([]byte, []FileInfo, error) {
	if p == "/etc/passwd" {
		runtime.Goexit()
	}
	return e.fakeSys.Input(p, max)
}

// Work that ends without an answer gives not checked at once, not after the
// bound.
func TestWorkThatEndsWithoutAnAnswerDoesNotHoldTheCheck(t *testing.T) {
	waitWorkerIdle(t)
	start := time.Now()
	o := baseCfg(exitSys{baseSys(t)}).Run(context.Background())
	if o.Result != OutNotChecked || time.Since(start) > 2*time.Second {
		t.Errorf("%+v after %v", o, time.Since(start))
	}
	waitWorkerIdle(t)
}

// The sudoers include walk has a total limit: includes that fan out are
// not read to the end.
func TestSudoersIncludeWalkHasATotalLimit(t *testing.T) {
	s := baseSys(t)
	var names []string
	for i := 0; i < 2*maxSudoersReads; i++ {
		n := fmt.Sprintf("f%d", i)
		names = append(names, n)
		s.files["/etc/sudoers.d/"+n] = fakeFile{data: "# nothing\n"}
	}
	s.dirs["/etc/sudoers.d"] = names
	o := runCheck(t, s, nil)
	if o.Result != OutNotChecked || !contains(o.Reasons, "unparsed:sudoers_include") {
		t.Errorf("%+v", o)
	}
}

// @include is Debian's patch of libpam: on another distribution, or when
// os-release can't be read, a stack that uses it is not judged.
func TestAtIncludeNeedsADebianLibpam(t *testing.T) {
	for name, release := range map[string]*fakeFile{
		"debian": {data: "ID=debian\n"}, "fedora": {data: "ID=fedora\n"}, "unreadable": nil,
		"derived only by ID_LIKE": {data: "ID=mint\nID_LIKE=debian\n"}, "empty": {data: ""},
	} {
		s := baseSys(t)
		delete(s.files, "/etc/os-release")
		if release != nil {
			s.files["/etc/os-release"] = *release
		}
		o := runCheck(t, s, nil)
		if name == "debian" {
			if o.Result != OutClear {
				t.Errorf("%s: %+v", name, o)
			}
		} else if o.Result != OutNotChecked || !reflect.DeepEqual(o.Reasons, []string{"unparsed:pam"}) {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

// cancelSys cancels the check's bound when a given path is read, and keeps
// the paths read.
type cancelSys struct {
	*fakeSys
	at     string
	cancel context.CancelFunc
	read   []string
}

func (c *cancelSys) Input(p string, max int) ([]byte, []FileInfo, error) {
	c.read = append(c.read, p)
	if p == c.at {
		c.cancel()
	}
	return c.fakeSys.Input(p, max)
}

func (c *cancelSys) InputDir(p string) ([]string, []FileInfo, error) {
	c.read = append(c.read, p)
	if p == c.at {
		c.cancel()
	}
	return c.fakeSys.InputDir(p)
}

// The sudoers include walk stops when the check's bound has passed: what
// is left unread is not judged (not checked), and nothing more is read.
func TestSudoersWalkStopsAtTheBound(t *testing.T) {
	for name, c := range map[string]struct {
		at, sudoers string
		wantNotRead string
	}{
		"an include after the bound":  {"/etc/sudoers", "@include /etc/sudoers.x\n", "/etc/sudoers.x"},
		"an includedir after a bound": {"/etc/sudoers.d", "@includedir /etc/sudoers.d\n@includedir /etc/sudoers.e\n", "/etc/sudoers.e"},
	} {
		s := baseSys(t)
		s.files["/etc/sudoers"] = fakeFile{data: c.sudoers}
		s.files["/etc/sudoers.x"] = fakeFile{data: "# x\n"}
		s.dirs["/etc/sudoers.e"] = nil
		ctx, cancel := context.WithCancel(context.Background())
		cs := &cancelSys{fakeSys: s, at: c.at, cancel: cancel}
		k := &checkRun{cf: Config{Sys: cs}, c: &Collector{}, ctx: ctx}
		k.sudoersInputs("/etc/sudoers", 0)
		cancel()
		for _, p := range cs.read {
			if p == c.wantNotRead {
				t.Errorf("%s: %s was read after the bound", name, p)
			}
		}
		if o := k.c.Outcome(); o.Result != OutNotChecked || !contains(o.Reasons, "unparsed:sudoers_include") {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

// On Debian's libpam every include (@include, include, substack) opens a
// relative name in /etc/pam.d only: a file that is only in /usr/lib/pam.d is
// not found. Elsewhere `include` and `substack` search the three folders.
func TestIncludesLookOnlyInEtcPamDOnDebian(t *testing.T) {
	for name, c := range map[string]struct {
		line, release, want string
	}{
		"@include":             {"@include vt-extra", "ID=debian\n", OutNotChecked},
		"include":              {"auth include vt-extra", "ID=debian\n", OutNotChecked},
		"substack":             {"auth substack vt-extra", "ID=ubuntu\n", OutNotChecked},
		"include, not Debian":  {"auth include vt-extra", "ID=fedora\n", OutClear},
		"substack, not Debian": {"auth substack vt-extra", "ID=fedora\n", OutClear},
		"@include, not Debian": {"@include vt-extra", "ID=fedora\n", OutNotChecked},
	} {
		s := baseSys(t)
		s.files["/etc/os-release"] = fakeFile{data: c.release}
		s.files["/etc/pam.d/sudo"] = fakeFile{data: c.line + "\nauth required pam_unix.so\n"}
		s.files["/etc/pam.d/su"] = fakeFile{data: "auth required pam_unix.so\n"}
		s.files["/etc/pam.d/other"] = fakeFile{data: "auth required pam_unix.so\n"}
		s.files["/usr/lib/pam.d/vt-extra"] = fakeFile{data: "auth required pam_env.so\n"}
		if o := runCheck(t, s, nil); o.Result != c.want {
			t.Errorf("%s: %+v", name, o)
		}
	}
}

// pam_u2f's own configuration file, or a conf= argument, is not judged.
func TestPamU2fConfigIsNotJudged(t *testing.T) {
	for name, c := range map[string]struct {
		args string
		file bool
		want string
	}{"plain": {"", false, OutClear}, "conf file": {"", true, OutNotChecked}, "conf argument": {" conf=/x", false, OutNotChecked}} {
		s := baseSys(t)
		s.files["/etc/pam.d/sudo"] = fakeFile{data: "auth sufficient pam_u2f.so" + c.args + "\nauth required pam_unix.so\n"}
		if c.file {
			s.files["/etc/security/pam_u2f.conf"] = fakeFile{data: "x\n"}
		}
		if o := runCheck(t, s, nil); o.Result != c.want {
			t.Errorf("%s: %+v", name, o)
		}
	}
}
