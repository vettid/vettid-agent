//go:build windows

package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// A shared folder: administrator-only, owned by Administrators, SYSTEM or
// TrustedInstaller; the agent folder may also let one service's account
// make a folder in it, nothing more, and no other account even that.
func TestSharedFolderAccess(t *testing.T) {
	const svc = "S-1-5-80-1-2-3-4-5"
	for _, c := range []struct {
		name  string
		sddl  string
		agent bool
		ok    bool
	}{
		{"made by the installer", sharedFolderSDDL, false, true},
		{"the agent folder as made", sharedFolderSDDL, true, true},
		{"a service may make its state folder", "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)(A;;0x1200ad;;;" + svc + ")", true, true},
		{"not in VettID itself", "O:BAD:P(A;OICI;FA;;;BA)(A;;0x1200ad;;;" + svc + ")", false, false},
		{"a service may not add files", "O:BAD:P(A;OICI;FA;;;BA)(A;;0x1200af;;;" + svc + ")", true, false},
		{"a service's entry may not be inherited", "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;0x1200ad;;;" + svc + ")", true, false},
		{"nor apply only to what is made in it", "O:BAD:P(A;OICI;FA;;;BA)(A;;0x1200ad;;;" + svc + ")(A;OICIIO;0x1200a9;;;" + svc + ")", true, false},
		{"ALL SERVICES may not make folders", "O:BAD:P(A;OICI;FA;;;BA)(A;;0x1200ad;;;S-1-5-80-0)", true, false},
		{"Users may not make folders", "O:BAD:P(A;OICI;FA;;;BA)(A;;0x1200ad;;;BU)", true, false},
		{"Users may not add files", "O:BAD:P(A;OICI;FA;;;BA)(A;;0x1200ab;;;BU)", false, false},
		{"Authenticated Users may change it", "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AU)", false, false},
		{"owned by a user", "O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;BA)", false, false},
		{"owned by a service", "O:" + svc + "D:P(A;OICI;FA;;;BA)", true, false},
		{"owned by SYSTEM", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false, true},
		{"CREATOR OWNER may change what is made in it", "O:BAD:P(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)", false, true},
		{"no access list", "O:BAD:NO_ACCESS_CONTROL", false, false},
	} {
		sd, err := windows.SecurityDescriptorFromString(c.sddl)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := sharedFolderAccess(sd, c.agent); (err == nil) != c.ok {
			t.Errorf("%s (agent %v): %v, want ok %v", c.name, c.agent, err, c.ok)
		}
	}
}

// checkSharedFolder on real folders: a missing one is os.ErrNotExist, a
// file or a link is refused, and one this test's account owns is refused.
func TestCheckSharedFolder(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSharedFolder(filepath.Join(dir, "missing"), false); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	f := filepath.Join(dir, "file")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkSharedFolder(f, false); !errors.Is(err, ErrSharedFolder) || !strings.Contains(err.Error(), "not a folder") {
		t.Errorf("a file: %v", err)
	}
	mine := filepath.Join(dir, "mine")
	if err := os.Mkdir(mine, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkSharedFolder(mine, true); !errors.Is(err, ErrSharedFolder) {
		t.Errorf("a folder of this account's: %v", err)
	}
	// A junction, which needs no privilege to make.
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, mine).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := checkSharedFolder(link, false); !errors.Is(err, ErrSharedFolder) || !strings.Contains(err.Error(), "link") {
		t.Errorf("a junction: %v", err)
	}
}

// The service's access list (the lead's call d): SYSTEM and Administrators
// as Windows gives them, service logon users may query it, the member may
// start it and query its status only, and INTERACTIVE has no entry.
func TestServiceSDDL(t *testing.T) {
	const member = "S-1-5-21-1-2-3-1001"
	sd, err := windows.SecurityDescriptorFromString(serviceSDDL(member))
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint32{}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("entry %d is of type %d", i, ace.Header.AceType)
		}
		got[(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()] = uint32(ace.Mask)
	}
	const (
		queryConfig, queryStatus, enumDeps, start, stop, pause, interrogate, userDefined = 0x1, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100
		readControl                                                                      = 0x20000
	)
	want := map[string]uint32{
		"S-1-5-18":     queryConfig | queryStatus | enumDeps | start | stop | pause | interrogate | userDefined | readControl,
		"S-1-5-32-544": 0xf01ff,
		"S-1-5-6":      queryConfig | queryStatus | enumDeps | interrogate | userDefined | readControl,
		member:         start | queryStatus,
	}
	if len(got) != len(want) {
		t.Fatalf("entries %v, want %v", got, want)
	}
	for sid, m := range want {
		if got[sid] != m {
			t.Errorf("%s: %#x, want %#x", sid, got[sid], m)
		}
	}
	if _, ok := got["S-1-5-4"]; ok {
		t.Error("INTERACTIVE has an entry")
	}
}

func TestMultiString(t *testing.T) {
	got := multiString("ab", "c")
	want := []uint16{'a', 'b', 0, 'c', 0, 0}
	if len(got) != len(want) {
		t.Fatalf("%v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%v, want %v", got, want)
		}
	}
}

// runSteps does each step in order; on a failure it undoes those done,
// last first, and names the step that failed and what could not be
// undone.
func TestRunSteps(t *testing.T) {
	var log []string
	mk := func(name string, fail, undoFail bool) step {
		return step{
			what: name,
			do: func() error {
				log = append(log, "do "+name)
				if fail {
					return errors.New("refused")
				}
				return nil
			},
			undo: func() error {
				log = append(log, "undo "+name)
				if undoFail {
					return errors.New("stuck")
				}
				return nil
			},
		}
	}
	if err := runSteps([]step{mk("a", false, false), mk("b", false, false)}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != "do a,do b" {
		t.Errorf("all done: %s", got)
	}
	log = nil
	noUndo := step{what: "n", do: func() error { log = append(log, "do n"); return nil }}
	err := runSteps([]step{mk("a", false, false), noUndo, mk("b", false, true), mk("c", true, false), mk("d", false, false)})
	if got := strings.Join(log, ","); got != "do a,do n,do b,do c,undo b,undo a" {
		t.Errorf("failed at c: %s", got)
	}
	if !errors.Is(err, ErrInstallFailed) || !strings.Contains(err.Error(), "c: refused") || !strings.Contains(err.Error(), "left: b (stuck)") || strings.Contains(err.Error(), "a (") {
		t.Errorf("failed at c: %v", err)
	}
	log = nil
	err = runSteps([]step{mk("a", false, false), mk("b", true, false)})
	if !strings.Contains(err.Error(), "b: refused; what it had made was undone") {
		t.Errorf("failed at b: %v", err)
	}
	// A step whose own cleanup failed: not "undone", and the steps
	// before it reported apart.
	own := step{what: "o", do: func() error { return withCleanup(errors.New("refused"), errors.New("in use")) }}
	err = runSteps([]step{mk("a", false, false), own})
	if s := err.Error(); strings.Contains(s, "what it had made was undone") || !strings.Contains(s, "so it is left: in use; the steps done before it were undone") {
		t.Errorf("own cleanup failed: %v", err)
	}
	err = runSteps([]step{own})
	if s := err.Error(); strings.Contains(s, "undone;") || strings.Contains(s, "was undone") || !strings.HasSuffix(s, "so it is left: in use") {
		t.Errorf("own cleanup failed, first step: %v", err)
	}
	err = runSteps([]step{mk("a", false, true), own})
	if s := err.Error(); !strings.Contains(s, "of the steps done before it, these could not be undone and are left: a (stuck)") {
		t.Errorf("both: %v", err)
	}
}

// withInstallSeams points Install's paths at a folder of the test's and
// fakes the service manager and the Event Log; it returns that folder's
// Program Files and ProgramData.
func withInstallSeams(t *testing.T) (pf, pd string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pf, pd = filepath.Join(dir, "pf"), filepath.Join(dir, "pd")
	oldKnown, oldCfg, oldSvc, oldSrc, oldSteps, oldLeft := knownFolder, configPath, serviceExists, eventSourceExists, installSteps, accountLeftovers
	t.Cleanup(func() {
		knownFolder, configPath, serviceExists, eventSourceExists, installSteps, accountLeftovers = oldKnown, oldCfg, oldSvc, oldSrc, oldSteps, oldLeft
	})
	accountLeftovers = func(string) (string, error) { return "", nil }
	oldLock := installLock
	t.Cleanup(func() { installLock = oldLock })
	installLock = func(string, bool) (func(bool) error, error) { return func(bool) error { return nil }, nil }
	knownFolder = func(*windows.KNOWNFOLDERID) (string, error) { return pf, nil }
	configPath = func(n string) (string, error) { return filepath.Join(pd, "VettID", "agent", n+".json"), nil }
	serviceExists = func(string) (bool, error) { return false, nil }
	eventSourceExists = func(string) (bool, error) { return false, nil }
	return pf, pd
}

// Install refuses, before any step, a name that is not a pairing's, and
// a name with a service, an event source, a configuration file or a
// program folder of its own; a check that fails refuses too.
func TestInstallPreflight(t *testing.T) {
	m := Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}
	ran := false
	setup := func(t *testing.T) (string, string) {
		pf, pd := withInstallSeams(t)
		ran = false
		installSteps = func(Options, *Installed) ([]step, error) {
			ran = true
			return nil, nil
		}
		return pf, pd
	}
	try := func(t *testing.T, name string, want error, what string) {
		t.Helper()
		_, err := Install(Options{Name: name, Member: m})
		if !errors.Is(err, want) || !strings.Contains(err.Error(), what) || ran {
			t.Errorf("%v (steps ran %v), want %v naming %q", err, ran, want, what)
		}
	}
	t.Run("not a pairing's name", func(t *testing.T) {
		setup(t)
		try(t, "COM1", ErrInstallFailed, "not a pairing's name")
	})
	t.Run("service", func(t *testing.T) {
		setup(t)
		serviceExists = func(name string) (bool, error) { return name == "vettid-agent-work", nil }
		try(t, "work", ErrInstalled, "the service vettid-agent-work exists")
	})
	t.Run("service unreadable", func(t *testing.T) {
		setup(t)
		serviceExists = func(string) (bool, error) { return false, errors.New("access denied") }
		try(t, "work", ErrInstallFailed, "access denied")
	})
	t.Run("event source", func(t *testing.T) {
		setup(t)
		eventSourceExists = func(name string) (bool, error) { return name == "vettid-agent-work", nil }
		try(t, "work", ErrInstalled, "the event source vettid-agent-work exists")
	})
	t.Run("configuration file", func(t *testing.T) {
		_, pd := setup(t)
		cfg := filepath.Join(pd, "VettID", "agent", "work.json")
		if err := os.MkdirAll(filepath.Dir(cfg), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfg, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		try(t, "work", ErrInstalled, cfg)
	})
	t.Run("program folder", func(t *testing.T) {
		pf, _ := setup(t)
		d := filepath.Join(pf, "VettID", "work")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		try(t, "work", ErrInstalled, d)
	})
	t.Run("a state folder left by an earlier install", func(t *testing.T) {
		_, pd := setup(t)
		d := filepath.Join(pd, "VettID", "agent", "work")
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		try(t, "work", ErrInstalled, d)
	})
	t.Run("the account's profile or rights left", func(t *testing.T) {
		setup(t)
		accountLeftovers = func(service string) (string, error) {
			if service != "vettid-agent-work" {
				t.Errorf("asked about %s", service)
			}
			return "a profile folder of the service's account exists", nil
		}
		try(t, "work", ErrInstalled, "a profile folder of the service's account exists")
	})
	t.Run("the account's leftovers unreadable", func(t *testing.T) {
		setup(t)
		accountLeftovers = func(string) (string, error) { return "", errors.New("LSA refused") }
		try(t, "work", ErrInstallFailed, "LSA refused")
	})
	t.Run("a shared folder this account made", func(t *testing.T) {
		_, pd := setup(t)
		if err := os.MkdirAll(filepath.Join(pd, "VettID"), 0o755); err != nil {
			t.Fatal(err)
		}
		try(t, "work", ErrSharedFolder, filepath.Join(pd, "VettID"))
	})
	t.Run("nothing there", func(t *testing.T) {
		setup(t)
		in, err := Install(Options{Name: "work", Member: m})
		if err != nil || !ran {
			t.Fatalf("%v, steps ran %v", err, ran)
		}
		if in.Service != "vettid-agent-work" || !strings.HasPrefix(in.ServiceSID, "S-1-5-80-") || filepath.Base(in.Program) != "vettid-agent.exe" ||
			filepath.Base(filepath.Dir(in.Program)) != "work" || filepath.Base(in.Config) != "work.json" {
			t.Errorf("%+v", in)
		}
	})
}

func TestNewPipeName(t *testing.T) {
	a, err := newPipeName("work")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newPipeName("work")
	if a == b || !strings.HasPrefix(a, "vettid-agent-work-") || len(a) != len("vettid-agent-work-")+32 {
		t.Errorf("%q, %q", a, b)
	}
}

// setFolderAccess grants the service's account its entry on the agent
// folder, that folder only, keeping the folder's other entries and
// changing nothing in the folders inside it; revoking removes that
// entry only. On a folder of this test's own.
func TestSetFolderAccess(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(dir, "agent")
	// The installer's access list, and this test's account, which owns it
	// (it can't make Administrators the owner unelevated) and may change it.
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := makeFolder(agent, strings.TrimPrefix(sharedFolderSDDL, "O:BA")+"(A;OICI;FA;;;"+u.User.Sid.String()+")", false); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(agent, "other")
	if err := os.Mkdir(child, 0o755); err != nil {
		t.Fatal(err)
	}
	read := func(p string) string {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	before, childBefore := read(agent), read(child)
	sid, _ := windows.StringToSid("S-1-5-80-1-2-3-4-5")
	if err := setFolderAccess(agent, sid, windows.GRANT_ACCESS); err != nil {
		t.Fatal(err)
	}
	granted := read(agent)
	if !strings.Contains(granted, "(A;;0x1200ad;;;S-1-5-80-1-2-3-4-5)") || !strings.HasPrefix(granted, "D:P") {
		t.Errorf("granted: %s", granted)
	}
	for _, e := range []string{"(A;OICI;FA;;;BA)", "(A;OICI;FA;;;SY)", "(A;OICI;0x1200a9;;;BU)"} {
		if !strings.Contains(granted, e) {
			t.Errorf("lost %s: %s", e, granted)
		}
	}
	if got := read(child); got != childBefore {
		t.Errorf("the folder inside changed: %s, was %s", got, childBefore)
	}
	if err := setFolderAccess(agent, sid, windows.REVOKE_ACCESS); err != nil {
		t.Fatal(err)
	}
	if got := read(agent); got != before {
		t.Errorf("revoked: %s, was %s", got, before)
	}
	// A junction is refused, not followed.
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, agent).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := setFolderAccess(link, sid, windows.GRANT_ACCESS); err == nil || !strings.Contains(err.Error(), "link") {
		t.Errorf("a junction: %v", err)
	}
}

// The real look for leftovers, with Windows' folder pointed at a folder
// of the test's: a profile folder of the service's name is found; a name
// with none, and no LSA account or profile entry, has nothing left.
func TestAccountLeftovers(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := knownFolder
	t.Cleanup(func() { knownFolder = old })
	knownFolder = func(*windows.KNOWNFOLDERID) (string, error) { return dir, nil }
	name := "vettid-agent-none" + strings.ToLower(filepath.Base(dir))
	if left, err := realAccountLeftovers(name); err != nil || left != "" {
		t.Errorf("nothing left: %q, %v", left, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "ServiceProfiles", name), 0o755); err != nil {
		t.Fatal(err)
	}
	if left, err := realAccountLeftovers(name); err != nil || !strings.Contains(left, "a profile folder of the service's account") {
		t.Errorf("a profile folder: %q, %v", left, err)
	}
}

// The configuration file: Administrators and SYSTEM change it, the member
// and the service's account read it, and no one else has an entry.
func TestConfigSDDL(t *testing.T) {
	const member, service = "S-1-5-21-1-2-3-1001", "S-1-5-80-1-2-3-4-5"
	sd, err := windows.SecurityDescriptorFromString(configSDDL(member, service))
	if err != nil {
		t.Fatal(err)
	}
	if owner, _, _ := sd.Owner(); owner == nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Errorf("owner %v", owner)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint32{}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		got[(*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()] = uint32(ace.Mask)
	}
	const all, read = 0x1f01ff, 0x120089
	want := map[string]uint32{"S-1-5-32-544": all, "S-1-5-18": all, member: read, service: read}
	if len(got) != len(want) {
		t.Fatalf("entries %v, want %v", got, want)
	}
	for sid, m := range want {
		if got[sid] != m {
			t.Errorf("%s: %#x, want %#x", sid, got[sid], m)
		}
	}
}

// Three restarts, then nothing: Windows repeats the last action for every
// failure after the list.
func TestRecoveryActions(t *testing.T) {
	if len(RecoveryActions) != 4 || RecoveryResetSeconds != 60 {
		t.Fatalf("%+v, reset %d", RecoveryActions, RecoveryResetSeconds)
	}
	for i, a := range RecoveryActions[:3] {
		if a.Type != mgr.ServiceRestart || a.Delay != time.Second {
			t.Errorf("action %d: %+v", i, a)
		}
	}
	if last := RecoveryActions[3]; last.Type != mgr.NoAction {
		t.Errorf("the last action %+v, want none", last)
	}
}

// realSteps' order: the program, the shared folders, the configuration,
// the event source, the service, then its account's LSA grant (undone
// first, before the service is deleted), then the service's handle closed.
func TestRealStepsOrder(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "vettid-agent.exe")
	if err := os.WriteFile(prog, []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	in := Installed{Service: "vettid-agent-work", ServiceSID: "S-1-5-80-1-2-3-4-5", ProgramDir: `C:\PF\VettID\work`,
		Program: `C:\PF\VettID\work\vettid-agent.exe`, Config: `C:\PD\VettID\agent\work.json`}
	steps, err := realSteps(Options{Name: "work", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, &in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"the program folder ", "the shared folder ", "the configuration file ", "the event source ",
		"the service ", "the service account's privilege ", "closing the service"}
	if len(steps) != len(want) {
		t.Fatalf("%d steps, want %d", len(steps), len(want))
	}
	for i, s := range steps {
		if !strings.HasPrefix(s.what, want[i]) || (s.undo == nil) != (i == len(want)-1) {
			t.Errorf("step %d: %q (undo %v), want %q", i, s.what, s.undo != nil, want[i])
		}
	}
	if _, err := realSteps(Options{Name: "work", Program: filepath.Join(dir, "missing.exe")}, &in); !errors.Is(err, ErrInstallFailed) {
		t.Errorf("a missing program: %v", err)
	}
}

func TestWithCleanup(t *testing.T) {
	base := errors.New("refused")
	if got := withCleanup(base, nil); got != base {
		t.Errorf("no cleanup error: %v", got)
	}
	got := withCleanup(base, errors.New("in use"))
	if !errors.Is(got, base) || got.Error() != "refused; and its own part could not all be undone, so it is left: in use" {
		t.Errorf("%v", got)
	}
}

// A %ProgramFiles%\VettID that a non-administrator may change is refused
// before anything is made in it.
func TestProgramStepRefusesWritableVettID(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vettid := filepath.Join(dir, "VettID")
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := makeFolder(vettid, "D:P(A;OICI;FA;;;"+u.User.Sid.String()+")(A;OICI;FA;;;BU)", true); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "vettid-agent.exe")
	if err := os.WriteFile(prog, []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	old, oldA := adminOnlyFolders, adminOnlyAncestors
	t.Cleanup(func() { adminOnlyFolders, adminOnlyAncestors = old, oldA })
	adminOnlyFolders = func(string) error { return nil }
	adminOnlyAncestors = func(string) error { return nil }
	in := Installed{Service: "vettid-agent-work", ServiceSID: "S-1-5-80-1-2-3-4-5", ProgramDir: filepath.Join(vettid, "work"),
		Config: filepath.Join(dir, "work.json")}
	steps, err := realSteps(Options{Name: "work", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, &in)
	if err != nil {
		t.Fatal(err)
	}
	if err := steps[0].do(); !errors.Is(err, ErrSharedFolder) || !strings.Contains(err.Error(), vettid) {
		t.Fatalf("do: %v", err)
	}
	if _, err := os.Lstat(in.ProgramDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the program folder was made: %v", err)
	}
	if _, err := os.Lstat(vettid); err != nil {
		t.Errorf("VettID, found, was removed: %v", err)
	}
}

// The real lock refuses a %ProgramData%\VettID a non-administrator may
// change, and Install gives that refusal the shared folder's text.
func TestInstallLockRefusesSharedFolder(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vettid := filepath.Join(dir, "VettID")
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := makeFolder(vettid, "D:P(A;OICI;FA;;;"+u.User.Sid.String()+")(A;OICI;FA;;;BU)", true); err != nil {
		t.Fatal(err)
	}
	_, lerr := realInstallLock(vettid, true)
	if !errors.Is(lerr, ErrSharedFolder) {
		t.Fatalf("the lock: %v", lerr)
	}
	if _, err := os.Lstat(filepath.Join(vettid, "install.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the lock file: %v", err)
	}
	withInstallSeams(t)
	installLock = func(string, bool) (func(bool) error, error) { return nil, lerr }
	_, err = Install(Options{Name: "work", Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, Program: `C:\x\vettid-agent.exe`})
	if !errors.Is(err, ErrSharedFolder) || Refusal(err, `PC\bob`) != Refusal(lerr, `PC\bob`) {
		t.Errorf("Install: %v", err)
	}
}
