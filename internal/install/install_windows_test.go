//go:build windows

package install

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/admincheck"
	"github.com/vettid/vettid-agent/internal/runner"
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
	// A step that may have left something running: nothing is undone,
	// and each step done that has an undo is named as left.
	log = nil
	keeper := step{what: "starting it", do: func() error {
		log = append(log, "do starting it")
		return &keepError{err: errors.New("it stopped at once"), why: "it could not be confirmed stopped (timed out)"}
	}}
	err = runSteps([]step{mk("a", false, false), noUndo, mk("b", false, false), keeper, mk("d", false, false)})
	if got := strings.Join(log, ","); got != "do a,do n,do b,do starting it" {
		t.Errorf("kept: %s", got)
	}
	if !errors.Is(err, ErrInstallFailed) || !errors.Is(err, ErrInstallKept) || !strings.HasSuffix(err.Error(), "starting it: it stopped at once; nothing was undone, since it could not be confirmed stopped (timed out), so these are left: b; a") {
		t.Errorf("kept: %v", err)
	}
	// Its text never says to run it again: that is refused while what it
	// made is there.
	if text := Refusal(err, `PC\bob`); strings.Contains(text, "Run this again") || !strings.HasPrefix(text, "The connector could not be installed, and what it made is kept, since its service could not be confirmed stopped (starting it: it stopped at once;") {
		t.Errorf("kept, its text: %q", text)
	}
	// One undone still says to run it again.
	if err := runSteps([]step{mk("a", false, false), mk("b", true, false)}); errors.Is(err, ErrInstallKept) || !strings.Contains(Refusal(err, `PC\bob`), "Run this again") {
		t.Errorf("undone: %v", err)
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
	oldSID := runnerLocalSID
	t.Cleanup(func() { runnerLocalSID = oldSID })
	runnerLocalSID = func(string, int) (*windows.SID, bool, error) { return nil, false, nil }
	oldLock := installLock
	t.Cleanup(func() { installLock = oldLock })
	installLock = func(string, bool) (func(bool) error, error) { return func(bool) error { return nil }, nil }
	knownFolder = func(*windows.KNOWNFOLDERID) (string, error) { return pf, nil }
	useTestShortcutChecks(t)
	configPath = func(n string) (string, error) { return filepath.Join(pd, "VettID", "agent", n+".json"), nil }
	serviceExists = func(string) (bool, error) { return false, nil }
	eventSourceExists = func(string) (bool, error) { return false, nil }
	oldLeftCheck := removeLeftCheck
	t.Cleanup(func() { removeLeftCheck = oldLeftCheck })
	removeLeftCheck = func() (string, error) { return "", nil }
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
	// The Start menu's shared programs folder: missing, or refused by
	// the program folder's rule above it, is its own refusal, not a
	// failure to run again.
	t.Run("Start menu folder missing", func(t *testing.T) {
		pf, _ := setup(t)
		knownFolder = func(id *windows.KNOWNFOLDERID) (string, error) {
			if id == windows.FOLDERID_CommonPrograms {
				return "", syscall.Errno(0x80070002)
			}
			return pf, nil
		}
		try(t, "work", ErrProgramsMissing, "Windows has no path for it")
	})
	for _, e := range []error{ErrProgramsMissing, ErrProgramsPlace, ErrProgramsLink, ErrProgramsFolder} {
		t.Run("Start menu folder refused: "+e.Error(), func(t *testing.T) {
			setup(t)
			checkShortcutsParent = func(string) error { return fmt.Errorf("%w: x", e) }
			_, err := Install(Options{Name: "work", Member: m})
			if !errors.Is(err, e) || errors.Is(err, ErrInstallFailed) || ran {
				t.Errorf("%v (steps ran %v)", err, ran)
			}
		})
	}
	t.Run("service", func(t *testing.T) {
		setup(t)
		serviceExists = func(name string) (bool, error) { return name == "vettid-agent-work", nil }
		try(t, "work", ErrInstalled, "the service vettid-agent-work exists")
	})
	t.Run("a member-check service left that can't be removed", func(t *testing.T) {
		setup(t)
		removeLeftCheck = func() (string, error) {
			return "", errors.New("vettid-agent-member-check-0123456789abcdef: not the connector's member check, so it is left alone")
		}
		try(t, "work", ErrInstallFailed, "removing a member-check service an earlier install left: vettid-agent-member-check-0123456789abcdef")
	})
	t.Run("a refusal keeps the note of a check service still listed", func(t *testing.T) {
		setup(t)
		removeLeftCheck = func() (string, error) { return "still listed", nil }
		serviceExists = func(name string) (bool, error) { return name == "vettid-agent-work", nil }
		in, err := Install(Options{Name: "work", Member: m})
		if !errors.Is(err, ErrInstalled) || in.Note != "still listed" || in.Service != "" {
			t.Errorf("%+v, %v", in, err)
		}
	})
	t.Run("each install names a check service still listed once", func(t *testing.T) {
		setup(t)
		oldLeft, oldRemove := checkServicesLeft, removeLeftCheckService
		t.Cleanup(func() { checkServicesLeft, removeLeftCheckService = oldLeft, oldRemove })
		checkServicesLeft = func() ([]string, error) { return []string{"vettid-agent-member-check-x"}, nil }
		removeLeftCheckService = func(n string) (string, error) { return "still listed: " + n, nil }
		removeLeftCheck = RemoveMemberCheckService
		// Its own check removes leftovers again, as the token check does.
		installSteps = func(_ Options, in *Installed) ([]step, error) {
			return []step{{what: "the check", do: func() error {
				n, err := RemoveMemberCheckService()
				in.Note = joinNote(in.Note, n)
				if err != nil {
					return err
				}
				return errors.New("stopped here")
			}}}, nil
		}
		for i := 0; i < 2; i++ {
			in, err := Install(Options{Name: "work", Member: m})
			if err == nil || in.Note != "still listed: vettid-agent-member-check-x" {
				t.Errorf("install %d: %q, %v", i, in.Note, err)
			}
		}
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
	t.Run("a runner account's name taken", func(t *testing.T) {
		setup(t)
		other, _ := windows.StringToSid("S-1-5-21-1-2-3-2009")
		runnerLocalSID = func(n string, slot int) (*windows.SID, bool, error) { return other, slot == 2, nil }
		name, _ := runner.Name("work", 2)
		try(t, "work", ErrRunnerThere, "An account named "+name+" (S-1-5-21-1-2-3-2009) is on this computer. That is the name of one of this pairing's run accounts, and the connector doesn't take an account over. If it is a run account that an earlier install or uninstall of this pairing left, delete it: net user "+name+" /delete. If it isn't, give it another name. Then run this again.")
	})
	t.Run("a runner account unreadable", func(t *testing.T) {
		setup(t)
		runnerLocalSID = func(string, int) (*windows.SID, bool, error) { return nil, false, errors.New("SAM refused") }
		try(t, "work", ErrInstallFailed, "SAM refused")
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
// first, before the service is deleted), the run accounts (each recorded
// as it is made) and their entries, the Start menu's shortcuts, then the
// service's handle closed.
func TestRealStepsOrder(t *testing.T) {
	anySource(t)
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
	r1, _ := runner.Name("work", 1)
	r2, _ := runner.Name("work", 2)
	want := []string{"the program folder ", "the check of the member's own token", "the shared folder ", "the configuration file ", "the run configuration ", "the event source ",
		"the service ", "the service account's privilege ", "the runner account " + r1, "the scheduled-task deny entry for the run account " + r1,
		"the runner account " + r2, "the scheduled-task deny entry for the run account " + r2,
		"the Start menu shortcuts", "closing the service"}
	if len(steps) != len(want) {
		t.Fatalf("%d steps, want %d", len(steps), len(want))
	}
	for i, s := range steps {
		if !strings.HasPrefix(s.what, want[i]) || (s.undo == nil) != (i == 1 || i == len(want)-1) {
			t.Errorf("step %d: %q (undo %v), want %q", i, s.what, s.undo != nil, want[i])
		}
	}
	// The token check is of the member, by the program just installed,
	// and its refusal is marked as the member's.
	old := checkMemberToken
	t.Cleanup(func() { checkMemberToken = old })
	var asked []string
	checkMemberToken = func(m Member, program string) (string, error) {
		asked = append(asked, m.SID+" "+program)
		return "", ErrAdministrator
	}
	err = steps[1].do()
	var refused *memberRefused
	if !errors.As(err, &refused) || !errors.Is(err, ErrAdministrator) || strings.Join(asked, ";") != `S-1-5-21-1-2-3-1001 C:\PF\VettID\work\vettid-agent.exe` {
		t.Errorf("the token check: %v, asked %q", err, asked)
	}
	// With a hand-over, the service's first start is the last step before
	// its handle is closed, and has no undo of its own.
	in.Runners = nil
	steps, err = realSteps(Options{Name: "work", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog,
		SendRunners: func(string, [][]byte) (string, error) { return "", nil }}, &in)
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != len(want)+1 || steps[len(want)-1].what != "starting the service vettid-agent-work" || steps[len(want)-1].undo != nil {
		t.Errorf("with a hand-over: %d steps, %q", len(steps), steps[len(want)-1].what)
	}
	if _, err := realSteps(Options{Name: "work", Program: filepath.Join(dir, "missing.exe")}, &in); !errors.Is(err, ErrInstallFailed) {
		t.Errorf("a missing program: %v", err)
	}
}

// stepIndex is the index of the one step whose name starts with what.
func stepIndex(t *testing.T, steps []step, what string) int {
	t.Helper()
	at := -1
	for i, s := range steps {
		if strings.HasPrefix(s.what, what) {
			if at >= 0 {
				t.Fatalf("two steps named %q", what)
			}
			at = i
		}
	}
	if at < 0 {
		t.Fatalf("no step named %q", what)
	}
	return at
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
	anySource(t)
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

// A runner step: made, then signed on with its new password, which is
// kept for the hand-over; a refused sign-in wipes the password and
// removes the account, saying what its removal left; a refused Create
// removes nothing here; undo removes it, but only while its name has the
// SID Create gave it.
func TestRunnerStep(t *testing.T) {
	anySource(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "vettid-agent.exe")
	if err := os.WriteFile(prog, []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	oc, or, ol, os2, ow := runnerCreate, runnerRemove, runnerToken, runnerLocalSID, recordWrite
	t.Cleanup(func() { runnerCreate, runnerRemove, runnerToken, runnerLocalSID, recordWrite = oc, or, ol, os2, ow })
	// What has the SID goes once it names no account: none here.
	od, orr, osa := taskDenyRemove, runnerRights, sidAccount
	t.Cleanup(func() { taskDenyRemove, runnerRights, sidAccount = od, orr, osa })
	var undenyErr error
	taskDenyRemove = func(*windows.SID) error { return undenyErr }
	runnerRights = func(*windows.SID) error { return nil }
	sidAccount = func(*windows.SID) (string, bool, error) { return "", false, nil }
	madeSID, _ := windows.StringToSid("S-1-5-21-1-2-3-2001")
	otherSID, _ := windows.StringToSid("S-1-5-21-1-2-3-2002")
	var log []string
	var createErr, logonErr, removeErr, recordErr error
	// The record as each write leaves it: its slots.
	recordWrite = func(dir string, sids map[int]*windows.SID) error {
		if dir != `C:\PF\VettID\work` {
			t.Errorf("the record written in %s", dir)
		}
		var slots []string
		for slot := 1; slot <= runner.Slots; slot++ {
			if sids[slot] != nil {
				slots = append(slots, fmt.Sprint(slot))
			}
		}
		log = append(log, "record ["+strings.Join(slots, " ")+"]")
		return recordErr
	}
	var lastPW []byte
	nowSID := madeSID
	runnerCreate = func(n string, slot int) (*runner.Account, []byte, error) {
		log = append(log, fmt.Sprintf("create %s %d", n, slot))
		if createErr != nil {
			return nil, nil, createErr
		}
		lastPW = []byte(fmt.Sprintf("pw%d", slot))
		return &runner.Account{SID: madeSID}, lastPW, nil
	}
	runnerToken = func(n string, slot int, pw []byte) (windows.Token, error) {
		log = append(log, fmt.Sprintf("logon %s %d %s", n, slot, pw))
		return 0, logonErr
	}
	runnerRemove = func(n string, slot int, sid *windows.SID) error {
		log = append(log, fmt.Sprintf("remove %s %d", n, slot))
		if !sid.Equals(madeSID) {
			t.Errorf("removed by %v, not the SID made", sid)
		}
		return removeErr
	}
	runnerLocalSID = func(string, int) (*windows.SID, bool, error) { return nowSID, nowSID != nil, nil }
	mk := func() (step, *Installed) {
		in := &Installed{Service: "vettid-agent-work", ServiceSID: "S-1-5-80-1-2-3-4-5", ProgramDir: `C:\PF\VettID\work`,
			Program: `C:\PF\VettID\work\vettid-agent.exe`, Config: `C:\PD\VettID\agent\work.json`}
		steps, err := realSteps(Options{Name: "work", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, in)
		if err != nil {
			t.Fatal(err)
		}
		r2, _ := runner.Name("work", 2)
		return steps[stepIndex(t, steps, "the runner account "+r2)], in
	}
	name, _ := runner.Name("work", 2)
	s, in := mk()
	if err := s.do(); err != nil {
		t.Fatal(err)
	}
	// Recorded as soon as it is made, and off the record once removed.
	if got := strings.Join(log, ","); got != "create work 2,record [2],logon work 2 pw2" || len(in.runnerPasswords) != 1 || string(in.runnerPasswords[0]) != "pw2" {
		t.Errorf("made: %s, passwords %q", got, in.runnerPasswords)
	}
	log = nil
	if err := s.undo(); err != nil || strings.Join(log, ",") != "remove work 2,record []" {
		t.Errorf("undo: %v, %v", err, log)
	}
	// Its name now has another SID: not removed.
	log, nowSID = nil, otherSID
	if err := s.undo(); err == nil || !strings.Contains(err.Error(), "now has another SID") || len(log) != 0 {
		t.Errorf("undo, another SID: %v, %v", err, log)
	}
	// Gone already: the remover takes only the hidden list's entry off,
	// and what has the SID goes (none here).
	log, nowSID = nil, nil
	if err := s.undo(); err != nil || strings.Join(log, ",") != "remove work 2" {
		t.Errorf("undo, gone: %v, %v", err, log)
	}
	nowSID = madeSID
	log, logonErr = nil, errors.New("logon type not granted")
	s, in = mk()
	err = s.do()
	if err == nil || !strings.Contains(err.Error(), "it was made, but it could not sign in as a batch job") || !strings.Contains(err.Error(), "logon type not granted") ||
		strings.Join(log, ",") != "create work 2,record [2],logon work 2 pw2,remove work 2,record []" || len(in.runnerPasswords) != 0 {
		t.Errorf("a refused sign-in: %v, %v", err, log)
	}
	if string(lastPW) != "\x00\x00\x00" {
		t.Errorf("a refused sign-in left the password: %q", lastPW)
	}
	log, removeErr = nil, errors.New("in use")
	s, _ = mk()
	if err := s.do(); err == nil || !strings.Contains(err.Error(), "so it is left: removing the run account "+name+": in use") {
		t.Errorf("a refused sign-in, its removal failed: %v", err)
	}
	// A record that can't be written: the account made is removed again,
	// with no second write (the record never named it), no cleanup said
	// to be left, and no password kept.
	log, logonErr, removeErr, recordErr = nil, nil, nil, errors.New("disk full")
	s, in = mk()
	if err := s.do(); err == nil || !strings.Contains(err.Error(), "it was made, but the record of the run accounts' SIDs") || !strings.Contains(err.Error(), "disk full") ||
		strings.Contains(err.Error(), "could not be written again") || strings.Join(log, ",") != "create work 2,record [2],remove work 2" || len(in.runnerPasswords) != 0 {
		t.Errorf("a record not written: %v, %v", err, log)
	}
	if strings.Trim(string(lastPW), "\x00") != "" {
		t.Errorf("the password was not cleared: %q", lastPW)
	}
	// Its deny entries can't be taken off either: no record names it, and
	// that is what is said.
	log, undenyErr = nil, errors.New("a task file refused")
	s, _ = mk()
	if err := s.do(); err == nil || !strings.Contains(err.Error(), "could not all be taken off (a task file refused); no record of this install names its SID (the record of the run accounts' SIDs ") || strings.Contains(err.Error(), "keeps its SID") {
		t.Errorf("a record not written, deny entries left: %v", err)
	}
	undenyErr = nil
	// Removed again, but its record not written again: said, so an
	// uninstall removes what is left of it by the SID still recorded.
	log, recordErr = nil, nil
	s, _ = mk()
	if err := s.do(); err != nil {
		t.Fatal(err)
	}
	log, recordErr = nil, errors.New("disk full")
	if err := s.undo(); err == nil || !strings.Contains(err.Error(), "is removed, but the record of the run accounts' SIDs") || strings.Join(log, ",") != "remove work 2,record []" {
		t.Errorf("undo, the record not written again: %v, %v", err, log)
	}
	log, logonErr, removeErr, createErr, recordErr = nil, nil, nil, runner.ErrExists, nil
	s, _ = mk()
	if err := s.do(); !errors.Is(err, runner.ErrExists) || strings.Join(log, ",") != "create work 2" {
		t.Errorf("a refused Create: %v, %v", err, log)
	}
	// Create failed after making the account, and could not remove it:
	// the step's own cleanup failed, so the install never says "undone".
	createErr = &runner.HalfMadeError{Err: errors.New("hiding it failed"), Name: name, Remove: errors.New("in use")}
	s, _ = mk()
	err = runSteps([]step{s})
	if err == nil || strings.Contains(err.Error(), "was undone") || !strings.Contains(err.Error(), "hiding it failed") ||
		!strings.Contains(err.Error(), "so it is left: the run account "+name+", made but not removed again (in use)") {
		t.Errorf("a half-made account left: %v", err)
	}
}

// A failed hand-over keeps the install: Install returns what it made with
// ErrRunnersNotStored, releases the lock without removing anything, and
// wipes the runner passwords either way.
func TestInstallHandOver(t *testing.T) {
	withInstallSeams(t)
	oldH := handOver
	t.Cleanup(func() { handOver = oldH })
	pw := []byte("secret")
	var removed []bool
	installLock = func(string, bool) (func(bool) error, error) {
		return func(remove bool) error { removed = append(removed, remove); return nil }, nil
	}
	installSteps = func(_ Options, in *Installed) ([]step, error) {
		in.runnerPasswords = [][]byte{pw}
		return nil, nil
	}
	var got [][]byte
	handOver = func(o Options, in *Installed) error {
		got = in.runnerPasswords
		if string(got[0]) != "secret" {
			t.Errorf("handed %q", got[0])
		}
		return fmt.Errorf("%w: handing them over: the service refused them", ErrRunnersNotStored)
	}
	send := func(string, [][]byte) (string, error) { return "", nil }
	in, err := Install(Options{Name: "work", Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}, SendRunners: send})
	if !errors.Is(err, ErrRunnersNotStored) || errors.Is(err, ErrInstallFailed) || in.Service != "vettid-agent-work" {
		t.Fatalf("Install: %+v, %v", in, err)
	}
	if want := "The connector is installed, but it can't run programs yet: its run accounts' passwords could not be handed to its service (handing them over: the service refused them)."; !strings.HasPrefix(Refusal(err, `PC\bob`), want) {
		t.Errorf("text %q", Refusal(err, `PC\bob`))
	}
	if len(removed) != 1 || removed[0] {
		t.Errorf("the lock's release removed: %v", removed)
	}
	if string(pw) != "\x00\x00\x00\x00\x00\x00" {
		t.Errorf("the password was not wiped: %q", pw)
	}
	// Without SendRunners there is no hand-over.
	handOver = func(Options, *Installed) error { t.Error("handed over without SendRunners"); return nil }
	if _, err := Install(Options{Name: "work", Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}}); err != nil {
		t.Errorf("Install: %v", err)
	}
}

// A shared folder that can't be opened (another process holds it without
// sharing) was not checked: the install fails with the text that says to
// run it again, not the text that says the folder is unsafe, and the
// Windows error is kept.
func TestUncheckedSharedFolder(t *testing.T) {
	_, pd := withInstallSeams(t)
	installLock = realInstallLock
	vettid := filepath.Join(pd, "VettID")
	if err := os.MkdirAll(vettid, 0o755); err != nil {
		t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(vettid)
	h, err := windows.CreateFile(p, fileTraverse|windows.FILE_LIST_DIRECTORY, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if _, err := holdFolder(vettid, false); errors.Is(err, ErrSharedFolder) || !errors.Is(err, errFolderUnchecked) || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Errorf("holdFolder: %v", err)
	}
	_, err = Install(Options{Name: "work", Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"}})
	if errors.Is(err, ErrSharedFolder) || !errors.Is(err, ErrInstallFailed) || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("Install: %v", err)
	}
	if text := Refusal(err, `PC\bob`); !strings.HasPrefix(text, "The connector could not be installed (") || !strings.HasSuffix(text, "the reason in parentheses says which step failed.") {
		t.Errorf("text %q", text)
	}
}

// A folder that could not be read is errFolderUnchecked, never
// ErrSharedFolder; one that refuses an administrator its access, or is
// found unsafe, is ErrSharedFolder.
func TestFolderRefusal(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := windows.UTF16PtrFromString(dir)
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	// Access denied to an administrator is a folder that keeps
	// administrators out: unsafe, not a failure to retry.
	err = folderRefusal(dir, checkFolderHandle(h, false))
	if !errors.Is(err, ErrSharedFolder) || errors.Is(err, errFolderUnchecked) {
		t.Errorf("access denied: %v", err)
	}
	if err := folderRefusal(dir, fmt.Errorf("%w: %w", errFolderUnchecked, windows.ERROR_SHARING_VIOLATION)); !errors.Is(err, errFolderUnchecked) || errors.Is(err, ErrSharedFolder) {
		t.Errorf("unchecked: %v", err)
	}
	if err := folderRefusal(dir, errors.New("is owned by S-1-5-21-1-2-3-1001")); !errors.Is(err, ErrSharedFolder) || errors.Is(err, errFolderUnchecked) {
		t.Errorf("unsafe: %v", err)
	}
	if err := folderRefusal(dir, nil); err != nil {
		t.Errorf("checked: %v", err)
	}
}

// The hand-over's outcomes: delivered; refused or undelivered (held);
// written with its answer lost, then asked again: stored (done), absent
// (held), or no answer (unknown). The service is stopped after each, and
// a stop that fails is noted whatever the outcome.
func TestHandOverOutcomes(t *testing.T) {
	oldStart, oldStop := serviceStart, serviceStop
	t.Cleanup(func() { serviceStart, serviceStop = oldStart, oldStop })
	lost := fmt.Errorf("reading its answer: %w: EOF", ErrHandOverNoAnswer)
	for _, c := range []struct {
		name               string
		send               error
		stored             *bool
		queryErr, startErr error
		stopErr            error
		want               error
		text, note         string
	}{
		{name: "delivered"},
		{name: "delivered, the stop refused", stopErr: errors.New("access denied"), note: "could not be stopped after the hand-over (access denied)"},
		{name: "refused", send: errors.New("the service refused the runner passwords"), want: ErrRunnersNotStored, text: "handing them over: the service refused"},
		{name: "refused, the stop refused", send: errors.New("refused"), stopErr: errors.New("timed out"), want: ErrRunnersNotStored, note: "could not be stopped after the hand-over (timed out)"},
		{name: "lost, stored", send: lost, stored: ptr(true), note: "asked again, it holds the run accounts' passwords"},
		{name: "lost, absent", send: lost, stored: ptr(false), want: ErrRunnersNotStored, text: "asked again, it holds none"},
		{name: "lost, the query failed", send: lost, stored: ptr(false), queryErr: errors.New("pipe busy"), want: ErrRunnersUnknown, text: "asking it again: pipe busy"},
		{name: "lost, it can't be started again", send: lost, stored: ptr(true), startErr: errors.New("it stopped at once"), want: ErrRunnersUnknown, text: "asking it again: it stopped at once"},
		{name: "lost, its start fails beside its state folder", send: lost, stored: ptr(true),
			startErr: withCleanup(errors.New("it stopped at once"), errors.New("its state folder X")), want: ErrRunnersUnknown, text: "asking it again: it stopped at once"},
		{name: "lost, no way to ask", send: lost, want: ErrRunnersUnknown, text: "no way to ask it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stops := 0
			serviceStart = func(_ *Installed, held windows.Handle) error {
				if held != 0 {
					t.Errorf("the re-ask started it on the install's handle %#x", held)
				}
				return c.startErr
			}
			serviceStop = func(name string) error {
				if name != "vettid-agent-work" {
					t.Errorf("stopped %s", name)
				}
				stops++
				return c.stopErr
			}
			o := Options{Name: "work", SendRunners: func(n string, pws [][]byte) (string, error) {
				if n != "work" || len(pws) != 2 {
					t.Errorf("sent %s, %d", n, len(pws))
				}
				return "", c.send
			}}
			if c.stored != nil {
				o.RunnersStored = func(string) (bool, error) { return *c.stored, c.queryErr }
			}
			in := &Installed{Service: "vettid-agent-work", runnerPasswords: [][]byte{[]byte("a"), []byte("b")}}
			err := realHandOver(o, in)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) || c.text != "" && !strings.Contains(fmt.Sprint(err), c.text) {
				t.Errorf("%v, want %v with %q", err, c.want, c.text)
			}
			if strings.Contains(fmt.Sprint(err), "could not all be undone") {
				t.Errorf("a kept install's error speaks of an undo: %v", err)
			}
			if c.want == ErrRunnersNotStored && errors.Is(err, ErrRunnersUnknown) || c.want == ErrRunnersUnknown && errors.Is(err, ErrRunnersNotStored) {
				t.Errorf("both outcomes: %v", err)
			}
			if stops != 1 || (c.note == "") != (in.Note == "") || !strings.Contains(in.Note, c.note) {
				t.Errorf("stops %d, note %q, want %q", stops, in.Note, c.note)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// An unknown hand-over keeps the install, as a held one does.
func TestInstallKeepsUnknownHandOver(t *testing.T) {
	withInstallSeams(t)
	oldH := handOver
	t.Cleanup(func() { handOver = oldH })
	var removed []bool
	installLock = func(string, bool) (func(bool) error, error) {
		return func(remove bool) error { removed = append(removed, remove); return nil }, nil
	}
	installSteps = func(Options, *Installed) ([]step, error) { return nil, nil }
	handOver = func(Options, *Installed) error { return fmt.Errorf("%w: lost", ErrRunnersUnknown) }
	in, err := Install(Options{Name: "work", Member: Member{Name: `PC\bob`, SID: "S-1-5-21-1-2-3-1001"},
		SendRunners: func(string, [][]byte) (string, error) { return "", nil }})
	if !errors.Is(err, ErrRunnersUnknown) || in.Service == "" || len(removed) != 1 || removed[0] {
		t.Errorf("%+v, %v, removed %v", in, err, removed)
	}
	if text := Refusal(err, `PC\bob`); !strings.HasPrefix(text, "The connector is installed, but whether its run accounts' passwords reached its service is not known (lost).") {
		t.Errorf("text %q", text)
	}
}

// A shared folder that refuses an administrator (here, the test's own
// account, even as its owner) keeps administrators out: it is unsafe,
// not a failure to retry.
func TestSharedFolderRefusingAccess(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	shut := filepath.Join(dir, "VettID")
	// OWNER RIGHTS (OW) with no rights takes the owner's implicit ones.
	if _, err := makeFolder(shut, "D:P(D;;FA;;;"+u.User.Sid.String()+")(A;;0;;;OW)", true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		err  error
	}{
		{"checkSharedFolder", checkSharedFolder(shut, false)},
		{"holdFolder", func() error {
			h, err := holdFolder(shut, false)
			if err == nil {
				windows.CloseHandle(h)
			}
			return err
		}()},
	} {
		if !errors.Is(c.err, ErrSharedFolder) || errors.Is(c.err, errFolderUnchecked) {
			t.Errorf("%s: %v", c.name, c.err)
		}
	}
}

// A descriptor whose owner can't be read was not checked; one with a NULL
// access list, or none (anyone may change it), was, and is unsafe.
func TestSharedFolderAccessUnreadable(t *testing.T) {
	for _, agent := range []bool{false, true} {
		noOwner, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
		if err := sharedFolderAccess(noOwner, agent); !errors.Is(err, errFolderUnchecked) || !errors.Is(err, admincheck.ErrUnreadable) {
			t.Errorf("agent %v, no owner: %v", agent, err)
		}
		for _, s := range []string{"O:BAD:NO_ACCESS_CONTROL", "O:BA"} {
			sd, _ := windows.SecurityDescriptorFromString(s)
			if err := sharedFolderAccess(sd, agent); err == nil || errors.Is(err, errFolderUnchecked) {
				t.Errorf("agent %v, %s: %v", agent, s, err)
			}
		}
		if err := folderRefusal(`C:\ProgramData\VettID`, sharedFolderAccess(noOwner, agent)); errors.Is(err, ErrSharedFolder) {
			t.Errorf("agent %v, no owner, the refusal: %v", agent, err)
		}
	}
}

// Each run account's scheduled-task deny entry is added by the SID made,
// right after the account, and taken off by that SID after the account
// is removed, by the account's undo; one that can't be added undoes
// both.
func TestTaskDenyStep(t *testing.T) {
	anySource(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "vettid-agent.exe")
	if err := os.WriteFile(prog, []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	oc, or, ol, os2, oa, od := runnerCreate, runnerRemove, runnerToken, runnerLocalSID, taskDenyAdd, taskDenyRemove
	ow, osa, orr := recordWrite, sidAccount, runnerRights
	var log []string
	var addErr, removeErr, undenyErr, rightsErr, lookupErr error
	// removeSlot: the slot whose removal fails with removeErr; renamed,
	// a slot whose SID names an account (by that name) after its
	// removal; absent, a slot whose name is gone before the undo.
	removeSlot, renamed, absent := 1, map[int]string{}, map[int]bool{}
	ok := taskDenyAddKeeping
	t.Cleanup(func() { sidAccount, runnerRights, taskDenyAddKeeping = osa, orr, ok })
	// entries: the deny entries each slot's SID has, as the real add and
	// remove leave them; a failed add leaves what it made (AddForKeeping).
	entries := map[int]int{}
	recordWrite = func(_ string, m map[int]*windows.SID) error {
		log = append(log, fmt.Sprintf("record %d", len(m)))
		return nil
	}
	t.Cleanup(func() {
		recordWrite = ow
		runnerCreate, runnerRemove, runnerToken, runnerLocalSID, taskDenyAdd, taskDenyRemove = oc, or, ol, os2, oa, od
	})
	sids := map[int]*windows.SID{}
	for slot, s := range map[int]string{1: "S-1-5-21-1-2-3-2001", 2: "S-1-5-21-1-2-3-2002"} {
		sids[slot], _ = windows.StringToSid(s)
	}
	runnerCreate = func(n string, slot int) (*runner.Account, []byte, error) {
		log = append(log, fmt.Sprintf("create %d", slot))
		return &runner.Account{SID: sids[slot]}, []byte("pw"), nil
	}
	// A real token (this process's), so the deny step's close is real.
	toks := map[int]windows.Token{}
	runnerToken = func(_ string, slot int, _ []byte) (windows.Token, error) {
		var tk windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tk); err != nil {
			t.Fatal(err)
		}
		toks[slot] = tk
		return tk, nil
	}
	runnerLocalSID = func(_ string, slot int) (*windows.SID, bool, error) {
		if absent[slot] {
			return nil, false, nil
		}
		return sids[slot], true, nil
	}
	runnerRemove = func(_ string, slot int, _ *windows.SID) error {
		log = append(log, fmt.Sprintf("remove %d", slot))
		if slot == removeSlot {
			return removeErr
		}
		return nil
	}
	slotOf := func(sid *windows.SID) int {
		for slot, s := range sids {
			if s.Equals(sid) {
				return slot
			}
		}
		return 0
	}
	sidAccount = func(sid *windows.SID) (string, bool, error) {
		if slotOf(sid) == 1 && lookupErr != nil {
			return "", false, lookupErr
		}
		if now, ok := renamed[slotOf(sid)]; ok {
			return now, true, nil
		}
		return "", false, nil
	}
	runnerRights = func(sid *windows.SID) error {
		log = append(log, fmt.Sprintf("unright %d", slotOf(sid)))
		if slotOf(sid) == 1 {
			return rightsErr
		}
		return nil
	}
	taskDenyAddKeeping = func(sid *windows.SID, tok windows.Token) error {
		log = append(log, fmt.Sprintf("deny %d", slotOf(sid)))
		entries[slotOf(sid)]++
		if tok == 0 || tok != toks[slotOf(sid)] {
			t.Errorf("slot %d's deny step got the token %v, not its logon's %v", slotOf(sid), tok, toks[slotOf(sid)])
		}
		if slotOf(sid) == 2 {
			return addErr
		}
		return nil
	}
	taskDenyRemove = func(sid *windows.SID) error {
		log = append(log, fmt.Sprintf("undeny %d", slotOf(sid)))
		if slotOf(sid) == 1 && undenyErr != nil {
			return undenyErr
		}
		entries[slotOf(sid)] = 0
		return nil
	}
	in := &Installed{Service: "vettid-agent-work", ServiceSID: "S-1-5-80-1-2-3-4-5", ProgramDir: `C:\PF\VettID\work`,
		Program: `C:\PF\VettID\work\vettid-agent.exe`, Config: `C:\PD\VettID\agent\work.json`}
	steps, err := realSteps(Options{Name: "work", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, in)
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := runner.Name("work", 1)
	first := stepIndex(t, steps, "the runner account "+r1)
	runnerSteps := steps[first : first+4]
	if err := runSteps(runnerSteps); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != "create 1,record 1,deny 1,create 2,record 2,deny 2" {
		t.Errorf("made: %s", got)
	}
	// Undone: each account, then its deny entries and rights by its SID
	// once it names no account, then the record without it. The deny
	// step itself takes nothing off.
	log, addErr = nil, errors.New("access denied")
	err = runSteps(runnerSteps)
	if !strings.Contains(fmt.Sprint(err), "the scheduled-task deny entry for the run account") || !strings.Contains(fmt.Sprint(err), "access denied") {
		t.Errorf("a refused deny: %v", err)
	}
	// (The steps are run again each time: what the record held before
	// is not compared.)
	undone := func() string { s := strings.Join(log, ","); return s[strings.Index(s, ",deny 2,")+1:] }
	if got := undone(); got != "deny 2,remove 2,undeny 2,unright 2,record 1,remove 1,undeny 1,unright 1,record 0" {
		t.Errorf("a refused deny, undone: %s", got)
	}
	r1name, _ := runner.Name("work", 1)
	r2name, _ := runner.Name("work", 2)
	record := filepath.Join(`C:\PF\VettID\work`, sidRecordName)
	// An account that can't be removed keeps its deny entries and rights.
	log, removeErr = nil, errors.New("in use")
	err = runSteps(runnerSteps)
	if got := undone(); got != "deny 2,remove 2,undeny 2,unright 2,record 1,remove 1" || !strings.Contains(fmt.Sprint(err), "in use") {
		t.Errorf("an account not removed: %v, %s", err, got)
	}
	// The same slot: its deny step fails part way, then its removal is
	// refused: the account stays with what the add made.
	log, removeSlot, entries = nil, 2, map[int]int{}
	err = runSteps(runnerSteps)
	if got := undone(); got != "deny 2,remove 2,remove 1,undeny 1,unright 1,record 1" || !strings.Contains(fmt.Sprint(err), "removing the run account "+r2name+": in use") || entries[2] == 0 {
		t.Errorf("deny and removal refused on one slot: %v, %s, entries %v", err, got, entries)
	}
	removeSlot, removeErr = 1, nil
	// Rights left on a deleted account's SID keep it in the record.
	log, rightsErr = nil, errors.New("LSA refused")
	err = runSteps(runnerSteps)
	if got := undone(); got != "deny 2,remove 2,undeny 2,unright 2,record 1,remove 1,undeny 1,unright 1" ||
		!strings.Contains(fmt.Sprint(err), "the run account "+r1name+" is removed, but its rights could not all be taken off (LSA refused); the record of the run accounts' SIDs "+record+" keeps its SID, so that uninstall takes them off") {
		t.Errorf("rights left: %v, %s", err, got)
	}
	rightsErr = nil
	// Deny entries that can't be taken off after the account keep its SID
	// in the record, for uninstall; its rights are still taken off.
	log, undenyErr = nil, errors.New("a task file refused")
	err = runSteps(runnerSteps)
	if got := undone(); got != "deny 2,remove 2,undeny 2,unright 2,record 1,remove 1,undeny 1,unright 1" ||
		!strings.Contains(fmt.Sprint(err), "the run account "+r1name+" is removed, but its scheduled-task deny entries could not all be taken off (a task file refused); the record of the run accounts' SIDs "+record+" keeps its SID, so that uninstall takes them off") {
		t.Errorf("deny entries left: %v, %s", err, got)
	}
	undenyErr = nil
	// Renamed before the remover opens its name: nothing more is taken
	// off it, and the record keeps it, for uninstall to name.
	log, renamed[1] = nil, `PC\other`
	err = runSteps(runnerSteps)
	if got := undone(); got != "deny 2,remove 2,undeny 2,unright 2,record 1,remove 1" ||
		!strings.Contains(fmt.Sprint(err), "the run account "+r1name+" (S-1-5-21-1-2-3-2001) is now named PC\\other, so it was left as it is, with its rights and scheduled-task deny entries; the record of the run accounts' SIDs "+record+" keeps its SID, so that uninstall names it") {
		t.Errorf("renamed: %v, %s", err, got)
	}
	delete(renamed, 1)
	// Its lookup fails: nothing taken off, the record keeps it.
	log, lookupErr = nil, errors.New("RPC server unavailable")
	err = runSteps(runnerSteps)
	if got := undone(); got != "deny 2,remove 2,undeny 2,unright 2,record 1,remove 1" || !strings.Contains(fmt.Sprint(err), "whether it is deleted could not be looked up (RPC server unavailable)") {
		t.Errorf("lookup fails: %v, %s", err, got)
	}
	lookupErr = nil
	// Deleted from outside before the undo: what has its SID still goes.
	log, addErr = nil, nil
	err = runSteps(runnerSteps)
	absent[1] = true
	log = nil
	if e := runnerSteps[0].undo(); e != nil {
		t.Errorf("gone before the undo: %v", e)
	}
	if got := strings.Join(log, ","); got != "remove 1,undeny 1,unright 1,record 1" {
		t.Errorf("gone before the undo: %s", got)
	}
}

// A step's left names what it made in the lists of what is left: kept,
// and not undone.
func TestStepLeftNames(t *testing.T) {
	made := step{what: "the entries", do: func() error { return nil }, undo: func() error { return errors.New("refused") },
		left: func() string { return "the entries for S-1-5-21-1-2-3-1001" }}
	keep := step{what: "starting it", do: func() error {
		return &keepError{err: errors.New("it stopped at once"), why: "it could not be confirmed stopped"}
	}}
	if err := runSteps([]step{made, keep}); !errors.Is(err, ErrInstallKept) || !strings.HasSuffix(err.Error(), "these are left: the entries for S-1-5-21-1-2-3-1001") {
		t.Errorf("kept: %v", err)
	}
	fail := step{what: "the next", do: func() error { return errors.New("refused") }}
	if err := runSteps([]step{made, fail}); !strings.Contains(err.Error(), "are left: the entries for S-1-5-21-1-2-3-1001 (refused)") {
		t.Errorf("not undone: %v", err)
	}
}

// anySource lets realSteps read the program from a test's own folder:
// the check that its folder is one only an administrator can change is
// TestRealStepsSource's.
func anySource(t *testing.T) {
	saved := sourceCheck
	sourceCheck = func(string) error { return nil }
	t.Cleanup(func() { sourceCheck = saved })
}

// Install reads its program only from a folder only an administrator can
// change: a folder the check refuses stops it before any step.
func TestRealStepsSource(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, programName)
	writeFiles(t, dir, map[string]string{programName: "program"})
	saved := sourceCheck
	t.Cleanup(func() { sourceCheck = saved })
	var checked string
	sourceCheck = func(d string) error { checked = d; return errors.New("the Users group may write it") }
	in := Installed{ServiceSID: "S-1-5-80-1", ProgramDir: filepath.Join(dir, "VettID", "work"), Config: filepath.Join(dir, "agent", "work", "config.json")}
	steps, err := realSteps(Options{Name: "work", Member: Member{SID: "S-1-5-21-1-2-3-1001"}, Program: prog}, &in)
	if !errors.Is(err, ErrInstallFailed) || !strings.Contains(err.Error(), "only an administrator can change") || !strings.Contains(err.Error(), "may write it") || steps != nil {
		t.Errorf("%d steps, %v", len(steps), err)
	}
	if !strings.EqualFold(checked, dir) {
		t.Errorf("checked %q, not the program's folder %q", checked, dir)
	}
}
