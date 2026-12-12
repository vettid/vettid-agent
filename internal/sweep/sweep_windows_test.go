//go:build windows

package sweep

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
)

const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

// childArg makes this test binary a stand-in for a run's leftover
// process: "plain" waits; "strip" first removes Administrators from its
// token's list, then waits.
const childArg = "vettid-sweep-child"

func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == childArg && os.Args[2] == "service" {
		// Started by the service manager (ownedChild): serve until
		// stopped or ended.
		if err := svc.Run("", childService{}); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	if len(os.Args) == 3 && os.Args[1] == childArg {
		if os.Args[2] == "strip" {
			if err := stripAdmins(); err != nil {
				os.Exit(3)
			}
		}
		time.Sleep(2 * time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// stripAdmins sets this process's token's list to the owner and SYSTEM
// only, as a run's process may (the logon SID holds WRITE_DAC on its own
// token).
func stripAdmins() error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.WRITE_DAC|windows.READ_CONTROL, &tok); err != nil {
		return err
	}
	defer tok.Close()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;OW)(A;;GA;;;SY)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(windows.Handle(tok), windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func requireElevated(t *testing.T) {
	t.Helper()
	if os.Getenv(otherUserEnv) != "1" {
		t.Skipf("set %s=1 to make runner accounts (CI only)", otherUserEnv)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatalf("%s=1 needs an elevated (administrator) process", otherUserEnv)
	}
}

var (
	advapi                      = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW              = advapi.NewProc("LogonUserW")
	procCreateProcessWithTokenW = advapi.NewProc("CreateProcessWithTokenW")
)

func logonBatch(t *testing.T, name string, password []byte) windows.Token {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	dot, _ := windows.UTF16PtrFromString(".")
	p := make([]uint16, 0, len(password)+1)
	for _, c := range password {
		p = append(p, uint16(c))
	}
	p = append(p, 0)
	defer clear(p)
	var tok windows.Token
	if r, _, e := procLogonUserW.Call(uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		4 /* LOGON32_LOGON_BATCH */, 0, uintptr(unsafe.Pointer(&tok))); r == 0 {
		t.Fatalf("LogonUser: %v", e)
	}
	return tok
}

// testRunner makes a throwaway runner for slot 1 of a random pairing and
// signs it in; it returns its SID and its batch logon's token.
func testRunner(t *testing.T) (string, windows.Token) {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	pairing := "sw-" + hex.EncodeToString(b)
	acct, pw, err := runner.Create(pairing, 1)
	if err != nil {
		t.Fatalf("runner.Create: %v", err)
	}
	t.Cleanup(func() {
		if err := runner.Remove(pairing, 1); err != nil {
			t.Errorf("runner.Remove: %v", err)
		}
	})
	tok := logonBatch(t, acct.Name, pw)
	clear(pw)
	t.Cleanup(func() { tok.Close() })
	// The status reads each runner's SID from the local account database
	// only; it is the account's.
	sid, ok, err := runner.LocalSID(pairing, 1)
	if err != nil || !ok {
		t.Fatalf("runner.LocalSID: %v, %v", ok, err)
	}
	looked, _, _, err := windows.LookupSID("", acct.Name)
	if err != nil || !looked.Equals(sid) {
		t.Fatalf("runner.LocalSID %v, the account's SID %v (%v)", sid, looked, err)
	}
	return sid.String(), tok
}

// enablePrivilege enables name in this process's token.
func enablePrivilege(t *testing.T, name string) {
	t.Helper()
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	n, _ := windows.UTF16PtrFromString(name)
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, n, &luid); err != nil {
		t.Fatal(err)
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		t.Fatalf("enabling %s: %v", name, err)
	}
}

// childService is the test binary as a service: running until stopped.
type childService struct{}

func (childService) Execute(_ []string, reqs <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop}
	for c := range reqs {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			return false, 0
		}
	}
	return false, 0
}

// ownedChild starts exe as a throwaway service, which the service
// manager starts out of every job, and makes the runner (runnerSID) its
// owner: a process in no job whose owner is the runner's, which the
// sweep finds by its owner and ends. (The secondary logon service puts
// each process it starts as the runner in a job of its own, and this
// test's own process is in a job: neither allows breakaway.) It fails
// the test if the child is in a job.
func ownedChild(t *testing.T, exe, runnerSID string) child {
	t.Helper()
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Disconnect() })
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name := "vettid-sweeptest-" + hex.EncodeToString(b)
	s, err := m.CreateService(name, exe, mgr.Config{StartType: mgr.StartManual, ServiceType: windows.SERVICE_WIN32_OWN_PROCESS,
		DisplayName: name}, childArg, "service")
	if err != nil {
		t.Fatalf("creating the child's service: %v", err)
	}
	t.Cleanup(func() {
		_, _ = s.Control(svc.Stop)
		if err := s.Delete(); err != nil {
			t.Errorf("deleting the child's service: %v", err)
		}
		s.Close()
	})
	if err := s.Start(); err != nil {
		t.Fatalf("starting the child's service: %v", err)
	}
	var pid uint32
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		q, err := s.Query()
		if err != nil {
			t.Fatal(err)
		}
		if q.State == svc.Running && q.ProcessId != 0 {
			pid = q.ProcessId
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the child's service did not run: state %d", q.State)
		}
	}
	enablePrivilege(t, "SeDebugPrivilege")   // to open a SYSTEM process for its owner
	enablePrivilege(t, "SeRestorePrivilege") // to make another account the owner
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE|
		windows.WRITE_OWNER|windows.READ_CONTROL, false, pid)
	if err != nil {
		t.Fatalf("opening the child's service process: %v", err)
	}
	c := child{h: h, pid: pid}
	t.Cleanup(func() {
		_ = windows.TerminateProcess(c.h, 1)
		windows.CloseHandle(c.h)
	})
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(c.h, &created, &exit, &kernel, &user); err != nil {
		t.Fatal(err)
	}
	c.created = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	if js := jobState(c.h); js != InNoJob {
		t.Fatalf("no child is in no job: the service's child's job state is %v", js)
	}
	owner, err := windows.StringToSid(runnerSID)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetSecurityInfo(c.h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil); err != nil {
		t.Fatalf("making the runner the child's owner: %v", err)
	}
	if got := ownerOf(c.h); got != runnerSID {
		t.Fatalf("the child's owner: %q, want the runner's", got)
	}
	return c
}

// childImage copies this test binary to a folder the runner may read and
// run (the test binary's own folder is this user's).
func childImage(t *testing.T, runnerSID string) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(os.Getenv("SystemDrive")+`\`, "vettid-sweeptest-"+hex.EncodeToString(b))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// The children are ended by then; retry briefly while their image
		// is released.
		for i := 0; i < 50 && os.RemoveAll(dir) != nil; i++ {
			time.Sleep(100 * time.Millisecond)
		}
	})
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;" + runnerSID + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "child.exe")
	if err := os.WriteFile(exe, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return exe
}

// child is a runner process the test started.
type child struct {
	h       windows.Handle
	pid     uint32
	created uint64
}

func (c child) gone(within time.Duration) bool {
	ev, err := windows.WaitForSingleObject(c.h, uint32(within.Milliseconds()))
	return err == nil && ev == windows.WAIT_OBJECT_0
}

// startChild starts exe as the runner (tok), through the secondary logon
// service, in mode; the test ends it at cleanup if the sweep did not.
func startChild(t *testing.T, tok windows.Token, exe, mode string) child {
	t.Helper()
	app, _ := windows.UTF16PtrFromString(exe)
	cmd, _ := windows.UTF16FromString(fmt.Sprintf(`"%s" %s %s`, exe, childArg, mode))
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	create := func(flags uint32) error {
		if r, _, e := procCreateProcessWithTokenW.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(app)), uintptr(unsafe.Pointer(&cmd[0])),
			uintptr(flags), 0, uintptr(unsafe.Pointer(cwd)), uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi))); r == 0 {
			return e
		}
		return nil
	}
	// Out of the secondary logon service's job where it allows that, so
	// a child can be in no job at all.
	if err := create(windows.CREATE_NO_WINDOW | windows.CREATE_BREAKAWAY_FROM_JOB); err != nil {
		t.Logf("the %s child cannot break away from the secondary logon service's job: %v", mode, err)
		if err := create(windows.CREATE_NO_WINDOW); err != nil {
			t.Fatalf("CreateProcessWithTokenW: %v", err)
		}
	}
	windows.CloseHandle(pi.Thread)
	c := child{h: pi.Process, pid: pi.ProcessId}
	t.Cleanup(func() {
		_ = windows.TerminateProcess(c.h, 1)
		windows.CloseHandle(c.h)
	})
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(c.h, &created, &exit, &kernel, &user); err != nil {
		t.Fatal(err)
	}
	c.created = uint64(created.HighDateTime)<<32 | uint64(created.LowDateTime)
	// Let it start (and, in strip mode, strip its token's list).
	time.Sleep(time.Second)
	if c.gone(0) {
		var code uint32
		_ = windows.GetExitCodeProcess(c.h, &code)
		t.Fatalf("the %s child exited at once (code %d)", mode, code)
	}
	return c
}

// inJob puts c in a new job of the test's own.
func inJob(t *testing.T, c child) {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(job) })
	if err := windows.AssignProcessToJobObject(job, c.h); err != nil {
		t.Fatalf("AssignProcessToJobObject: %v", err)
	}
}

func pids(fs []Found) []uint32 {
	var out []uint32
	for _, f := range fs {
		out = append(out, f.PID)
	}
	return out
}

// TestSweepEndsLeftovers (elevated, real runner processes):
//   - a runner process in no job (found by its owner) is ended at the
//     first read, and so is one in a job that both reads leave out;
//   - one that removed Administrators from its token's list is found by
//     its owner and ended;
//   - one in a job that is not live is ended only once the second read of
//     the live jobs still leaves it out: a second read that lists it
//     keeps it;
//   - one in a live job is left alone;
//   - slot 1's crash record is cleared once its runner's leftovers are
//     ended.
func TestSweepEndsLeftovers(t *testing.T) {
	requireElevated(t)
	sid, tok := testRunner(t)
	exe := childImage(t, sid)
	plain := startChild(t, tok, exe, "plain")
	stripped := startChild(t, tok, exe, "strip")
	notLive := startChild(t, tok, exe, "plain")
	inJob(t, notLive)
	live := startChild(t, tok, exe, "plain")
	inJob(t, live)
	free := ownedChild(t, exe, sid)
	for name, c := range map[string]child{"plain": plain, "stripped": stripped} {
		if js := jobState(c.h); js != InNoJob {
			t.Logf("the %s child's job state through the secondary logon service: %v", name, js)
		}
	}
	recs := testRecords(t)
	if err := recs.Creating(1); err != nil {
		t.Fatal(err)
	}
	liveJob := Job{PID: live.pid, Created: live.created}
	reads := 0
	cfg := Config{
		Runners: map[string]int{sid: 1},
		Live: func() (Live, error) {
			reads++
			if reads == 2 { // the second read lists notLive: a live run's new child
				return Live{Jobs: []Job{liveJob, {PID: notLive.pid, Created: notLive.created}}, Held: []int{1}}, nil
			}
			return Live{Jobs: []Job{liveJob}, Held: []int{1}}, nil
		},
		Records: recs, CreateWait: 10 * time.Millisecond, CreateTries: 2,
	}
	rep, err := Sweep(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first sweep: %+v", rep)
	first := rep
	if reads < 2 {
		t.Errorf("the live jobs were read %d times, want a second read", reads)
	}
	if notLive.gone(0) {
		t.Error("the child in a job listed live by the second read was ended")
	}
	if live.gone(0) {
		t.Error("the child in a live job was ended")
	}
	for name, c := range map[string]child{"plain": plain, "stripped": stripped, "in no job": free} {
		if !c.gone(5 * time.Second) {
			t.Errorf("the %s child was not ended", name)
		}
		if !slices.Contains(pids(rep.Ended), c.pid) {
			t.Errorf("the %s child (%d) is not reported ended: %v", name, c.pid, pids(rep.Ended))
		}
	}
	// Both reads leave notLive out now: it is ended.
	reads = 0
	cfg.Live = func() (Live, error) { reads++; return Live{Jobs: []Job{liveJob}, Held: []int{1}}, nil }
	rep, err = Sweep(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("second sweep: %+v", rep)
	if reads < 2 || !notLive.gone(5*time.Second) || !slices.Contains(pids(rep.Ended), notLive.pid) {
		t.Errorf("the child in a job not live: reads %d, ended %v", reads, pids(rep.Ended))
	}
	if live.gone(0) {
		t.Error("the child in a live job was ended")
	}
	// The first sweep clears the record only if nothing keeps the slot: a
	// process the sweep cannot identify anywhere on the machine keeps
	// every slot, and the second sweep then clears it.
	has, err := recs.Has(1)
	switch {
	case err != nil:
		t.Errorf("slot 1's record after the sweeps: %v", err)
	case len(first.Unidentified) == 0 && (has || !slices.Equal(first.Cleared, []int{1})):
		t.Errorf("slot 1's record after the first sweep: there %v, cleared %v, kept %v", has, first.Cleared, first.Kept)
	case len(first.Unidentified) > 0 && first.Kept[1] == "":
		t.Errorf("slot 1's record with unidentified processes: kept %v", first.Kept)
	}
	t.Logf("looked at %d processes, %d could not be identified", rep.Listed, len(rep.Unidentified))
}

// testRecords is a records' folder owned by this account, standing in for
// the service's (the store checks its owner and list, not who reads it).
func testRecords(t *testing.T) *runslots.Records {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	r, err := runslots.NewRecords(filepath.Join(t.TempDir(), "records"), u.User.Sid.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// fakeRecords is a Recorder in memory.
type fakeRecords struct {
	has     map[int]bool
	marked  map[int]bool
	cleared []int
	hasErr  error
	markErr error
}

func (f *fakeRecords) Has(s int) (bool, error) {
	if f.hasErr != nil {
		return true, f.hasErr
	}
	return f.has[s], nil
}
func (f *fakeRecords) Marked(s int) (bool, error) {
	if f.markErr != nil {
		return true, f.markErr
	}
	return f.marked[s], nil
}
func (f *fakeRecords) Clear(s int) error {
	f.cleared = append(f.cleared, s)
	delete(f.has, s)
	return nil
}

// Without SeDebugPrivilege nothing is opened, ended or cleared: a slot
// with a record stays out of use, and a key mark is still reported.
func TestSweepWithoutDebug(t *testing.T) {
	orig := debugOn
	debugOn = func() error { return errors.New("SeDebugPrivilege is not held") }
	t.Cleanup(func() { debugOn = orig })
	recs := &fakeRecords{has: map[int]bool{1: true}, marked: map[int]bool{2: true}}
	reads := 0
	rep, err := Sweep(Config{
		Runners: map[string]int{"S-1-5-21-0-0-0-1001": 1, "S-1-5-21-0-0-0-1002": 2},
		Live:    func() (Live, error) { reads++; return Live{}, nil },
		Records: recs,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.NoDebug || rep.Kept[1] == "" || len(recs.cleared) != 0 || rep.Listed != 0 || reads != 0 {
		t.Errorf("without the privilege: %+v, cleared %v, live read %d times", rep, recs.cleared, reads)
	}
	if !slices.Equal(rep.Marked, []int{2}) {
		t.Errorf("the key marks: %v", rep.Marked)
	}
}

// noProcesses makes the sweep run with the privilege and no process at
// all (so only the records are swept).
func noProcesses(t *testing.T) {
	origDebug, origList := debugOn, listProcesses
	debugOn = func() error { return nil }
	listProcesses = func() ([]uint32, error) { return nil, nil }
	t.Cleanup(func() { debugOn, listProcesses = origDebug, origList })
}

// A record is cleared only while the service cannot be writing it: with
// the service stopped, or for a slot it holds out of use for that
// record. A slot it reports creating is waited for (and kept out of use
// while it still is); a slot it reports neither creating nor holding
// holds its own record, which is left alone; and a failed read of the
// live answer, or an unreadable record, clears nothing.
func TestSweepRecords(t *testing.T) {
	noProcesses(t)
	runners := map[string]int{"S-1-5-21-0-0-0-1001": 1, "S-1-5-21-0-0-0-1002": 2}
	sweepWith := func(recs *fakeRecords, live func() (Live, error)) Report {
		t.Helper()
		rep, err := Sweep(Config{Runners: runners, Records: recs, CreateWait: 10 * time.Millisecond, CreateTries: 3, Live: live})
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	recs := &fakeRecords{has: map[int]bool{1: true, 2: true}}
	reads := 0
	rep := sweepWith(recs, func() (Live, error) {
		reads++
		if reads < 3 {
			return Live{Creating: []int{2}, Held: []int{1}}, nil
		}
		delete(recs.has, 2) // the create finished; the service cleared its record
		return Live{Held: []int{1}}, nil
	})
	if !slices.Equal(recs.cleared, []int{1}) || len(rep.Kept) != 0 || rep.Degraded() {
		t.Errorf("slot 1 held, slot 2's create finishing: cleared %v, kept %v", recs.cleared, rep.Kept)
	}

	recs = &fakeRecords{has: map[int]bool{2: true}}
	rep = sweepWith(recs, func() (Live, error) { return Live{Creating: []int{2}}, nil })
	if len(recs.cleared) != 0 || rep.Kept[2] == "" || !rep.Degraded() {
		t.Errorf("a create still in progress: cleared %v, kept %v", recs.cleared, rep.Kept)
	}

	recs = &fakeRecords{has: map[int]bool{1: true, 2: true}}
	rep = sweepWith(recs, func() (Live, error) { return Live{}, nil })
	if len(recs.cleared) != 0 || len(rep.Kept) != 0 {
		t.Errorf("the service's own records (running, nothing held): cleared %v, kept %v", recs.cleared, rep.Kept)
	}

	recs = &fakeRecords{has: map[int]bool{1: true, 2: true}}
	rep = sweepWith(recs, func() (Live, error) { return Live{Stopped: true}, nil })
	if !slices.Equal(recs.cleared, []int{1, 2}) || len(rep.Kept) != 0 {
		t.Errorf("the service stopped: cleared %v, kept %v", recs.cleared, rep.Kept)
	}

	recs = &fakeRecords{has: map[int]bool{1: true}}
	rep = sweepWith(recs, func() (Live, error) { return Live{}, errors.New("the service does not answer") })
	if len(recs.cleared) != 0 || rep.Kept[1] == "" {
		t.Errorf("the live answer unreadable: cleared %v, kept %v", recs.cleared, rep.Kept)
	}

	recs = &fakeRecords{hasErr: errors.New("the record is a link")}
	rep = sweepWith(recs, func() (Live, error) { return Live{Stopped: true}, nil })
	if len(recs.cleared) != 0 || rep.Kept[1] == "" || rep.Kept[2] == "" {
		t.Errorf("an unreadable record: cleared %v, kept %v", recs.cleared, rep.Kept)
	}

	recs = &fakeRecords{markErr: errors.New("the mark is a folder")}
	rep = sweepWith(recs, func() (Live, error) { return Live{Stopped: true}, nil })
	if rep.MarkUnread[1] == "" || rep.MarkUnread[2] == "" || len(rep.Marked) != 0 || !rep.Degraded() {
		t.Errorf("an unreadable key mark: marked %v, unread %v", rep.Marked, rep.MarkUnread)
	}
	recs = &fakeRecords{marked: map[int]bool{2: true}}
	rep = sweepWith(recs, func() (Live, error) { return Live{Stopped: true}, nil })
	if !slices.Equal(rep.Marked, []int{2}) || !rep.Degraded() {
		t.Errorf("a key mark: marked %v, degraded %v", rep.Marked, rep.Degraded())
	}
}

// fakeProcs makes the sweep look at the given processes, by id, instead
// of the machine's (with the privilege). Each is a runner's, open with
// no handle: one the sweep would end it reports not ended ("could not
// be opened to end it"). It returns the ids inspected.
func fakeProcs(t *testing.T, ids []uint32, procs map[uint32]Proc) *[]uint32 {
	origDebug, origList, origInspect := debugOn, listProcesses, inspectProc
	var inspected []uint32
	debugOn = func() error { return nil }
	listProcesses = func() ([]uint32, error) { return ids, nil }
	inspectProc = func(id uint32, _ map[string]int) (*proc, bool) {
		inspected = append(inspected, id)
		p, ok := procs[id]
		if !ok {
			return nil, false // exited
		}
		return &proc{Proc: p, image: "leftover.exe", session: 1}, true
	}
	t.Cleanup(func() { debugOn, listProcesses, inspectProc = origDebug, origList, origInspect })
	return &inspected
}

func foundIDs(fs []Found) []uint32 {
	out := []uint32{}
	for _, f := range fs {
		out = append(out, f.PID)
	}
	slices.Sort(out)
	return out
}

// A sweep whose first read of the live jobs fails ends nothing, in a job
// or not, clears no record and keeps the slots; one whose second read
// fails ends what the first read alone decided (in no job) and keeps
// what waited on the second. A process it cannot open to end is
// reported not ended, never ended. A process in a job without its
// creation time is kept. The sweep never looks at itself, the idle
// process or System.
func TestSweepLiveFailsAndKeeps(t *testing.T) {
	self := uint32(os.Getpid())
	procs := map[uint32]Proc{
		10:   {PID: 10, Created: 1, Ident: Runner, Slot: 1, Job: InNoJob},
		11:   {PID: 11, Created: 2, Ident: Runner, Slot: 1, Job: InSomeJob},
		12:   {PID: 12, Created: 0, Ident: Runner, Slot: 2, Job: InSomeJob},
		13:   {PID: 13, Created: 3, Ident: NotRunner, Job: InNoJob},
		self: {PID: self, Created: 4, Ident: Runner, Slot: 1, Job: InNoJob},
	}
	inspected := fakeProcs(t, []uint32{0, 4, self, 10, 11, 12, 13, 14}, procs)
	runners := map[string]int{"S-1-5-21-0-0-0-1001": 1, "S-1-5-21-0-0-0-1002": 2}

	recs := &fakeRecords{has: map[int]bool{1: true}}
	reads := 0
	rep, err := Sweep(Config{Runners: runners, Records: recs, Live: func() (Live, error) {
		reads++
		return Live{}, errors.New("the service does not answer")
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Ended) != 0 || len(rep.NotEnded) != 0 || !slices.Equal(foundIDs(rep.Unsure), []uint32{10, 11, 12}) {
		t.Errorf("first read failed: ended %v, not ended %v, unsure %v", foundIDs(rep.Ended), foundIDs(rep.NotEnded), foundIDs(rep.Unsure))
	}
	if len(recs.cleared) != 0 || rep.Kept[1] == "" || rep.Kept[2] == "" || !rep.Degraded() {
		t.Errorf("first read failed: cleared %v, kept %v", recs.cleared, rep.Kept)
	}
	if !slices.Equal(*inspected, []uint32{10, 11, 12, 13, 14}) {
		t.Errorf("inspected %v: the sweep looked at itself, the idle process or System", *inspected)
	}
	if rep.Listed != 4 {
		t.Errorf("listed %d, want 4 (one exited)", rep.Listed)
	}

	reads = 0
	recs = &fakeRecords{has: map[int]bool{1: true}}
	rep, err = Sweep(Config{Runners: runners, Records: recs, Live: func() (Live, error) {
		reads++
		if reads == 1 {
			return Live{Held: []int{1}}, nil
		}
		return Live{}, errors.New("the service stopped answering")
	}})
	if err != nil {
		t.Fatal(err)
	}
	if reads < 2 {
		t.Errorf("the live jobs were read %d times", reads)
	}
	if len(rep.Ended) != 0 || !slices.Equal(foundIDs(rep.NotEnded), []uint32{10}) {
		t.Errorf("second read failed: ended %v, not ended %v, want 10 not ended (no handle to end it)", foundIDs(rep.Ended), foundIDs(rep.NotEnded))
	}
	if !slices.Equal(foundIDs(rep.Unsure), []uint32{11, 12}) {
		t.Errorf("second read failed: unsure %v, want 11 (waited on the second read) and 12 (no creation time)", foundIDs(rep.Unsure))
	}
	for _, f := range rep.NotEnded {
		if f.Why != "it could not be opened to end it" {
			t.Errorf("not ended %d: %q", f.PID, f.Why)
		}
	}
	if len(recs.cleared) != 0 || rep.Kept[1] == "" {
		t.Errorf("second read failed: cleared %v, kept %v", recs.cleared, rep.Kept)
	}
}

// On this machine, with no runner at all, the sweep ends nothing and
// reports how many processes it cannot identify (the count the spec owes
// for a clean machine).
func TestSweepCountsUnidentified(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("the sweep enables SeDebugPrivilege, which needs an elevated process")
	}
	rep, err := Sweep(Config{Runners: map[string]int{}, Live: func() (Live, error) { return Live{}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Ended) != 0 || len(rep.NotEnded) != 0 {
		t.Fatalf("with no runner, the sweep ended %v (not ended %v)", rep.Ended, rep.NotEnded)
	}
	t.Logf("looked at %d processes; %d could not be identified", rep.Listed, len(rep.Unidentified))
	for _, f := range rep.Unidentified {
		t.Logf("  unidentified: %d %q session %d", f.PID, f.Image, f.Session)
	}
}
