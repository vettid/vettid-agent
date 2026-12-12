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

	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
)

const otherUserEnv = "VETTID_AGENT_TEST_OTHER_USER"

// childArg makes this test binary a stand-in for a run's leftover
// process: "plain" waits; "strip" first removes Administrators from its
// token's list, then waits.
const childArg = "vettid-sweep-child"

func TestMain(m *testing.M) {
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
	sid, _, _, err := windows.LookupSID("", acct.Name)
	if err != nil {
		t.Fatal(err)
	}
	return sid.String(), tok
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
//   - a runner process in no job is ended;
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
				return Live{Jobs: []Job{liveJob, {PID: notLive.pid, Created: notLive.created}}}, nil
			}
			return Live{Jobs: []Job{liveJob}}, nil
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
	for name, c := range map[string]child{"plain": plain, "stripped": stripped} {
		if !c.gone(5 * time.Second) {
			t.Errorf("the %s child was not ended", name)
		}
		if !slices.Contains(pids(rep.Ended), c.pid) {
			t.Errorf("the %s child (%d) is not reported ended: %v", name, c.pid, pids(rep.Ended))
		}
	}
	// Both reads leave notLive out now: it is ended.
	reads = 0
	cfg.Live = func() (Live, error) { reads++; return Live{Jobs: []Job{liveJob}}, nil }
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
}

func (f *fakeRecords) Has(s int) (bool, error) {
	if f.hasErr != nil {
		return true, f.hasErr
	}
	return f.has[s], nil
}
func (f *fakeRecords) Marked(s int) (bool, error) { return f.marked[s], nil }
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

// A record whose create the service reports in progress is waited for:
// once the service no longer reports it (and has cleared the record),
// the sweep clears nothing; while it still does, the slot stays out of
// use. A record with nothing left of its slot, and no create in
// progress, is cleared. (No process is swept here.)
func TestSweepRecords(t *testing.T) {
	origDebug, origList := debugOn, listProcesses
	debugOn = func() error { return nil }
	listProcesses = func() ([]uint32, error) { return nil, nil }
	t.Cleanup(func() { debugOn, listProcesses = origDebug, origList })
	runners := map[string]int{"S-1-5-21-0-0-0-1001": 1, "S-1-5-21-0-0-0-1002": 2}
	recs := &fakeRecords{has: map[int]bool{1: true, 2: true}}
	reads := 0
	rep, err := Sweep(Config{Runners: runners, Records: recs, CreateWait: 10 * time.Millisecond, CreateTries: 5,
		Live: func() (Live, error) {
			reads++
			if reads < 4 {
				return Live{Creating: []int{2}}, nil
			}
			delete(recs.has, 2) // the create finished; the service cleared its record
			return Live{}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(recs.cleared, []int{1}) || len(rep.Kept) != 0 {
		t.Errorf("a finished create: cleared %v, kept %v", recs.cleared, rep.Kept)
	}
	recs = &fakeRecords{has: map[int]bool{2: true}}
	rep, err = Sweep(Config{Runners: runners, Records: recs, CreateWait: 10 * time.Millisecond, CreateTries: 3,
		Live: func() (Live, error) { return Live{Creating: []int{2}}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs.cleared) != 0 || rep.Kept[2] == "" {
		t.Errorf("a create still in progress: cleared %v, kept %v", recs.cleared, rep.Kept)
	}
	recs = &fakeRecords{hasErr: errors.New("the record is a link")}
	rep, err = Sweep(Config{Runners: runners, Records: recs, Live: func() (Live, error) { return Live{}, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs.cleared) != 0 || rep.Kept[1] == "" || rep.Kept[2] == "" {
		t.Errorf("an unreadable record: cleared %v, kept %v", recs.cleared, rep.Kept)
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
