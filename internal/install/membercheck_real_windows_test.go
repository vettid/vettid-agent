//go:build windows

package install

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// serviceBinaryEnv names the vettid-agent program the check service runs
// (CI builds it).
const serviceBinaryEnv = "VETTID_AGENT_TEST_SERVICE_BINARY"

// holdArgs makes the check wait a minute before checking (the runtest
// build's --test-hold).
const holdArgs = " --test-hold 1m"

// makeLeftover creates a check service as an interrupted install would
// leave it, for bin with args added to its command line, under a name
// of its own, and returns the name. It is started if start is set, and
// waited for until running (with a hold in args, it stays so).
func makeLeftover(t *testing.T, bin, sid, args string, start bool) string {
	t.Helper()
	return makeService(t, `"`+bin+`" member-check --sid `+sid+args, start)
}

// makeService creates a service named as a check is, running cmdline as
// LocalSystem, started if start is set.
func makeService(t *testing.T, cmdline string, start bool) string {
	t.Helper()
	return makeServiceAs(t, cmdline, windows.SERVICE_WIN32_OWN_PROCESS, "", start)
}

// makeServiceAs is makeService of type typ, as account ("": LocalSystem).
func makeServiceAs(t *testing.T, cmdline string, typ uint32, account string, start bool) string {
	t.Helper()
	name, err := newCheckName()
	if err != nil {
		t.Fatal(err)
	}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(m)
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	var acct *uint16
	if account != "" {
		acct = u(account)
	}
	h, err := windows.CreateService(m, u(name), u("left"), windows.SERVICE_ALL_ACCESS,
		typ, windows.SERVICE_DEMAND_START, windows.SERVICE_ERROR_NORMAL,
		u(cmdline), nil, nil, nil, acct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(h)
	if start {
		if err := windows.StartService(h, 0, nil); err != nil {
			t.Fatal(err)
		}
		for i := 0; ; i++ {
			st, err := queryStatus(h)
			if err != nil {
				t.Fatal(err)
			}
			if st.CurrentState == windows.SERVICE_RUNNING && st.ProcessId != 0 {
				break
			}
			if i == 50 {
				t.Fatalf("the leftover did not reach running: state %d", st.CurrentState)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return name
}

// deleteService deletes a service a test made and left there.
func deleteService(t *testing.T, name string) {
	t.Helper()
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(m)
	p, _ := windows.UTF16PtrFromString(name)
	h, err := windows.OpenService(m, p, windows.DELETE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(h)
	if err := windows.DeleteService(h); err != nil {
		t.Fatal(err)
	}
}

func checkGone(t *testing.T) {
	t.Helper()
	// A deleted service goes once every handle to it is closed.
	for i := 0; ; i++ {
		left, err := MemberCheckServicesLeft()
		if err != nil {
			t.Fatal(err)
		}
		if len(left) == 0 {
			return
		}
		if i == 50 {
			t.Fatalf("check services still there: %v", left)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// stopRunningCheck sends a stop to the check service once one runs.
func stopRunningCheck(t *testing.T) <-chan error {
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 300; i++ {
			left, err := MemberCheckServicesLeft()
			if err != nil {
				done <- err
				return
			}
			if len(left) == 1 {
				s, err := openServiceByName(left[0], windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
				if err != nil {
					done <- err
					return
				}
				st, err := queryStatus(s)
				if err == nil && st.CurrentState == windows.SERVICE_RUNNING {
					var ss windows.SERVICE_STATUS
					err = windows.ControlService(s, windows.SERVICE_CONTROL_STOP, &ss)
					windows.CloseServiceHandle(s)
					done <- err
					return
				}
				windows.CloseServiceHandle(s)
			}
			time.Sleep(100 * time.Millisecond)
		}
		done <- errors.New("no running check service to stop")
	}()
	return done
}

func openServiceByName(name string, access uint32) (windows.Handle, error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(m)
	p, _ := windows.UTF16PtrFromString(name)
	return windows.OpenService(m, p, access)
}

// The check service for real, as SYSTEM, for a throwaway local member
// (MSV1_0's S4U logon; no domain is reached here): a standard member
// passes, a member of Administrators is refused, the time limit refuses
// and ends its process, a stop gives no verdict, and a leftover,
// stopped, running or pending, is removed, also by the next check; a
// foreign service named as a check is left alone. The service is gone
// after each. CI only.
func TestMemberCheckServiceReal(t *testing.T) {
	bin := os.Getenv(serviceBinaryEnv)
	if bin == "" {
		t.Skipf("set %s to the vettid-agent program (CI only)", serviceBinaryEnv)
	}
	oldOK := leftoverProgramOK
	t.Cleanup(func() { leftoverProgramOK = oldOK })
	leftoverProgramOK = func(p string) bool { return strings.EqualFold(p, bin) }
	name := newStandardUser(t)
	m, err := ResolveMember(name)
	if err != nil {
		t.Fatal(err)
	}
	sid := mustSID(t, m.SID)
	checkGone(t)
	withArgs := func(args string, f func()) {
		old := memberCheckTestArgs
		memberCheckTestArgs = args
		defer func() { memberCheckTestArgs = old }()
		f()
	}

	t.Run("a standard member passes", func(t *testing.T) {
		code, _, err := runMemberCheckService(bin, m.SID)
		if err != nil || code != codePassed {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("a member of Administrators is refused", func(t *testing.T) {
		remove := addToGroup(t, "S-1-5-32-544", sid)
		code, _, err := runMemberCheckService(bin, m.SID)
		remove()
		if err != nil || code != codeAdministrator {
			t.Errorf("code %#x, %v", code, err)
		}
		if err := verdictError(code); err == nil || !strings.Contains(Refusal(err, m.Name), "is an administrator") {
			t.Errorf("as a refusal: %v", err)
		}
		checkGone(t)
	})
	t.Run("a SID of no account is not checked", func(t *testing.T) {
		code, _, err := runMemberCheckService(bin, "S-1-5-21-1-2-3-4999")
		if err != nil || code == codePassed || verdictError(code) == nil {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("the time limit refuses and ends it", func(t *testing.T) {
		// Held for a minute, the check is still running at its limit; its
		// process is ended and the service deleted (it goes only once
		// its process has).
		oldT := memberCheckTimeout
		memberCheckTimeout = 3 * time.Second
		start := time.Now()
		var code uint32
		var err error
		withArgs(holdArgs, func() { code, _, err = runMemberCheckService(bin, m.SID) })
		memberCheckTimeout = oldT
		if err == nil || !strings.Contains(err.Error(), "did not end within 3s") || code != 0 {
			t.Errorf("code %#x, %v", code, err)
		}
		if took := time.Since(start); took < 3*time.Second || took > 30*time.Second {
			t.Errorf("took %s", took)
		}
		checkGone(t)
	})
	t.Run("the check's own time limit ends it without a pass", func(t *testing.T) {
		// Held past its own limit, the check stops by itself with the
		// limit's code, well within the installer's.
		var code uint32
		var err error
		withArgs(holdArgs+" --test-limit 2s", func() { code, _, err = runMemberCheckService(bin, m.SID) })
		if err != nil || code != codeTimeLimit {
			t.Errorf("code %#x, %v", code, err)
		}
		if verr := verdictError(code); !errors.Is(verr, ErrNotChecked) || !strings.Contains(verr.Error(), "its own time limit") {
			t.Errorf("as a refusal: %v", verr)
		}
		checkGone(t)
	})
	t.Run("a verdict is taken only once its process is held", func(t *testing.T) {
		// A check started by hand, never told it may answer, gives no
		// verdict until its own limit.
		var n string
		withArgs(" --test-limit 3s", func() { n = makeLeftover(t, bin, m.SID, " --test-limit 3s", true) })
		h, err := openServiceByName(n, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		st, err := queryStatus(h)
		if err != nil || st.CurrentState != windows.SERVICE_RUNNING {
			t.Errorf("before the release: state %d, %v", st.CurrentState, err)
		}
		for i := 0; i < 100; i++ {
			if st, err = queryStatus(h); err != nil || st.CurrentState == windows.SERVICE_STOPPED {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		windows.CloseServiceHandle(h)
		if st.CurrentState != windows.SERVICE_STOPPED || st.ServiceSpecificExitCode != codeTimeLimit {
			t.Errorf("at its own limit: state %d, code %#x, %v", st.CurrentState, st.ServiceSpecificExitCode, err)
		}
		withArgs(" --test-limit 3s", func() {
			if _, err := RemoveMemberCheckService(); err != nil {
				t.Error(err)
			}
		})
		checkGone(t)
	})
	t.Run("a process is taken as the check's only while the service runs it", func(t *testing.T) {
		withArgs(holdArgs, func() {
			n := makeLeftover(t, bin, m.SID, holdArgs, true)
			h, err := openServiceByName(n, windows.SERVICE_QUERY_STATUS)
			if err != nil {
				t.Fatal(err)
			}
			st, err := queryStatus(h)
			if err != nil {
				t.Fatal(err)
			}
			// Another process ID than the service's: the second status
			// query doesn't confirm it, and it is not taken.
			if p, err := openCheckProcess(h, windows.GetCurrentProcessId(), bin); p != 0 || err != nil {
				t.Errorf("another process ID: %v, %v", p, err)
			}
			// The service's own process, but another program asked for: left
			// alone, and named.
			if p, err := openCheckProcess(h, st.ProcessId, `C:\Windows\System32\cmd.exe`); p != 0 || err == nil || !strings.Contains(err.Error(), "is left alone") {
				t.Errorf("another program: %v, %v", p, err)
			}
			p, err := openCheckProcess(h, st.ProcessId, bin)
			if p == 0 || err != nil {
				t.Errorf("its own: %v, %v", p, err)
			} else {
				windows.CloseHandle(p)
			}
			windows.CloseServiceHandle(h)
			if _, err := RemoveMemberCheckService(); err != nil {
				t.Error(err)
			}
		})
		checkGone(t)
		// Stopped, no process ID is confirmed.
		n := makeLeftover(t, bin, m.SID, "", false)
		h, err := openServiceByName(n, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := openCheckProcess(h, windows.GetCurrentProcessId(), bin); p != 0 || err != nil {
			t.Errorf("stopped: %v, %v", p, err)
		}
		windows.CloseServiceHandle(h)
		if _, err := RemoveMemberCheckService(); err != nil {
			t.Error(err)
		}
		checkGone(t)
	})
	t.Run("a deleted service still listed is a note", func(t *testing.T) {
		n := makeLeftover(t, bin, m.SID, "", false)
		h, err := openServiceByName(n, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			t.Fatal(err)
		}
		old := memberCheckSettle
		memberCheckSettle = time.Second
		note, err := RemoveMemberCheckService()
		memberCheckSettle = old
		windows.CloseServiceHandle(h)
		if err != nil || !strings.Contains(note, n) || !strings.Contains(note, "still lists it") {
			t.Errorf("note %q, %v", note, err)
		}
		checkGone(t)
	})
	t.Run("a leftover already marked for deletion is not waited for again", func(t *testing.T) {
		n := makeLeftover(t, bin, m.SID, "", false)
		h, err := openServiceByName(n, windows.SERVICE_QUERY_STATUS)
		if err != nil {
			t.Fatal(err)
		}
		const still = "is marked for deletion, but Windows still lists it"
		end := beginNotes()
		defer func() { end() }()
		old := memberCheckSettle
		memberCheckSettle = time.Second
		note, err := RemoveMemberCheckService()
		memberCheckSettle = old
		if err != nil || !strings.Contains(note, n) || !strings.Contains(note, still) {
			t.Errorf("first: note %q, %v", note, err)
		}
		// Marked, and still listed while h is open: the next removal
		// doesn't wait the whole bound, and doesn't name it again in this
		// run.
		start := time.Now()
		note, err = RemoveMemberCheckService()
		took := time.Since(start)
		if err != nil || strings.Contains(note, n) || took > 10*time.Second {
			t.Errorf("again: note %q, %v, took %s", note, err, took)
		}
		// A new operation names it again.
		end()
		end = beginNotes()
		start = time.Now()
		note, err = RemoveMemberCheckService()
		took = time.Since(start)
		windows.CloseServiceHandle(h)
		if err != nil || !strings.Contains(note, n) || !strings.Contains(note, still) || took > 10*time.Second {
			t.Errorf("another run: note %q, %v, took %s", note, err, took)
		}
		checkGone(t)
	})
	t.Run("every refused right's holders are read, and a member not linked passes", func(t *testing.T) {
		empty := 0
		for _, r := range PrivilegesRefused {
			hs, err := rightHolders(r)
			if err != nil {
				t.Errorf("%s: %v", r, err)
			}
			if len(hs) == 0 {
				empty++
			}
		}
		if empty == 0 {
			t.Error("every refused right has a holder: the answer for none was not read")
		}
		linked, usid, err := microsoftLinked(name)
		if err != nil || linked || usid == nil || !usid.Equals(sid) {
			t.Errorf("the throwaway member: linked %v, %v, %v", linked, usid, err)
		}
		if err := checkAccount(m); err != nil {
			t.Errorf("the throwaway member: %v", err)
		}
	})
	t.Run("a member in a group that can take over the computer is refused", func(t *testing.T) {
		// docker-users, made here as Docker makes it unless it is there,
		// and Hyper-V Administrators where this Windows has it: the
		// member in one is refused by the installer's check and by the
		// check service's, the group named as Windows names it.
		tgs, err := readTakeOverGroups()
		if err != nil {
			t.Fatal(err)
		}
		have := map[int]bool{}
		for _, g := range tgs {
			have[g.Index] = !g.Absent
		}
		if !have[2] {
			if out, err := exec.Command("net", "localgroup", "docker-users", "/add").CombinedOutput(); err != nil {
				t.Fatalf("making docker-users: %v: %s", err, out)
			}
			t.Cleanup(func() {
				if out, err := exec.Command("net", "localgroup", "docker-users", "/delete").CombinedOutput(); err != nil {
					t.Errorf("removing docker-users: %v: %s", err, out)
				}
			})
		}
		tgs, err = readTakeOverGroups()
		if err != nil {
			t.Fatal(err)
		}
		checked := 0
		dockerChecked := false
		for _, g := range tgs {
			if g.Absent {
				continue // not on this Windows
			}
			dockerChecked = dockerChecked || g.Index == 2
			remove := addToGroup(t, g.SID.String(), sid)
			var to takeOverError
			if err := checkAccount(m); !errors.As(err, &to) || to.Group != g.Name || to.Detail != "directly" {
				t.Errorf("%s, the installer's check: %v", g.Name, err)
			}
			code, _, err := runMemberCheckService(bin, m.SID)
			if want := codeTakeOverBase | uint32(g.Index)<<8 | takeOverDirectly; err != nil || code != want {
				t.Errorf("%s, the check service: code %#x, want %#x, %v", g.Name, code, want, err)
			}
			remove()
			checkGone(t)
			checked++
		}
		if !dockerChecked {
			t.Error("docker-users was not checked")
		}
		t.Logf("checked %d group(s); Hyper-V Administrators present: %v", checked, have[1])
		// Out of them again, it passes.
		if err := checkAccount(m); err != nil {
			t.Errorf("after: %v", err)
		}
	})
	t.Run("a stop gives no verdict", func(t *testing.T) {
		var code uint32
		var err error
		stopped := stopRunningCheck(t)
		withArgs(holdArgs, func() { code, _, err = runMemberCheckService(bin, m.SID) })
		if serr := <-stopped; serr != nil {
			t.Fatal(serr)
		}
		if err == nil || !strings.Contains(err.Error(), "without a verdict (Windows code 995)") || code != 0 {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("a stopped leftover is removed", func(t *testing.T) {
		n := makeLeftover(t, bin, m.SID, "", false)
		if left, err := MemberCheckServicesLeft(); err != nil || len(left) != 1 || left[0] != n {
			t.Fatalf("left %v, %v", left, err)
		}
		if _, err := RemoveMemberCheckService(); err != nil {
			t.Error(err)
		}
		checkGone(t)
	})
	t.Run("a running leftover is ended and removed", func(t *testing.T) {
		withArgs(holdArgs, func() {
			makeLeftover(t, bin, m.SID, holdArgs, true)
			if _, err := RemoveMemberCheckService(); err != nil {
				t.Error(err)
			}
		})
		checkGone(t)
	})
	t.Run("a pending leftover is waited for, within the bound", func(t *testing.T) {
		const startHold = " --test-start-hold 8s"
		withArgs(startHold, func() {
			n := makeLeftover(t, bin, m.SID, startHold, false)
			s, err := openServiceByName(n, windows.SERVICE_START)
			if err != nil {
				t.Fatal(err)
			}
			err = windows.StartService(s, 0, nil)
			windows.CloseServiceHandle(s)
			if err != nil {
				t.Fatal(err)
			}
			// Past the bound, it is not touched and not deleted.
			old := memberCheckSettle
			memberCheckSettle = time.Second
			_, err = RemoveMemberCheckService()
			memberCheckSettle = old
			if err == nil || !strings.Contains(err.Error(), "pending state") {
				t.Errorf("a short bound: %v", err)
			}
			if left, _ := MemberCheckServicesLeft(); len(left) != 1 {
				t.Errorf("left %v", left)
			}
			// Within it, it is ended and removed once it is running.
			if _, err := RemoveMemberCheckService(); err != nil {
				t.Error(err)
			}
		})
		checkGone(t)
	})
	t.Run("the next check removes a leftover first", func(t *testing.T) {
		makeLeftover(t, bin, m.SID, "", false)
		code, _, err := runMemberCheckService(bin, m.SID)
		if err != nil || code != codePassed {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("a foreign service of that name is left alone", func(t *testing.T) {
		for _, cmdline := range []string{
			`"` + bin + `" service --name x`,
			`"C:\Windows\System32\cmd.exe" member-check --sid ` + m.SID,
		} {
			n := makeService(t, cmdline, false)
			_, err := RemoveMemberCheckService()
			if err == nil || !strings.Contains(err.Error(), n) || !strings.Contains(err.Error(), "left alone") {
				t.Errorf("%s: %v", cmdline, err)
			}
			code, _, err := runMemberCheckService(bin, m.SID)
			if err == nil || code != 0 {
				t.Errorf("a check beside it: code %#x, %v", code, err)
			}
			if left, _ := MemberCheckServicesLeft(); len(left) != 1 || left[0] != n {
				t.Errorf("left %v", left)
			}
			deleteService(t, n)
			checkGone(t)
		}
	})
	t.Run("a leftover of another type or account is left alone", func(t *testing.T) {
		for _, c := range []struct {
			typ     uint32
			account string
			want    string
		}{
			{windows.SERVICE_WIN32_SHARE_PROCESS, "", "its type is"},
			{windows.SERVICE_WIN32_OWN_PROCESS, `NT AUTHORITY\LocalService`, "not LocalSystem"},
		} {
			n := makeServiceAs(t, `"`+bin+`" member-check --sid `+m.SID, c.typ, c.account, false)
			_, err := RemoveMemberCheckService()
			if err == nil || !strings.Contains(err.Error(), n) || !strings.Contains(err.Error(), "left alone") || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v", c.want, err)
			}
			deleteService(t, n)
			checkGone(t)
		}
	})
	t.Run("a process that is not the program is left alone", func(t *testing.T) {
		self, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, windows.GetCurrentProcessId())
		if err != nil {
			t.Fatal(err)
		}
		defer windows.CloseHandle(self)
		if err := sameProgram(self, bin); err == nil {
			t.Error("the test's own process taken for the check's program")
		}
		exe, _ := os.Executable()
		if err := sameProgram(self, exe); err != nil {
			t.Error(err)
		}
	})
	t.Run("only SYSTEM and administrators may use it", func(t *testing.T) {
		n, err := newCheckName()
		if err != nil {
			t.Fatal(err)
		}
		h, err := createCheckService(n, checkCommandLine(bin, m.SID))
		if err != nil {
			t.Fatal(err)
		}
		sd, err := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
		if _, derr := endAndDelete(h, n, bin, 0); derr != nil {
			t.Error(derr)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := sd.String(); got != memberCheckSDDL {
			t.Errorf("access list %s, want %s", got, memberCheckSDDL)
		}
		checkGone(t)
	})
}
