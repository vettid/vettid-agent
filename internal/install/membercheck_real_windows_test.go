//go:build windows

package install

import (
	"os"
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

// makeLeftover creates the check service as an interrupted install would
// leave it, started (and held, so still running) if start is set.
func makeLeftover(t *testing.T, bin, sid string, start bool) {
	t.Helper()
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseServiceHandle(m)
	u := func(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }
	h, err := windows.CreateService(m, u(MemberCheckService), u("left"), windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DEMAND_START, windows.SERVICE_ERROR_NORMAL,
		u(`"`+bin+`" member-check --sid `+sid+holdArgs), nil, nil, nil, nil, nil)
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
}

func checkGone(t *testing.T) {
	t.Helper()
	// A deleted service goes once every handle to it is closed.
	for i := 0; ; i++ {
		left, err := MemberCheckServiceLeft()
		if err != nil {
			t.Fatal(err)
		}
		if !left {
			return
		}
		if i == 50 {
			t.Fatal("the check service is still there")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The check service for real, as SYSTEM, for a throwaway local member
// (MSV1_0's S4U logon; no domain is reached here): a standard member
// passes, a member of Administrators is refused, the time limit refuses
// and ends its process, and a leftover, stopped or running, is removed,
// also by the next check. The service is gone after each. CI only.
func TestMemberCheckServiceReal(t *testing.T) {
	bin := os.Getenv(serviceBinaryEnv)
	if bin == "" {
		t.Skipf("set %s to the vettid-agent program (CI only)", serviceBinaryEnv)
	}
	name := newStandardUser(t)
	m, err := ResolveMember(name)
	if err != nil {
		t.Fatal(err)
	}
	sid := mustSID(t, m.SID)
	checkGone(t)

	t.Run("a standard member passes", func(t *testing.T) {
		code, err := runMemberCheckService(bin, m.SID)
		if err != nil || code != codePassed {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("a member of Administrators is refused", func(t *testing.T) {
		remove := addToGroup(t, "S-1-5-32-544", sid)
		code, err := runMemberCheckService(bin, m.SID)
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
		code, err := runMemberCheckService(bin, "S-1-5-21-1-2-3-4999")
		if err != nil || code == codePassed || verdictError(code) == nil {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("the time limit refuses and ends it", func(t *testing.T) {
		// Held for a minute, the check is still running at its limit; its
		// process is ended and the service deleted (it goes only once
		// its process has).
		oldT, oldA := memberCheckTimeout, memberCheckTestArgs
		memberCheckTimeout, memberCheckTestArgs = 3*time.Second, holdArgs
		start := time.Now()
		code, err := runMemberCheckService(bin, m.SID)
		memberCheckTimeout, memberCheckTestArgs = oldT, oldA
		if err == nil || !strings.Contains(err.Error(), "did not end within 3s") || code != 0 {
			t.Errorf("code %#x, %v", code, err)
		}
		if took := time.Since(start); took < 3*time.Second || took > 30*time.Second {
			t.Errorf("took %s", took)
		}
		checkGone(t)
	})
	t.Run("a stopped leftover is removed", func(t *testing.T) {
		makeLeftover(t, bin, m.SID, false)
		if left, err := MemberCheckServiceLeft(); err != nil || !left {
			t.Fatalf("left %v, %v", left, err)
		}
		if err := RemoveMemberCheckService(); err != nil {
			t.Error(err)
		}
		checkGone(t)
	})
	t.Run("a running leftover is ended and removed", func(t *testing.T) {
		makeLeftover(t, bin, m.SID, true)
		if err := RemoveMemberCheckService(); err != nil {
			t.Error(err)
		}
		checkGone(t)
	})
	t.Run("the next check removes a leftover first", func(t *testing.T) {
		makeLeftover(t, bin, m.SID, false)
		code, err := runMemberCheckService(bin, m.SID)
		if err != nil || code != codePassed {
			t.Errorf("code %#x, %v", code, err)
		}
		checkGone(t)
	})
	t.Run("only SYSTEM and administrators may use it", func(t *testing.T) {
		h, err := createCheckService(bin, m.SID)
		if err != nil {
			t.Fatal(err)
		}
		sd, err := windows.GetSecurityInfo(h, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
		if derr := endAndDelete(h); derr != nil {
			t.Error(derr)
		}
		windows.CloseServiceHandle(h)
		if err != nil {
			t.Fatal(err)
		}
		if got := sd.String(); got != memberCheckSDDL {
			t.Errorf("access list %s, want %s", got, memberCheckSDDL)
		}
		checkGone(t)
	})
}
