//go:build windows

package runner

import (
	"errors"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A pairing with no runner account: its logon is refused.
func TestCheckLogonNoAccount(t *testing.T) {
	err := CheckLogon(testPairing(t), 1, []byte("Aa1!-whatever"))
	var le *LogonError
	if !errors.As(err, &le) || !le.Lasting() {
		t.Errorf("CheckLogon for a runner that does not exist: %v, want a lasting refusal", err)
	}
}

// Each refusal class: a wrong password and an unknown code are lasting;
// the account's own state is for this start only; each says its cause.
func TestLogonErrorClasses(t *testing.T) {
	for _, c := range []struct {
		code    uint32
		lasting bool
		says    string
	}{
		{1326, true, "wrong password"},
		{0, true, "refused its stored password"},
		{5, true, "refused its stored password"},
		{1909, false, "locked out"},
		{1331, false, "disabled"},
		{1793, false, "expired"},
		{1330, false, "expired password"},
		{1907, false, "expired password"},
		{1385, false, "batch logon right"},
		{1327, false, "account restriction"},
		{1328, false, "account restriction"},
		{1329, false, "account restriction"},
	} {
		e := &LogonError{Name: "vtdr-test-1", Code: windows.Errno(c.code)}
		if e.Lasting() != c.lasting || !strings.Contains(e.Error(), c.says) || !strings.Contains(e.Error(), "vtdr-test-1") {
			t.Errorf("code %d: lasting %v, %q; want lasting %v, saying %q", c.code, e.Lasting(), e.Error(), c.lasting, c.says)
		}
	}
}

// userInfo2 is USER_INFO_2, up to its bad password count.
type userInfo2 struct {
	name, password                 *uint16
	passwordAge, priv              uint32
	homeDir, comment               *uint16
	flags                          uint32
	scriptPath                     *uint16
	authFlags                      uint32
	fullName, usrComment, parms    *uint16
	workstations                   *uint16
	lastLogon, lastLogoff, expires uint32
	maxStorage, unitsPerWeek       uint32
	logonHours                     *byte
	badPwCount, numLogons          uint32
}

func badPasswordCount(t *testing.T, name string) uint32 {
	t.Helper()
	n, _ := windows.UTF16PtrFromString(name)
	var buf *userInfo2
	if r, _, _ := procNetUserGetInfo.Call(0, uintptr(unsafe.Pointer(n)), 2, uintptr(unsafe.Pointer(&buf))); r != 0 {
		t.Fatalf("NetUserGetInfo(%s): %d", name, r)
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(buf)))
	return buf.badPwCount
}

// lockoutThreshold reads the computer's account lockout threshold (0:
// never), from `net accounts`.
func lockoutThreshold(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("net", "accounts").CombinedOutput()
	if err != nil {
		t.Fatalf("net accounts: %v: %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.HasPrefix(strings.TrimSpace(k), "Lockout threshold") {
			v = strings.TrimSpace(v)
			if v == "Never" {
				return 0
			}
			n, err := strconv.Atoi(v)
			if err != nil {
				t.Fatalf("the lockout threshold %q", v)
			}
			return n
		}
	}
	t.Fatalf("net accounts names no lockout threshold: %s", out)
	return 0
}

// What a runner's state does to a logon and its bad password count
// (measured on windows-2025):
//   - disabled: its own password is refused as disabled (1331, for this
//     start only) and not counted; a wrong one is refused as wrong
//     (1326: Windows checks the password first) and counted once, and
//     being lasting it is never tried again;
//   - locked out: a wrong password is refused as locked out (1909, for
//     this start only) and not counted.
//
// The lockout policy is set for this test and put back.
func TestRefusedStatesKeepCount(t *testing.T) {
	requireElevated(t)
	n := testPairing(t)
	acct, pw, err := Create(n, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(pw)
	t.Cleanup(func() {
		if err := Remove(n, 1); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	wrong := []byte("Not-the-password-7#")
	try := func(what string, with []byte) (*LogonError, uint32, uint32) {
		t.Helper()
		before := badPasswordCount(t, acct.Name)
		err := CheckLogon(n, 1, with)
		after := badPasswordCount(t, acct.Name)
		var le *LogonError
		if !errors.As(err, &le) {
			t.Fatalf("%s: %v, want a LogonError", what, err)
		}
		t.Logf("%s: code %d (%s), bad password count %d then %d", what, uint32(le.Code), le.Cause(), before, after)
		return le, before, after
	}

	u, _, err := localUser(acct.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := setFlags(acct.Name, disabledFlags(u.flags)); err != nil {
		t.Fatal(err)
	}
	if le, before, after := try("disabled, its own password", pw); le.Code != errAccountDisabled || le.Lasting() || after != before {
		t.Errorf("a disabled runner's own password: code %d, lasting %v, bad password count %d then %d; want 1331, not lasting, unchanged",
			uint32(le.Code), le.Lasting(), before, after)
	}
	if le, before, after := try("disabled, a wrong password", wrong); le.Code != errLogonFailure || !le.Lasting() || after != before+1 {
		t.Errorf("a wrong password on a disabled runner: code %d, lasting %v, bad password count %d then %d; want 1326, lasting, counted once",
			uint32(le.Code), le.Lasting(), before, after)
	}
	if err := setFlags(acct.Name, enabledFlags(u.flags)); err != nil {
		t.Fatal(err)
	}

	old := lockoutThreshold(t)
	if out, err := exec.Command("net", "accounts", "/lockoutthreshold:3").CombinedOutput(); err != nil {
		t.Fatalf("setting the lockout threshold: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("net", "accounts", "/lockoutthreshold:"+strconv.Itoa(old)).CombinedOutput(); err != nil {
			t.Errorf("putting the lockout threshold back to %d: %v: %s", old, err, out)
		}
	})
	for i := 0; i < 3; i++ {
		_ = CheckLogon(n, 1, wrong)
	}
	u, _, err = localUser(acct.Name)
	if err != nil {
		t.Fatal(err)
	}
	if u.flags&ufLockout == 0 {
		t.Fatalf("the runner is not locked out after 3 wrong passwords at threshold 3 (flags %#x)", u.flags)
	}
	le, before, after := try("locked out, a wrong password", wrong)
	if after != before {
		t.Errorf("a wrong password on a locked-out runner: bad password count %d then %d, want unchanged", before, after)
	}
	if le.Code != errAccountLockedOut || le.Lasting() {
		t.Errorf("a locked-out runner: code %d, lasting %v; want 1909, not lasting", uint32(le.Code), le.Lasting())
	}
}
