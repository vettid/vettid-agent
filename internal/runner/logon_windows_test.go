//go:build windows

package runner

import (
	"errors"
	"strings"
	"testing"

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
