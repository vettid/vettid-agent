//go:build windows

package runner

import "testing"

// A pairing with no runner account: its logon is refused.
func TestCheckLogonNoAccount(t *testing.T) {
	if err := CheckLogon(testPairing(t), 1, []byte("Aa1!-whatever")); err == nil {
		t.Error("CheckLogon for a runner that does not exist: no error")
	}
}
