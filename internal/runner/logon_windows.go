//go:build windows

package runner

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procLogonUser = modadvapi32.NewProc("LogonUserW")

// logon32LogonBatch and logon32ProviderDefault are LogonUser's batch
// logon and default provider.
const (
	logon32LogonBatch      = 4
	logon32ProviderDefault = 0
)

// CheckLogon signs pairing n's slot runner on once with pw, by a batch
// logon (the logon a run makes), and signs it off at once. Its error is
// the runner account's refusal (a wrong password, a locked, disabled or
// expired account, the batch right missing). The caller clears pw.
func CheckLogon(n string, slot int, pw []byte) error {
	name, err := Name(n, slot)
	if err != nil {
		return err
	}
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	dot, _ := windows.UTF16PtrFromString(".")
	p := utf16Password(pw)
	defer wipe16(p)
	var tok windows.Token
	r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		logon32LogonBatch, logon32ProviderDefault, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		return fmt.Errorf("the runner account %s refused its stored password: %w", name, e)
	}
	tok.Close()
	return nil
}
