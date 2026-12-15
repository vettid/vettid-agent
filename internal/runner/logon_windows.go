//go:build windows

package runner

import (
	"errors"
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

// The logon refusals CheckLogon tells apart (winerror.h).
const (
	errLogonFailure        = windows.Errno(1326) // ERROR_LOGON_FAILURE: a wrong password
	errAccountRestriction  = windows.Errno(1327) // ERROR_ACCOUNT_RESTRICTION
	errInvalidLogonHours   = windows.Errno(1328) // ERROR_INVALID_LOGON_HOURS
	errInvalidWorkstation  = windows.Errno(1329) // ERROR_INVALID_WORKSTATION
	errPasswordExpired     = windows.Errno(1330) // ERROR_PASSWORD_EXPIRED
	errAccountDisabled     = windows.Errno(1331) // ERROR_ACCOUNT_DISABLED
	errLogonTypeNotGranted = windows.Errno(1385) // ERROR_LOGON_TYPE_NOT_GRANTED
	errAccountExpired      = windows.Errno(1793) // ERROR_ACCOUNT_EXPIRED
	errPasswordMustChange  = windows.Errno(1907) // ERROR_PASSWORD_MUST_CHANGE
	errAccountLockedOut    = windows.Errno(1909) // ERROR_ACCOUNT_LOCKED_OUT
)

// LogonError is the runner account's refusal of a stored password.
type LogonError struct {
	// Name is the runner account.
	Name string
	// Code is LogonUser's error.
	Code windows.Errno
}

func (e *LogonError) Error() string {
	return fmt.Sprintf("the runner account %s %s", e.Name, e.Cause())
}

func (e *LogonError) Unwrap() error { return e.Code }

// Lasting says whether the refusal is of the password itself, so it
// stays refused until a new password is stored: a wrong password, and any
// code not known here (failing secure). The account's own state (locked
// out, disabled, expired, its password expired, the batch right missing,
// its logon hours or workstations) is not lasting: the slot is out of use
// for this start only, and the password is tried again at the next.
func (e *LogonError) Lasting() bool {
	switch e.Code {
	case errAccountLockedOut, errAccountDisabled, errAccountExpired, errPasswordExpired, errPasswordMustChange,
		errLogonTypeNotGranted, errAccountRestriction, errInvalidLogonHours, errInvalidWorkstation:
		return false
	}
	return true
}

// Cause is what the refusal says of the account, plain (chosen; not in
// the spec: the owner words the status texts).
func (e *LogonError) Cause() string {
	switch e.Code {
	case errLogonFailure:
		return "refused its stored password (a wrong password)"
	case errAccountLockedOut:
		return "is locked out"
	case errAccountDisabled:
		return "is disabled"
	case errAccountExpired:
		return "has expired"
	case errPasswordExpired, errPasswordMustChange:
		return "has an expired password"
	case errLogonTypeNotGranted:
		return "lacks the batch logon right"
	case errAccountRestriction, errInvalidLogonHours, errInvalidWorkstation:
		return "may not sign on now (an account restriction)"
	}
	return fmt.Sprintf("refused its stored password (%v)", e.Code)
}

// CheckLogon signs pairing n's slot runner on once with pw, by a batch
// logon (the logon a run makes), and signs it off at once. A refusal by
// the account is a *LogonError. The caller clears pw.
func CheckLogon(n string, slot int, pw []byte) error {
	tok, err := BatchToken(n, slot, pw)
	if err != nil {
		return err
	}
	tok.Close()
	return nil
}

// BatchToken signs pairing n's slot runner on with pw by a batch logon,
// as a run does, and returns the logon's token for the caller to close
// (its groups are what a run gets). A refusal by the account is a
// *LogonError. The caller clears pw.
func BatchToken(n string, slot int, pw []byte) (windows.Token, error) {
	name, err := Name(n, slot)
	if err != nil {
		return 0, err
	}
	u, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	dot, _ := windows.UTF16PtrFromString(".")
	p := utf16Password(pw)
	defer wipe16(p)
	var tok windows.Token
	r, _, e := procLogonUser.Call(uintptr(unsafe.Pointer(u)), uintptr(unsafe.Pointer(dot)), uintptr(unsafe.Pointer(&p[0])),
		logon32LogonBatch, logon32ProviderDefault, uintptr(unsafe.Pointer(&tok)))
	if r == 0 {
		var code windows.Errno
		if !errors.As(e, &code) {
			code = windows.Errno(0)
		}
		return 0, &LogonError{Name: name, Code: code}
	}
	return tok, nil
}
