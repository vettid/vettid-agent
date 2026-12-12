//go:build windows

package protect

// The runner passwords of the separate-account mode (AGENT-PLAN A3.10c:
// "a random password ... kept only under the connector's DPAPI, never
// shown or logged"). The service seals each runner's password with
// CryptProtectData in user scope under its own account (the service's
// virtual account), never CRYPTPROTECT_LOCAL_MACHINE: machine scope would
// let any local process open it. The blob is checked as the DPAPI
// protector's is (dpapi_blob.go), with its own description and entropy
// label, so a runner password never opens as a state file's key, nor the
// other way round. The blob lives in a folder only SYSTEM and the service
// reach (runfolders.PrivateList).
//
// The entropy label is a public constant, as dpapiEntropyLabel is: it
// keeps these blobs apart from other blobs of the same account and is not
// a secret.

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	runnerPWBlobVersion   = 1
	runnerPWDescription   = "vettid-agent runner password"
	runnerPWEntropyLabel  = "vettid-agent/protect/runner-password/v1\x00"
	maxRunnerPasswordSize = 256
)

// ErrRunnerPWRefused: Windows (DPAPI) found the sealed runner password
// invalid (altered, or not sealed as one), or what it returned is not
// one.
var ErrRunnerPWRefused = errors.New("Windows (DPAPI) does not open the stored runner password: it was altered, or it was not stored by this connector service")

// SealRunnerPassword seals pw (1 to 256 bytes) under the current
// account's DPAPI, in user scope. The caller clears pw.
func SealRunnerPassword(pw []byte) ([]byte, error) {
	if len(pw) == 0 || len(pw) > maxRunnerPasswordSize {
		return nil, errors.New("a runner password of 1 to 256 bytes")
	}
	desc, err := windows.UTF16PtrFromString(runnerPWDescription)
	if err != nil {
		return nil, err
	}
	entropy := []byte(runnerPWEntropyLabel)
	var out windows.DataBlob
	if err := cryptProtect(dataBlob(pw), desc, dataBlob(entropy), 0, nil, dpapiFlags, &out); err != nil {
		return nil, fmt.Errorf("Windows (DPAPI) could not seal the runner password: %w", err)
	}
	inner := takeBlob(&out)
	if _, err := checkDPAPIInnerDesc(inner, utf16Description(runnerPWDescription)); err != nil {
		return nil, fmt.Errorf("Windows (DPAPI) returned a blob in a form this version does not accept (%w)", err)
	}
	return append([]byte{runnerPWBlobVersion}, inner...), nil
}

// OpenRunnerPassword checks blob's form and opens it with the current
// account's DPAPI. The caller clears the password it returns.
func OpenRunnerPassword(blob []byte) ([]byte, error) {
	if len(blob) < 2 || len(blob) > maxDPAPIBlob || blob[0] != runnerPWBlobVersion {
		return nil, ErrRunnerPWRefused
	}
	inner := blob[1:]
	if _, err := checkDPAPIInnerDesc(inner, utf16Description(runnerPWDescription)); err != nil {
		return nil, ErrRunnerPWRefused
	}
	entropy := []byte(runnerPWEntropyLabel)
	var out windows.DataBlob
	var desc *uint16
	err := cryptUnprotect(dataBlob(inner), &desc, dataBlob(entropy), 0, nil, dpapiFlags, &out)
	descStr := ""
	if desc != nil {
		descStr = windows.UTF16PtrToString(desc)
		windows.LocalFree(windows.Handle(unsafe.Pointer(desc)))
	}
	if err != nil {
		var e windows.Errno
		if errors.As(err, &e) && (e == windows.ERROR_INVALID_DATA || e == windows.Errno(0x80090005) || e == windows.ERROR_PASSWORD_RESTRICTION) {
			// Its integrity check failed, NTE_BAD_DATA, or other entropy
			// (ERROR_PASSWORD_RESTRICTION), as the DPAPI protector reads
			// them.
			return nil, ErrRunnerPWRefused
		}
		return nil, fmt.Errorf("Windows (DPAPI) could not open the stored runner password: %w", err)
	}
	pw := takeBlob(&out)
	if descStr != runnerPWDescription || len(pw) == 0 || len(pw) > maxRunnerPasswordSize {
		clear(pw)
		return nil, ErrRunnerPWRefused
	}
	return pw, nil
}
