package runslots

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// recoverOpen is the open of a recorded launcher (§3 (e)): SYNCHRONIZE,
// PROCESS_QUERY_LIMITED_INFORMATION and PROCESS_TERMINATE, 0x101001,
// within the service's entry on the launcher.
const recoverOpen = windows.SYNCHRONIZE | windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE

// recoverEndWait bounds the wait that confirms a recorded launcher's end
// (chosen; not in the spec).
const recoverEndWait = 5000 // ms

// errNoID: the record holds no process id (the service ended before the
// create returned). Only the elevated sweep can clear it.
var errNoID = errors.New("the record of a launcher's create holds no process id: the elevated sweep must clear it")

// recoverRecorded handles a record a crash left (§3 (e)). nil means the
// record may be cleared: the recorded launcher was ended and its end
// confirmed by a wait, or it was already gone (its open fails with
// ERROR_INVALID_PARAMETER, or the id now holds a process with another
// creation time). Any other result is an error, and the slot stays out
// of use.
func recoverRecorded(rec *record) (ended bool, err error) {
	if rec.PID == 0 {
		return false, errNoID
	}
	h, err := windows.OpenProcess(recoverOpen, false, rec.PID)
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
		return false, nil // gone
	}
	if err != nil {
		return false, fmt.Errorf("opening the recorded launcher: %w", err)
	}
	defer windows.CloseHandle(h)
	var created, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exit, &kernel, &user); err != nil {
		return false, fmt.Errorf("reading the recorded launcher's creation time: %w", err)
	}
	if filetime(created) != rec.Created {
		return false, nil // another process holds the id: the launcher is gone
	}
	terr := windows.TerminateProcess(h, 1)
	ev, werr := windows.WaitForSingleObject(h, recoverEndWait)
	if werr != nil || ev != windows.WAIT_OBJECT_0 {
		return false, fmt.Errorf("the recorded launcher's end is not confirmed (terminate: %v, wait: %d, %v)", terr, ev, werr)
	}
	return true, nil
}
