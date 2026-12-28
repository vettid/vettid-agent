//go:build windows

package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

// sidRecordName is the file in the program folder that records the SIDs
// install gave the run accounts, one line per slot ("<slot> <SID>").
// Uninstall and upgrade refuse a run account whose name now has another
// SID. It is in a folder only administrators can change, and its own
// owner and access list are checked when it is read, so the service's
// account can't change it (chosen; not in the spec).
const sidRecordName = "runners.sid"

// recordSDDL is the record's access: owned by Administrators, its list
// protected (nothing inherited), Administrators and SYSTEM only.
const recordSDDL = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"

// errNoRecord: the record is not there (an install from before it).
var errNoRecord = errors.New("no record of the run accounts' SIDs")

// writeSIDRecord writes the record in dir, new, with access for
// administrators and SYSTEM only (recordSDDL).
func writeSIDRecord(dir string, sids map[int]*windows.SID) error {
	var b strings.Builder
	for slot := 1; slot <= runner.Slots; slot++ {
		s, ok := sids[slot]
		if !ok {
			return fmt.Errorf("the record of the run accounts' SIDs: slot %d has none", slot)
		}
		fmt.Fprintf(&b, "%d %s\n", slot, s)
	}
	return writeNewWithAccess(filepath.Join(dir, sidRecordName), []byte(b.String()), recordSDDL)
}

// readSIDRecord reads the record in dir: not a link, owned by
// Administrators or SYSTEM, and with no entry that lets anyone else
// change it.
func readSIDRecord(dir string) (map[int]*windows.SID, error) {
	path := filepath.Join(dir, sidRecordName)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, errNoRecord
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f := os.NewFile(uintptr(h), path)
	defer f.Close()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if fi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return nil, fmt.Errorf("%s is not a plain file", path)
	}
	if err := adminOnlyFile(h); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	sids := map[int]*windows.SID{}
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		k, v, ok := strings.Cut(line, " ")
		slot, err := strconv.Atoi(k)
		if !ok || err != nil || slot < 1 || slot > runner.Slots || sids[slot] != nil {
			return nil, fmt.Errorf("%s is not of its form", path)
		}
		if sids[slot], err = windows.StringToSid(v); err != nil {
			return nil, fmt.Errorf("%s is not of its form", path)
		}
	}
	if len(sids) != runner.Slots {
		return nil, fmt.Errorf("%s is not of its form", path)
	}
	return sids, nil
}

// fileWriteRights are the rights that change a file or its access.
const fileWriteRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// adminOnlyFile checks, on the open file h, that it is owned by
// Administrators or SYSTEM and that its list lets no one else change it:
// any allow entry with a right that changes it is for one of those two.
// A missing (NULL) list is refused.
func adminOnlyFile(h windows.Handle) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !adminOrSystem(owner) {
		return fmt.Errorf("it is owned by %s, not by Administrators or SYSTEM", owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return errors.New("it has no access list, so anyone can change it")
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			// Any other type could allow: refused, as an unknown entry.
			return fmt.Errorf("its access list has an entry of type %d", ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&fileWriteRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !adminOrSystem(sid) {
			return fmt.Errorf("its access list lets %s change it", sid)
		}
	}
	return nil
}

// adminOrSystem says whether s is Administrators or SYSTEM.
func adminOrSystem(s *windows.SID) bool {
	return s.IsWellKnown(windows.WinBuiltinAdministratorsSid) || s.IsWellKnown(windows.WinLocalSystemSid)
}

// checkSIDRecord compares the run accounts' SIDs now with the record in
// dir: one that differs is refused; no record is errNoRecord.
func checkSIDRecord(dir string, now map[int]*windows.SID) error {
	rec, err := recordRead(dir)
	if err != nil {
		return err
	}
	for slot := 1; slot <= runner.Slots; slot++ {
		s, ok := now[slot]
		if !ok {
			continue
		}
		if !s.Equals(rec[slot]) {
			name, _ := runner.Name(filepath.Base(dir), slot)
			return fmt.Errorf("the run account %s now has the SID %s, not %s, which install gave it: %w, and an administrator deals with it", name, s, rec[slot], errNotThisInstalls)
		}
	}
	return nil
}

// checkRecorded is checkSIDRecord for pairing n's run accounts by now,
// the SIDs they have (runnerSIDs). No record (an install from before it) and no program folder
// pass; a record that can't be inspected (its folder can't be read, is a
// link, or the record is not as written) refuses, so nothing is removed
// by name that the record might say is another account.
func checkRecorded(dir string, now map[int]*windows.SID) error {
	// The folder above it first: a link there would hide a record, so a
	// pairing's folder missing through one is not "no record".
	if err := notLink(filepath.Dir(dir)); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return fmt.Errorf("the record of the run accounts' SIDs can't be inspected: %w", err)
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("the program folder %s, which holds the record of the run accounts' SIDs, could not be read: %w", dir, err)
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := notLink(d); err != nil {
			return fmt.Errorf("the record of the run accounts' SIDs can't be inspected: %w", err)
		}
	}
	switch err := checkSIDRecord(dir, now); {
	case errors.Is(err, errNotThisInstalls):
		return fmt.Errorf("%w: if it is someone else's, give it another name, then run uninstall again", err)
	case err != nil && !errors.Is(err, errNoRecord):
		return err
	}
	return nil
}

// errNotThisInstalls: a run account's name now has another SID than the
// one install recorded.
var errNotThisInstalls = errors.New("it is not this install's account")

// runnerSIDs looks up the SIDs pairing n's run accounts have now, by
// slot; a slot with no account is not in it.
func runnerSIDs(n string) (map[int]*windows.SID, error) {
	now := map[int]*windows.SID{}
	for slot := 1; slot <= runner.Slots; slot++ {
		sid, ok, err := runnerLocalSID(n, slot)
		if err != nil {
			return nil, fmt.Errorf("the run account of slot %d could not be looked up: %v", slot, err)
		}
		if ok {
			now[slot] = sid
		}
	}
	return now, nil
}

// sameSIDs refuses when pairing n's run accounts now differ from snap:
// an account made, gone by its name or given another SID since.
func sameSIDs(n string, snap, now map[int]*windows.SID) error {
	for slot := 1; slot <= runner.Slots; slot++ {
		a, b := snap[slot], now[slot]
		if a == nil && b == nil || a != nil && b != nil && a.Equals(b) {
			continue
		}
		name, _ := runner.Name(n, slot)
		var what string
		switch {
		case a == nil:
			what = fmt.Sprintf("%s is there now (%s), and was not when it began", name, b)
		case b == nil:
			what = fmt.Sprintf("%s (%s) is gone by its name", name, a)
		default:
			what = fmt.Sprintf("%s now has the SID %s, not %s", name, b, a)
		}
		return fmt.Errorf("the run accounts changed while this uninstall ran: %s. Nothing more was removed. If an account that isn't the connector's now has that name, an administrator gives it another name first; then run uninstall again", what)
	}
	return nil
}
