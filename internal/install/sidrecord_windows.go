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
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
)

// sidRecordName is the file in the program folder that records the SIDs
// install gave the run accounts, one line per slot ("<slot> <SID>"),
// written again as each account is made, so it lists one slot until the
// second is made. Uninstall removes only a run account the record vouches
// for, and upgrade and repair refuse unless it vouches for both. It is in a folder only administrators can change, and its own
// owner and access list are checked when it is read, so the service's
// account can't change it (chosen; not in the spec).
const sidRecordName = "runners.sid"

// recordSDDL is the record's access: owned by Administrators, its list
// protected (nothing inherited), Administrators and SYSTEM only.
const recordSDDL = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"

// errNoRecord: the record is not there.
var errNoRecord = errors.New("no record of the run accounts' SIDs")

// ErrRecordUntrusted: upgrade or repair found the record of the run
// accounts' SIDs missing, unreadable or without one of them, so the
// accounts with the runners' names can't be told from someone else's
// (chosen; not in the spec).
var ErrRecordUntrusted = errors.New("the record of the run accounts is not whole")

// writeSIDRecord writes the record in dir with the slots in sids, with
// access for administrators and SYSTEM only (recordSDDL): a new file
// moved over the old one, so a reader finds the old record or the new,
// whole. With no slot, the record is removed.
func writeSIDRecord(dir string, sids map[int]*windows.SID) error {
	path := filepath.Join(dir, sidRecordName)
	next := path + ".next"
	var b strings.Builder
	for slot := 1; slot <= runner.Slots; slot++ {
		if s := sids[slot]; s != nil {
			fmt.Fprintf(&b, "%d %s\n", slot, s)
		}
	}
	if b.Len() == 0 {
		return errors.Join(removeIfThere(next), removeIfThere(path))
	}
	if err := removeIfThere(next); err != nil {
		return err
	}
	if err := writeNewWithAccess(next, []byte(b.String()), recordSDDL); err != nil {
		return err
	}
	from, _ := windows.UTF16PtrFromString(next)
	to, _ := windows.UTF16PtrFromString(path)
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return withCleanup(err, removeIfThere(next))
	}
	return nil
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
	if len(sids) == 0 {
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

// checkSIDRecord, for upgrade and repair, compares the run accounts'
// SIDs now with the record in dir. A record missing, unreadable or
// without one of the slots is ErrRecordUntrusted, with a text that says
// which and what to do; one that differs is refused (errNotThisInstalls).
// No migration: an install with no record is uninstalled and made again.
func checkSIDRecord(dir string, now map[int]*windows.SID) error {
	untrusted := func(what string) error {
		return &recordUntrusted{fmt.Sprintf("the record of this install's run accounts, %s, %s, so they can't be told from someone else's. Nothing was changed. Run uninstall, then install and pair again", filepath.Join(dir, sidRecordName), what)}
	}
	rec, err := readRecordRetrying(dir)
	switch {
	case errors.Is(err, errNoRecord):
		return untrusted("is missing")
	case busy(err):
		// Held open by another program past the retries: nothing is
		// wrong with the pairing, so not "uninstall and pair again".
		return fmt.Errorf("the record of this install's run accounts, %s, is in use by another program, so it can't be read now (%s). Nothing was changed", filepath.Join(dir, sidRecordName), withoutPath(err, filepath.Join(dir, sidRecordName)))
	case err != nil:
		return untrusted(fmt.Sprintf("can't be read (%s)", withoutPath(err, filepath.Join(dir, sidRecordName))))
	case len(rec) != runner.Slots:
		return untrusted("lists only one of them")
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

// recordUntrusted is ErrRecordUntrusted with its text alone, as it is
// shown: the sentinel's own words are not added to it.
type recordUntrusted struct{ text string }

func (e *recordUntrusted) Error() string { return e.text }
func (e *recordUntrusted) Is(target error) bool {
	return target == ErrRecordUntrusted || target == ErrNeedsReinstall
}

// ErrNeedsReinstall: upgrade or repair refused, before any change, with
// a text that says to uninstall, then install and pair again: running
// it again would refuse the same way.
var ErrNeedsReinstall = errors.New("the pairing must be uninstalled and installed again")

// needsReinstall is ErrNeedsReinstall with its text alone.
type needsReinstall struct{ text string }

func (e *needsReinstall) Error() string        { return e.text }
func (e *needsReinstall) Is(target error) bool { return target == ErrNeedsReinstall }

// uninstallRecord reads, for uninstall, the record in the program folder
// dir: the slots it vouches for, and, when it is there but can't be
// trusted (a link in its place or above it, a folder that can't be read,
// a record not as written), why, in words that follow "the record of the
// run accounts' SIDs". Neither for no program folder or no record. A
// record not trusted vouches for no account, so none is touched.
func uninstallRecord(dir string) (map[int]*windows.SID, string) {
	path := filepath.Join(dir, sidRecordName)
	// The folder above it first: a link there would hide a record, so a
	// pairing's folder missing through one is not "no record".
	if err := notLink(filepath.Dir(dir)); err != nil && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil, fmt.Sprintf("%s can't be inspected (%v)", path, err)
	}
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil, ""
	} else if err != nil {
		return nil, fmt.Sprintf("%s can't be read: its folder could not be read (%v)", path, err)
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := notLink(d); err != nil {
			return nil, fmt.Sprintf("%s can't be inspected (%v)", path, err)
		}
	}
	// Another program holding it open (an antivirus scan, a backup) is
	// waited for a few seconds; then it is not trusted, and uninstall
	// goes on (the lead's call, GC #36371).
	rec, err := readRecordRetrying(dir)
	switch {
	case errors.Is(err, errNoRecord):
		return nil, ""
	case err != nil:
		return nil, fmt.Sprintf("%s can't be read (%s)", path, withoutPath(err, path))
	}
	return rec, ""
}

// readRecordRetrying reads the record, again after each of recordRetries
// while another program holds it open.
func readRecordRetrying(dir string) (map[int]*windows.SID, error) {
	rec, err := recordRead(dir)
	for _, w := range recordRetries {
		if !busy(err) {
			break
		}
		time.Sleep(w)
		rec, err = recordRead(dir)
	}
	return rec, err
}

// recordRetries are the waits before each new read of a record another
// program holds open: about four seconds in all (chosen; not in the
// spec). A variable for tests.
var recordRetries = []time.Duration{100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second}

// withoutPath is err's text without the path it starts with, for a text
// that names the path itself.
func withoutPath(err error, path string) string {
	return strings.TrimPrefix(err.Error(), path+": ")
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
		return fmt.Errorf("the run accounts changed while this uninstall ran: %s. Nothing more was removed. Run uninstall again: it leaves as it is any account that the record of this install doesn't vouch for, and names it", what)
	}
	return nil
}
