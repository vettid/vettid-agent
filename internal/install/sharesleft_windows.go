package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
)

// sharesLeftName is the file in the pairing's program folder that lists
// the shares an uninstall has yet to finish: written with every recorded
// share before the first one's entries are removed, and rewritten without
// each folder once its removal is finished. The record of the shares is
// in the state folder, which uninstall removes; this file keeps what is
// left for a later uninstall, while the run accounts it names are still
// there. Administrators and SYSTEM only, set when it is made (chosen; not
// in the spec).
const sharesLeftName = "shares.left"

// sharesLeft is that file's content.
type sharesLeft struct {
	// Runners are the run accounts' SIDs, slot 1 then slot 2; one may be
	// "", a SID not known, whose entries are left as they are.
	Runners []string `json:"runners"`
	// Member is the member's SID.
	Member string `json:"member"`
	// Folders are the shared folders whose entries are not yet removed.
	Folders []string `json:"folders"`
}

// maxSharesLeft bounds the file, read and written: the bound of the
// shared folders' record (chosen). The list can hold more folders than
// the record, since an earlier list is merged into it; past the bound,
// writing it fails, nothing is removed and every folder is reported.
const maxSharesLeft = share.MaxFile

// Test seams for the file, the real calls outside tests.
var (
	sharesLeftRead   = readSharesLeft
	sharesLeftWrite  = writeSharesLeft
	sharesLeftRemove = func(dir string) error { return removeIfThere(filepath.Join(dir, sharesLeftName)) }
	sharesLeftAside  = asideSharesLeft
	sharesAsideThere = asideLeft
	// uninstallShareLock is shareLockAt, with uninstall's own text when it
	// is taken: uninstall holds the share lock.
	uninstallShareLock = func(dir string) (func() error, error) {
		unlock, err := shareLockAt(dir)
		if errors.Is(err, ErrShareLocked) {
			return nil, &shareLockedError{lock: filepath.Join(dir, "share.lock")}
		}
		return unlock, err
	}
	// sidThere says whether sid names an account on this computer.
	sidThere = func(sid *windows.SID) (bool, error) {
		_, _, _, err := sid.LookupAccount("")
		if errors.Is(err, windows.ERROR_NONE_MAPPED) {
			return false, nil
		}
		return err == nil, err
	}
)

// readSharesLeft reads the file in dir as readSIDRecord reads its record:
// not a link, owned by Administrators or SYSTEM, no entry letting anyone
// else change it. nil, nil when it is not there.
func readSharesLeft(dir string) (*sharesLeft, error) {
	path := filepath.Join(dir, sharesLeftName)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Backup semantics so that a folder by its name opens too, and is
	// found to be one below: never a passing error.
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
		return nil, nil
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
		return nil, fmt.Errorf("%s is not a plain file: %w", path, errBadList)
	}
	if err := adminOnlyFile(h); err != nil {
		var errno windows.Errno
		if errors.As(err, &errno) {
			// Its security could not be read: that may pass.
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return nil, fmt.Errorf("%s: %w: %w", path, errBadList, err)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSharesLeft+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(b) > maxSharesLeft {
		return nil, fmt.Errorf("%s is too large: %w", path, errBadList)
	}
	return parseSharesLeft(path, b)
}

func parseSharesLeft(path string, b []byte) (*sharesLeft, error) {
	var l sharesLeft
	if err := json.Unmarshal(b, &l); err != nil || len(l.Runners) != runner.Slots || l.Member == "" || l.Folders == nil {
		return nil, fmt.Errorf("%s is not of its form: %w", path, errBadList)
	}
	var seen []*windows.SID
	if l.Runners[0] == "" && l.Runners[1] == "" {
		return nil, fmt.Errorf("%s is not of its form: %w", path, errBadList)
	}
	for i, s := range append(append([]string{}, l.Runners...), l.Member) {
		if s == "" && i < runner.Slots {
			continue
		}
		sid, err := windows.StringToSid(s)
		if err != nil {
			return nil, fmt.Errorf("%s is not of its form: %w", path, errBadList)
		}
		for _, o := range seen {
			if o.Equals(sid) {
				return nil, fmt.Errorf("%s names one SID twice: %w", path, errBadList)
			}
		}
		seen = append(seen, sid)
	}
	for _, d := range l.Folders {
		if d == "" {
			return nil, fmt.Errorf("%s is not of its form: %w", path, errBadList)
		}
	}
	return &l, nil
}

// writeSharesLeft writes l in dir: a new file made with recordSDDL, moved
// over the old one (a move keeps the new file's owner and list), or, with
// no folder left in l, removes it.
func writeSharesLeft(dir string, l *sharesLeft) error {
	path := filepath.Join(dir, sharesLeftName)
	if len(l.Folders) == 0 {
		return removeIfThere(path)
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if len(b) > maxSharesLeft {
		return fmt.Errorf("the list would be %d bytes, more than the %d it may be", len(b), maxSharesLeft)
	}
	next := path + ".next"
	if err := removeIfThere(next); err != nil {
		return err
	}
	if err := writeNewWithAccess(next, b, recordSDDL); err != nil {
		return err
	}
	from, _ := windows.UTF16PtrFromString(next)
	to, _ := windows.UTF16PtrFromString(path)
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return withCleanup(err, removeIfThere(next))
	}
	return nil
}

// shareLockedError is uninstall's refusal while the share lock is held.
type shareLockedError struct{ lock string }

func (e *shareLockedError) Error() string {
	return fmt.Sprintf("a share command is running on this computer (%s is there): wait for it to end, then run uninstall again; if no share command is running, the file was left, by a power loss say, and an administrator may delete it", e.lock)
}

func (e *shareLockedError) Unwrap() error { return ErrShareLocked }

// errBadList: the list of shares left is of a bad form, owner or access,
// which no retry changes; such a list is moved aside (asideSharesLeft).
var errBadList = errors.New("it is not a list uninstall can use")

// asideSharesLeftName is where a list that can't be read is moved, in
// the same folder, untouched: the first of it and asideSharesLeftName.2
// to .9 that is free (chosen; not in the spec).
const asideSharesLeftName = sharesLeftName + ".unread"

// asideNames are the names a list moved aside may have.
func asideNames() []string {
	names := []string{asideSharesLeftName}
	for i := 2; i <= 9; i++ {
		names = append(names, fmt.Sprintf("%s.%d", asideSharesLeftName, i))
	}
	return names
}

// asideSharesLeft moves the list in dir aside, never over another file:
// its new path.
func asideSharesLeft(dir string) (string, error) {
	from, _ := windows.UTF16PtrFromString(filepath.Join(dir, sharesLeftName))
	for _, n := range asideNames() {
		aside := filepath.Join(dir, n)
		to, _ := windows.UTF16PtrFromString(aside)
		err := windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_FILE_EXISTS) {
			continue
		}
		if err != nil {
			return "", err
		}
		return aside, nil
	}
	return "", fmt.Errorf("%s to .9 are all there already", asideSharesLeftName)
}

// asideLeft lists the lists moved aside in dir by an uninstall, now or
// before (sharesAsideThere is it, a test seam).
func asideLeft(dir string) []string {
	var out []string
	for _, n := range asideNames() {
		p := filepath.Join(dir, n)
		if _, err := os.Lstat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// withoutFolder is folders less folder (share.SameFolder: case kept, the
// drive letter aside).
func withoutFolder(folders []string, folder string) []string {
	out := []string{}
	for _, d := range folders {
		if !share.SameFolder(d, folder) {
			out = append(out, d)
		}
	}
	return out
}
