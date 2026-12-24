package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
)

// Test seams for the shares' removal, the real calls outside tests.
var (
	sharesRead   = readShares
	shareUndo    = undoShare
	shareMember  = func(n string) (*windows.SID, error) { return configMember(n) }
	shareOwn     = share.OwnFolders
	shareRetries = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
)

// shareLeft is a shared folder whose entries uninstall could not remove.
type shareLeft struct {
	Folder string
	Why    string
}

// sharesUndone is what removing the shares' entries did.
type sharesUndone struct {
	Removed []string
	Left    []shareLeft
	// Unread: the record of the shares could not be read, so shared
	// folders may hold entries no one knows of (the why).
	Unread string
}

// removeShares removes every recorded share's entries (final, pending or
// being removed: any may have entries), each from a folder held as
// share --remove holds it, before the run accounts are deleted. One that
// fails does not stop the others, and one that is busy is tried again
// briefly first (chosen; not in the spec).
func removeShares(n, state string, sids map[int]*windows.SID) sharesUndone {
	var out sharesUndone
	rs, err := sharesRead(state)
	if err != nil {
		out.Unread = err.Error()
		return out
	}
	if len(rs) == 0 {
		return out
	}
	fail := func(why string) sharesUndone {
		for _, r := range rs {
			out.Left = append(out.Left, shareLeft{Folder: r.Folder, Why: why})
		}
		return out
	}
	var a share.Accounts
	for i := range a.Runners {
		if a.Runners[i] = sids[i+1]; a.Runners[i] == nil {
			return fail(fmt.Sprintf("the SID of the run account of slot %d is not known", i+1))
		}
	}
	m, err := shareMember(n)
	if err != nil {
		return fail(fmt.Sprintf("the member could not be read from the configuration: %v", err))
	}
	a.Member = m
	own, err := shareOwn()
	if err != nil {
		return fail(fmt.Sprintf("the connector's own folders could not be read: %v", err))
	}
	for _, r := range rs {
		err := shareUndo(r.Folder, a, own)
		for _, d := range shareRetries {
			if !busy(err) {
				break
			}
			time.Sleep(d)
			err = shareUndo(r.Folder, a, own)
		}
		if err != nil {
			out.Left = append(out.Left, shareLeft{Folder: r.Folder, Why: err.Error()})
			continue
		}
		out.Removed = append(out.Removed, r.Folder)
	}
	return out
}

// busy: something else holds the folder or a file in it for now.
func busy(err error) bool {
	return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}

// undoShare holds folder and removes the share's entries from it and
// from what is inside, as share --remove does.
func undoShare(folder string, a share.Accounts, own []string) error {
	f, err := share.Hold(folder, own)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Remove(a); err != nil {
		return err
	}
	return nil
}

// configMember is the member's SID from the pairing's configuration,
// which only an administrator can change.
func configMember(n string) (*windows.SID, error) {
	c, err := channel.ReadServiceConfig(n)
	if err != nil {
		return nil, err
	}
	return windows.StringToSid(c.Member)
}

// readShares reads the record of the shares in the state folder, which
// only the service's account may open, with the backup privilege, never
// following a link: none when there is no state folder or no record.
func readShares(state string) ([]share.Record, error) {
	var rs []share.Record
	err := withPrivileges(func() error {
		p, err := windows.UTF16PtrFromString(state)
		if err != nil {
			return err
		}
		dh, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("the state folder could not be opened: %w", err)
		}
		defer windows.CloseHandle(dh)
		var fi windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(dh, &fi); err != nil {
			return err
		}
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return errors.New("the state folder is a link or not a folder")
		}
		h, err := openRelativeAs(dh, share.FileName, windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE)
		if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s could not be opened: %w", share.FileName, err)
		}
		f := os.NewFile(uintptr(h), share.FileName)
		defer f.Close()
		var ffi windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &ffi); err != nil {
			return err
		}
		if ffi.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
			return fmt.Errorf("%s is a link or a folder", share.FileName)
		}
		b, err := io.ReadAll(io.LimitReader(f, share.MaxFile+1))
		if err != nil {
			return fmt.Errorf("%s could not be read: %w", share.FileName, err)
		}
		rs, err = share.Parse(b)
		return err
	})
	return rs, err
}

// reportShares names in u what removeShares did. What a folder left still
// grants depends on whether the run accounts are gone: their entries then
// name accounts that no longer exist, which give nobody access.
func reportShares(u *Uninstalled, s sharesUndone, sids map[int]*windows.SID, accountsGone bool) {
	for _, f := range s.Removed {
		u.Removed = append(u.Removed, "the shared folder entries on "+f)
	}
	var who []string
	for slot := 1; slot <= runner.Slots; slot++ {
		if sid := sids[slot]; sid != nil {
			who = append(who, sid.String())
		}
	}
	accounts := "the run accounts (" + strings.Join(who, " and ") + ")"
	if len(who) == 0 {
		accounts = "the run accounts"
	}
	gone := " Those accounts were not deleted, so these entries still give them access: run uninstall again to remove them."
	if accountsGone {
		gone = " Those accounts are deleted, so these entries give nobody access."
	}
	if s.Unread != "" {
		u.Left = append(u.Left, fmt.Sprintf("the record of shared folders, which could not be read (%s): folders shared with this pairing may still hold entries for %s, and files those accounts own.%s", s.Unread, accounts, gone))
	}
	for _, l := range s.Left {
		own := ""
		if accountsGone {
			own = fmt.Sprintf(" To own those files, run as an administrator: takeown /f \"%s\" /r /d y", l.Folder)
		}
		u.Left = append(u.Left, fmt.Sprintf("the shared folder %s (%s): its entries for %s, and any files inside that those accounts own, may still be there.%s%s", l.Folder, l.Why, accounts, gone, own))
	}
}
