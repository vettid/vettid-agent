package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	// shareTime bounds the shares' part of an uninstall, so that no
	// folder takes it all (chosen; not in the spec): a folder not done by
	// then is named as left.
	shareTime = 10 * time.Minute
	shareNow  = time.Now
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
	// Unread: the record of the shares, or the list an earlier uninstall
	// left, could not be read, so shared folders may hold entries no one
	// knows of (the why).
	Unread string
	// Keep: the record of the shares in the state folder may be the only
	// place a folder left is known (the list of shares left was not
	// written, or the record could not be opened or read), so the state
	// folder is kept while a run account is left (keepState).
	Keep bool
	// Listed: the program folder holds the list of shares left
	// (sharesLeftName), to be removed once the run accounts are gone or
	// every share is removed (finishSharesLeft).
	Listed bool
	// ListStale: a rewrite of the list after a removal failed (why): it
	// still names a folder already done, which a later uninstall goes
	// through again, changing nothing there.
	ListStale string
	// SetAside: an earlier list that could not be read, moved aside to
	// this path, untouched, for an administrator to look at.
	SetAside string
	// NoEntries are folders of a final share done whose own list held no
	// entry for a run account: perhaps not the folder that was shared
	// (moved, and another put at its path).
	NoEntries []string
	// SIDs are the run accounts' SIDs whose entries were removed, by
	// slot: the account's now, or the one install recorded for an
	// account gone, when it names no account.
	SIDs map[int]*windows.SID
}

// removeShares removes every recorded share's entries (final, pending or
// being removed: any may have entries), and those of every folder the
// list an earlier uninstall left names, each from a folder held as share
// --remove holds it, before the run accounts are deleted. The run
// accounts are live's (by slot), or for one gone, recorded's, used only
// if it names no account now. The list in the program folder progDir is
// written with every folder before the first removal, and rewritten
// without each folder once its removal is finished, so a later uninstall
// finds what is left once the state folder is gone. One that fails does
// not stop the others; one that is busy is tried again briefly first; the
// whole is bounded by shareTime (chosen; not in the spec). Where folders
// are known and no list is written, Keep is set: the state folder is the
// only record of them.
func removeShares(n, state, progDir string, owner *windows.SID, recorded, live map[int]*windows.SID) sharesUndone {
	out := sharesUndone{SIDs: map[int]*windows.SID{}}
	// For the report, until the SIDs used are known: each account's now,
	// or the one install recorded.
	for slot := 1; slot <= runner.Slots; slot++ {
		if out.SIDs[slot] = live[slot]; out.SIDs[slot] == nil {
			out.SIDs[slot] = recorded[slot]
		}
	}
	var unread []string
	prior, err := sharesLeftRead(progDir)
	priorBad := err != nil
	if priorBad {
		unread = append(unread, "the list of shares an earlier uninstall left: "+err.Error())
	}
	out.Listed = prior != nil
	rs, err := sharesRead(state, owner)
	if err != nil {
		unread = append(unread, err.Error())
		if !errors.Is(err, share.ErrBadRecord) {
			// Not opened or not read: it may still be read later.
			out.Keep = true
		}
	}
	out.Unread = strings.Join(unread, "; ")
	var folders []string
	add := func(d string) {
		for _, f := range folders {
			if strings.EqualFold(f, d) {
				return
			}
		}
		folders = append(folders, d)
	}
	if prior != nil {
		for _, d := range prior.Folders {
			add(d)
		}
	}
	final := map[string]bool{}
	for _, r := range rs {
		add(r.Folder)
		final[strings.ToLower(r.Folder)] = r.State == share.Final
	}
	if priorBad {
		// Never overwritten: moved aside, untouched, before a new list is
		// written. If it can't be, nothing is removed, and it stays.
		aside, err := sharesLeftAside(progDir)
		if err != nil {
			out.Keep = len(folders) > 0
			for _, d := range folders {
				out.Left = append(out.Left, shareLeft{Folder: d, Why: fmt.Sprintf("the list of shares an earlier uninstall left can't be read, nor moved aside (%v), so it is kept as it is and no share's entries were removed", err)})
			}
			return out
		}
		out.SetAside = aside
	}
	if len(folders) == 0 {
		return out
	}
	fail := func(why string) sharesUndone {
		out.Keep = true
		for _, d := range folders {
			out.Left = append(out.Left, shareLeft{Folder: d, Why: why})
		}
		return out
	}
	var a share.Accounts
	for i := range a.Runners {
		slot := i + 1
		now := live[slot]
		var was *windows.SID
		if prior != nil {
			was, _ = windows.StringToSid(prior.Runners[i])
			if now != nil && !now.Equals(was) {
				return fail(fmt.Sprintf("the run account of slot %d now has the SID %s, not %s, which an earlier uninstall listed", slot, now, was))
			}
		}
		if now == nil {
			// Not this computer's account now: the SID listed, or else the
			// one install recorded, is used only if it names no account at
			// all.
			if was == nil {
				was = recorded[slot]
			}
			if was == nil {
				return fail(fmt.Sprintf("the SID of the run account of slot %d is not known", slot))
			}
			there, err := sidThere(was)
			if err != nil {
				return fail(fmt.Sprintf("the SID %s of slot %d's run account could not be looked up: %v", was, slot, err))
			}
			if there {
				return fail(fmt.Sprintf("the SID %s of slot %d's run account, which is gone, now names another account", was, slot))
			}
			now = was
		}
		a.Runners[i] = now
		out.SIDs[slot] = now
	}
	m, err := shareMember(n)
	switch {
	case prior != nil && err != nil:
		// The configuration is removed by an uninstall that went on.
		m, _ = windows.StringToSid(prior.Member)
	case err != nil:
		return fail(fmt.Sprintf("the member could not be read from the configuration: %v", err))
	case prior != nil && m.String() != prior.Member:
		return fail(fmt.Sprintf("the configuration's member %s is not %s, which an earlier uninstall listed", m, prior.Member))
	}
	a.Member = m
	own, err := shareOwn()
	if err != nil {
		return fail(fmt.Sprintf("the connector's own folders could not be read: %v", err))
	}
	list := &sharesLeft{Runners: []string{a.Runners[0].String(), a.Runners[1].String()}, Member: a.Member.String(), Folders: folders}
	if err := sharesLeftWrite(progDir, list); err != nil {
		return fail(fmt.Sprintf("the list of shares left could not be written in the program folder, so no share's entries were removed: %v", err))
	}
	out.Listed = true
	until := shareNow().Add(shareTime)
	for _, d := range folders {
		if !shareNow().Before(until) {
			out.Left = append(out.Left, shareLeft{Folder: d, Why: fmt.Sprintf("uninstall's time for the shared folders (%v) ran out before this one", shareTime)})
			continue
		}
		had, err := shareUndo(d, a, own, until)
		for _, w := range shareRetries {
			if !busy(err) || !shareNow().Add(w).Before(until) {
				break
			}
			time.Sleep(w)
			had, err = shareUndo(d, a, own, until)
		}
		if err != nil {
			out.Left = append(out.Left, shareLeft{Folder: d, Why: uninstallWhy(err)})
			continue
		}
		out.Removed = append(out.Removed, d)
		if !had && final[strings.ToLower(d)] {
			out.NoEntries = append(out.NoEntries, d)
		}
		list.Folders = withoutFolder(list.Folders, d)
		if err := sharesLeftWrite(progDir, list); err != nil {
			out.ListStale = err.Error()
		}
	}
	return out
}

// uninstallWhy is err's text as uninstall gives it: what share says to
// run again is uninstall here.
func uninstallWhy(err error) string {
	return strings.NewReplacer("run share again", "run uninstall again", "run the command again", "run uninstall again").Replace(err.Error())
}

// keepState says whether the state folder is kept for the shares: it may
// be their only record (s.Keep), and a run account is left, whose entries
// still give it access. With every run account gone it would never be
// needed, so it is not kept.
func keepState(s sharesUndone, runnerLeft bool) bool { return s.Keep && runnerLeft }

// finishSharesLeft removes the list of shares left from the program
// folder once the run accounts are gone (what is left then gives them
// nothing) or every share's entries are removed; otherwise it is kept,
// and named, for a later uninstall.
func finishSharesLeft(u *Uninstalled, progDir string, s sharesUndone, accountsGone bool) {
	if !s.Listed {
		return
	}
	if accountsGone || (len(s.Left) == 0 && s.Unread == "") {
		if err := sharesLeftRemove(progDir); err != nil {
			u.Left = append(u.Left, fmt.Sprintf("%s (%v)", filepath.Join(progDir, sharesLeftName), err))
		}
		return
	}
	u.Left = append(u.Left, fmt.Sprintf("%s (the list of shared folders whose entries are left, kept for uninstall to be run again)", filepath.Join(progDir, sharesLeftName)))
}

// busy: something else holds the folder or a file in it for now: a
// sharing or lock violation, as a Windows error or an NT status, or an
// oplock another program holds.
func busy(err error) bool {
	for _, e := range []error{windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION,
		windows.STATUS_SHARING_VIOLATION, windows.STATUS_FILE_LOCK_CONFLICT, windows.STATUS_LOCK_NOT_GRANTED, share.ErrOplocked} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// undoShare holds folder and removes the share's entries from it and
// from what is inside, as share --remove does; had says the folder itself
// held an entry for a run account.
func undoShare(folder string, a share.Accounts, own []string, until time.Time) (had bool, err error) {
	f, err := share.Hold(folder, own)
	if err != nil {
		return false, err
	}
	defer f.Close()
	f.SetDeadline(until)
	found, err := f.Entries(a)
	if err != nil {
		return false, err
	}
	if _, err := f.Remove(a); err != nil {
		return false, err
	}
	return found.Runners > 0, nil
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
func readShares(state string, owner *windows.SID) ([]share.Record, error) {
	var rs []share.Record
	err := withPrivileges(func() error {
		p, err := windows.UTF16PtrFromString(state)
		if err != nil {
			return err
		}
		dh, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("the state folder could not be opened: %w", err)
		}
		defer windows.CloseHandle(dh)
		// A folder, not a link, owned by the pairing's service, as
		// removeTree checks it.
		if err := ownFolder(dh, owner); err != nil {
			return fmt.Errorf("the state folder: %w", err)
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
// grants is said of each run account by itself: one deleted (or gone
// before) leaves entries that give it nothing; one left keeps its access.
// The member's own entry, and on a read-only share the OWNER RIGHTS
// entry, may be left either way, and files the run accounts owned. A
// rerun is offered only where something is kept for it (kept: the state
// folder or the list of shares left).
func reportShares(u *Uninstalled, s sharesUndone, gone map[int]bool, kept bool) {
	for _, f := range s.Removed {
		u.Removed = append(u.Removed, "the shared folder entries on "+displayPath(f))
	}
	for _, f := range s.NoEntries {
		u.Left = append(u.Left, fmt.Sprintf("the shared folder %s held no entry for the run accounts: it may not be the folder that was shared (moved away, say, and another put at its path); the one shared, wherever it is now, may still hold its entries", displayPath(f)))
	}
	var each []string
	left := false
	for slot := 1; slot <= runner.Slots; slot++ {
		sid := "its SID not known"
		if v := s.SIDs[slot]; v != nil {
			sid = v.String()
		}
		if gone[slot] {
			each = append(each, fmt.Sprintf("The run account of slot %d (%s) is deleted, so its entries give nobody access.", slot, sid))
		} else {
			left = true
			each = append(each, fmt.Sprintf("The run account of slot %d (%s) was not deleted, so its entries still give it access.", slot, sid))
		}
	}
	tail := strings.Join(each, " ") + " The member's own entry, and on a read-only share an OWNER RIGHTS entry, may be left too, and files the run accounts owned."
	switch {
	case left && kept:
		tail += " Run uninstall again to remove them."
	case left:
		tail += " Nothing records them now: take them off by hand, in the folder's Properties, Security."
	}
	if s.Unread != "" {
		u.Left = append(u.Left, fmt.Sprintf("the record of shared folders, which could not be read (%s): folders shared with this pairing may still hold the run accounts' entries. %s", s.Unread, tail))
	}
	for _, l := range s.Left {
		u.Left = append(u.Left, fmt.Sprintf("the shared folder %s (%s): its entries may still be there. A folder moved out of it before keeps the entries it had. %s", displayPath(l.Folder), l.Why, tail))
	}
	if s.ListStale != "" {
		u.Left = append(u.Left, fmt.Sprintf("the list of shares left could not be rewritten after a removal (%s): it may name a folder already done, which a later uninstall goes through again, changing nothing there", s.ListStale))
	}
	if s.SetAside != "" {
		u.Left = append(u.Left, fmt.Sprintf("%s (a list of shares an earlier uninstall left, which could not be read: moved aside, untouched; the folders it names may still hold entries)", displayPath(s.SetAside)))
	}
}

// displayPath is p as display text: a control, format (Cf, which holds
// the bidirectional marks), line or paragraph separator character is
// shown as its code (\u{...}), so a folder's name can't change how the
// rest of the text reads.
func displayPath(p string) string {
	var b strings.Builder
	for _, c := range p {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) || c == utf8.RuneError {
			fmt.Fprintf(&b, "\\u{%x}", c)
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}
