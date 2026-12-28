package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	// this path, untouched, for an administrator to look at. NotAside:
	// why such a list could not be moved aside (it stays as it is).
	SetAside string
	NotAside string
	// NoEntries are folders of a final share done whose own list held no
	// entry for a run account: perhaps not the folder that was shared
	// (moved, and another put at its path).
	NoEntries []string
	// SIDs are the run accounts' SIDs whose entries were removed, by
	// slot: the account's now, or the one install recorded for an
	// account gone, when it names no account.
	SIDs map[int]*windows.SID
	// Unknown are the slots whose entries were left as they are (an
	// account left as it is, or no SID known); Unattributed, the folders
	// done (or not, with no run account's SID at all) where such entries
	// may be left.
	Unknown      []int
	Unattributed []string
	// Folders are every shared folder known, from the record of the
	// shares and the list an earlier uninstall left, before any is done.
	Folders []string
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
func removeShares(n, state, progDir string, owner *windows.SID, recorded, live map[int]*windows.SID, found func([]string)) sharesUndone {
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
	for _, w := range shareRetries {
		if err == nil || errors.Is(err, errBadList) {
			break
		}
		time.Sleep(w)
		prior, err = sharesLeftRead(progDir)
	}
	// priorBad: of a bad form, owner or access, so moved aside; priorErr:
	// not read for another reason, so it stays and nothing is removed.
	priorBad := errors.Is(err, errBadList)
	priorErr := err != nil && !priorBad
	if prior != nil {
		// A slot with no SID yet takes the list's, before any return: the
		// report, and what is kept for its account, go by it.
		for slot := 1; slot <= runner.Slots; slot++ {
			if out.SIDs[slot] == nil {
				out.SIDs[slot], _ = windows.StringToSid(prior.Runners[slot-1])
			}
		}
	}
	if err != nil {
		unread = append(unread, "the list of shares an earlier uninstall left: "+err.Error())
	}
	out.Listed = prior != nil || priorErr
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
	// Folders are told apart as the record tells them: with case kept,
	// the drive letter aside (share.SameFolder).
	add := func(d string) {
		for _, f := range folders {
			if share.SameFolder(f, d) {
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
	final := func(d string) bool {
		i := share.Find(rs, d)
		return i >= 0 && rs[i].State == share.Final
	}
	for _, r := range rs {
		add(r.Folder)
	}
	// Told as soon as they are known, so that a stop or a crash from here
	// on doesn't lose them.
	out.Folders = folders
	if found != nil && len(folders) > 0 {
		found(slices.Clone(folders))
	}
	if priorErr {
		// It may name folders the record doesn't: nothing is removed
		// while it can't be read, and it stays as it is.
		out.Keep = out.Keep || len(folders) > 0
		for _, d := range folders {
			out.Left = append(out.Left, shareLeft{Folder: d, Why: "the list of shares an earlier uninstall left can't be read now, so it is kept as it is and no share's entries were removed"})
		}
		return out
	}
	if priorBad {
		// Never overwritten: moved aside, untouched, before a new list is
		// written. If it can't be, nothing is removed, and it stays.
		aside, err := sharesLeftAside(progDir)
		if err != nil {
			out.NotAside = err.Error()
			out.Keep = out.Keep || len(folders) > 0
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
		out.Keep = true // folders are known here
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
		if prior != nil && prior.Runners[i] != "" {
			was, _ = windows.StringToSid(prior.Runners[i])
			if now != nil && !now.Equals(was) {
				return fail(fmt.Sprintf("the run account of slot %d now has the SID %s, not %s, which an earlier uninstall listed", slot, now, was))
			}
		}
		if now == nil {
			// Not an account this uninstall removes: the SID listed, or
			// else the one install recorded, is used only if it names no
			// account at all. Otherwise its entries are left as they are
			// (an account left as it is, or no SID known): never guessed,
			// and kept apart from what a rerun can finish.
			if was == nil {
				was = recorded[slot]
			}
			there := false
			if was != nil {
				var err error
				if there, err = sidThere(was); err != nil {
					return fail(fmt.Sprintf("the SID %s of slot %d's run account could not be looked up: %v", was, slot, err))
				}
			}
			if was == nil || there {
				out.Unknown = append(out.Unknown, slot)
				out.SIDs[slot] = nil
				continue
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
	// The three SIDs differ, as the list's read checks: a list naming one
	// twice would be refused by the next uninstall.
	if len(out.Unknown) == runner.Slots {
		// No run account's entries to take off: each folder is named,
		// and nothing is kept for it.
		for _, d := range folders {
			out.Unattributed = append(out.Unattributed, d)
		}
		return out
	}
	differ := func(x, y *windows.SID) bool { return x == nil || y == nil || !x.Equals(y) }
	if !differ(a.Runners[0], a.Runners[1]) || !differ(a.Member, a.Runners[0]) || !differ(a.Member, a.Runners[1]) {
		return fail(fmt.Sprintf("the run accounts' SIDs %s and %s and the member's %s are not three different SIDs", a.Runners[0], a.Runners[1], a.Member))
	}
	sidText := func(s *windows.SID) string {
		if s == nil {
			return ""
		}
		return s.String()
	}
	list := &sharesLeft{Runners: []string{sidText(a.Runners[0]), sidText(a.Runners[1])}, Member: a.Member.String(), Folders: folders}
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
		// had: any try found a run-account entry on the folder itself (a
		// try that failed inside may have removed them already).
		had, err := shareUndo(d, a, own, until)
		for _, w := range shareRetries {
			if !busy(err) || !shareNow().Add(w).Before(until) {
				break
			}
			time.Sleep(w)
			var h bool
			h, err = shareUndo(d, a, own, until)
			had = had || h
		}
		if err != nil {
			out.Left = append(out.Left, shareLeft{Folder: d, Why: uninstallWhy(err)})
			continue
		}
		out.Removed = append(out.Removed, d)
		// Entries of a SID not known may be left there: named.
		if len(out.Unknown) > 0 {
			out.Unattributed = append(out.Unattributed, d)
		}
		// Not said after an earlier uninstall's list: that one may have
		// cleared the folder already.
		// Said only when both run accounts' entries were looked for.
		if !had && prior == nil && final(d) && len(out.Unknown) == 0 {
			out.NoEntries = append(out.NoEntries, d)
		}
		list.Folders = withoutFolder(list.Folders, d)
		if err := sharesLeftWrite(progDir, list); err != nil {
			out.ListStale = err.Error()
			continue
		}
		// A good write names only what is left: no longer stale.
		out.ListStale = ""
		// A list written with no folder is removed.
		out.Listed = len(list.Folders) > 0
	}
	return out
}

// uninstallWhy is err's text as uninstall gives it: share's advice to run
// it again, or to share another folder, is left out (reportShares says
// whether a rerun helps).
func uninstallWhy(err error) string {
	var pe *share.PathError
	switch {
	case errors.As(err, &pe):
		return fmt.Sprintf("its real path is now %s, not the one recorded (a folder above it is a link, or a drive letter is substituted); uninstall does not go through it", pe.Final)
	case errors.Is(err, share.ErrDriveRoot):
		return "it is now a drive's root; uninstall does not change it"
	}
	return strings.NewReplacer(
		", then run share again", "",
		", then run the command again", "",
		", then run this command again", "",
		"; run the command again once nothing is changing it", "",
		"; share the folder it leads to instead", "; uninstall does not go through it",
		"; make the folder shallower, or share a folder further down", "; uninstall does not go deeper",
		"; share a folder further down, or move some out", "",
	).Replace(err.Error())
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
// held an entry for a run account, also when the removal then failed.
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
	_, err = f.Remove(a)
	return found.Runners > 0, err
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
func reportShares(u *Uninstalled, s sharesUndone, slots []slotGone, kept bool) {
	for _, f := range s.Removed {
		u.Removed = append(u.Removed, "the shared folder entries on "+displayPath(f))
	}
	for _, f := range s.NoEntries {
		u.Left = append(u.Left, fmt.Sprintf("the shared folder %s held no entry for the run accounts: it may not be the folder that was shared (moved away, say, and another put at its path), or an earlier uninstall already removed them; the one shared, wherever it is now, may still hold its entries", displayPath(f)))
	}
	var each []string
	left, other := false, false
	for i, g := range slots {
		slot := i + 1
		sid := "its SID not known"
		if v := s.SIDs[slot]; v != nil {
			sid = v.String()
		}
		switch {
		case g.Note != "":
			left = true
			each = append(each, fmt.Sprintf("The run account of slot %d is gone, but its SID %s %s, so its entries may give that account access.", slot, sid, displayText(g.Note)))
			if g.Named {
				each = append(each, fmt.Sprintf("That account is likely slot %d's run account under another name: an administrator renames it back to %s, or deletes it, then runs uninstall again.", slot, g.Name))
			} else {
				each = append(each, fmt.Sprintf("Once the SID %s of slot %d's run account can be looked up, run uninstall again.", sid, slot))
			}
		case len(g.Untouched) > 0:
			left = true
			for _, a := range g.Untouched {
				if a.Now == "" {
					each = append(each, fmt.Sprintf("The account %s (%s) has the name of slot %d's run account, and no record of this install vouches for it, so it was left as it is and entries for it may give it access: an administrator takes them off by hand, in the folder's Properties, Security.", a.Name, a.SID, slot))
				} else {
					each = append(each, fmt.Sprintf("Slot %d's run account (%s) is now named %s and was left as it is, so its entries still give it access: an administrator takes them off by hand, in the folder's Properties, Security.", slot, a.SID, displayText(a.Now)))
				}
			}
		case g.Gone && s.SIDs[slot] == nil:
			each = append(each, fmt.Sprintf("The run account of slot %d is deleted; its SID is not known, so whether its entries give an account access can't be told.", slot))
		case g.Gone:
			each = append(each, fmt.Sprintf("The run account of slot %d (%s) is deleted, so its entries give nobody access.", slot, sid))
		default:
			left, other = true, true
			each = append(each, fmt.Sprintf("The run account of slot %d (%s) was not deleted, so its entries still give it access.", slot, sid))
		}
	}
	tail := strings.Join(each, " ") + " The member's own entry, and on a read-only share an OWNER RIGHTS entry, may be left too, and files the run accounts owned."
	switch {
	case other && kept:
		tail += " Run uninstall again to remove them."
	case left && kept:
		// Each account gone by its name has its own way out above.
	case left:
		tail += " Nothing records them now: take them off by hand, in the folder's Properties, Security."
	}
	if s.Unread != "" {
		u.Left = append(u.Left, fmt.Sprintf("the record of shared folders, which could not be read (%s): folders shared with this pairing may still hold the run accounts' entries. %s", displayText(s.Unread), tail))
	}
	for _, l := range s.Left {
		u.Left = append(u.Left, fmt.Sprintf("the shared folder %s (%s): its entries may still be there. A folder moved out of it before keeps the entries it had. %s", displayPath(l.Folder), displayText(l.Why), tail))
	}
	if s.ListStale != "" {
		u.Left = append(u.Left, fmt.Sprintf("the list of shares left could not be rewritten after a removal (%s): it may name a folder already done, which a later uninstall goes through again, changing nothing there", displayText(s.ListStale)))
	}
	if s.NotAside != "" && len(s.Left) == 0 {
		// With a folder known, each folder left says it.
		u.Left = append(u.Left, fmt.Sprintf("the list of shares an earlier uninstall left, which can't be read, could not be moved aside (%s): it is kept as it is, and the folders it names may still hold entries", displayText(s.NotAside)))
	}
	if s.SetAside != "" {
		u.Left = append(u.Left, fmt.Sprintf("%s (a list of shares an earlier uninstall left, which could not be read: moved aside, untouched; the folders it names may still hold entries. %s)", displayPath(s.SetAside), asideAdvice))
	}
}

// slotGone is what is known of a run account at the end of an uninstall:
// Gone, deleted now or before; Note, for one gone before, says its SID
// still names an account, or could not be looked up.
type slotGone struct {
	Gone bool
	Note string
	// Named: the note is that the SID names another account. Name is
	// the run account's name.
	Named bool
	Name  string
	// Untouched are the accounts of the slot left as they are: one under
	// the run account's name that no record vouches for, or the run
	// account under another name now.
	Untouched []UntouchedAccount
}

// asideAdvice is what is said of a list of shares left moved aside.
const asideAdvice = "an administrator looks at it and deletes it. Until then the program folder stays, and an install of this pairing's name is refused"

// maxDisplay bounds a reason as it is shown, in characters (chosen; not
// in the spec).
const maxDisplay = 600

// displayText is a reason as display text: as displayPath shows it, and
// cut to maxDisplay characters in the middle, so that both a long path
// at its start and the cause at its end are kept.
func displayText(s string) string {
	d := []rune(displayPath(s))
	if len(d) <= maxDisplay {
		return string(d)
	}
	head := (maxDisplay - 1) / 2
	tail := maxDisplay - 1 - head
	return string(d[:head]) + "…" + string(d[len(d)-tail:])
}

// displayPath is p as display text (share.Display), so a folder's name
// can't change how the rest of the text reads.
func displayPath(p string) string { return share.Display(p) }

// DisplayText is s as uninstall shows a name or a path it did not choose:
// as displayText.
func DisplayText(s string) string { return displayText(s) }

// DisplayPath is a folder's path as uninstall's reports show it: whole,
// with what a terminal could take for more than text escaped.
func DisplayPath(p string) string { return displayPath(p) }
