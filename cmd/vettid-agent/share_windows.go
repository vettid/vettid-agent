//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	installer "github.com/vettid/vettid-agent/internal/install"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/share"
)

// shareFolder is `share --name n [--write|--remove] folder` (AGENT-PLAN
// A5.5a), run as an elevated administrator. It holds the folder open,
// never following a link, and checks it through that handle; asks the
// service, which records the share before anything changes and answers
// with the run accounts' SIDs; writes the folder's access list through the
// same handle; and tells the service whether it did, which then makes the
// record final or keeps it unfinished. The service never opens the folder.
func shareFolder(n, folder string, write, remove bool, stdout, stderr io.Writer) int {
	fail := func(text string) int {
		fmt.Fprintf(stderr, "vettid-agent share: %s\n", text)
		return 1
	}
	// Elevation first: the lock's file can't be made without it, which
	// would read as a lock held.
	if !shareElevated() {
		return fail(TextNeedsAdmin)
	}
	// One share command at a time on the computer, for every pairing,
	// held until this one exits (chosen; not in the spec).
	unlock, err := shareLock()
	if err != nil {
		return fail(fmt.Sprintf("%v; nothing was changed", err))
	}
	defer unlock()
	own, err := ownFolders()
	if err != nil {
		return fail(fmt.Sprintf("the connector's own folders can't be read, so nothing was changed: %v", err))
	}
	f, err := shareHold(folder, own)
	if err != nil {
		if remove && (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)) {
			// Never taken for gone: a folder above it may only be renamed for
			// now, and the entries with it (chosen; not in the spec).
			return fail(fmt.Sprintf("%s can't be found, so its entries can't be removed: %v. If it was deleted, make an empty folder at that path and run share --remove again: that clears its record.", folder, err))
		}
		if remove {
			return fail(fmt.Sprintf("%s's entries can't be removed: %v", folder, err))
		}
		return fail(fmt.Sprintf("%s can't be shared: %v", folder, err))
	}
	defer f.Close()
	ctx, stop := mcpSignals(context.Background())
	defer stop()
	conn, err := dialService(ctx, n, channel.OpShare)
	// Ctrl-C ends the client again from here on, in the walk too (an
	// oplock on a file inside can stall it): the service then keeps the
	// share unfinished.
	stop()
	if err != nil {
		return dialFailed("share", channel.OpShare, err, stderr)
	}
	defer conn.Close()
	if err := channel.SendShare(conn, channel.ShareRequest{Folder: f.Path, Write: write, Remove: remove}); err != nil {
		return fail(fmt.Sprintf("the connector service's channel failed: %v", err))
	}
	plan, code, err := channel.ReadSharePlan(conn, stdout)
	switch {
	case err != nil:
		return fail(fmt.Sprintf("the connector service's answer can't be read, so nothing was changed: %v", err))
	case plan == nil:
		return code
	}
	// From here on the service has the share recorded as unfinished and
	// holds runs: every way out tells it whether the list was written.
	//
	// The client writes only while the service holds runs. Once the plan
	// is read, the service's end is read for good: if it ends before the
	// client has sent its word (the service stopped or restarted), the
	// client ends at once, and it ends by its own timer a minute before
	// the service stops waiting for it, so a run let start again never
	// meets a write still going (chosen; not in the spec). What is left
	// is the moment between a service's end and this process's exit: a
	// new service must start, reach the vault and log a runner on before
	// a run can use the folder.
	// state: 0 while writing; 1 once the word is being sent; 2 once the
	// client is leaving without it. Only the first change counts.
	var state atomic.Int32
	//
	// The text never holds up the exit: a console write blocks while the
	// administrator has text selected in it, and the walk must not go on
	// meanwhile. It is written in a goroutine, waited for at most a second
	// (os.Exit ends the process with such a write pending: measured).
	left := make(chan struct{})
	leave := func(text string) {
		if !state.CompareAndSwap(0, 2) {
			return
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			fmt.Fprintf(stderr, "vettid-agent share: %s\n", text)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		close(left)
		shareExit(1)
	}
	type relayed struct {
		rc  int
		err error
	}
	answer := make(chan relayed, 1)
	go func() {
		rc, err := channel.Relay(conn, stdout)
		leave(textShareServiceGone) // only before the word
		answer <- relayed{rc, err}
	}()
	timer := time.AfterFunc(shareClientWait, func() { leave(textShareClientTimeout) })
	defer timer.Stop()
	finish := func(applied bool) int {
		if !state.CompareAndSwap(0, 1) {
			// Leaving: its exit is under way, once its text is out (or a
			// second has passed).
			<-left
			return 1
		}
		timer.Stop()
		if err := channel.SendShareDone(conn, channel.ShareDone{Applied: applied}); err != nil {
			fail(fmt.Sprintf("the connector service's channel failed: %v", err))
			return 1
		}
		r := <-answer
		if r.err != nil {
			return fail(r.err.Error())
		}
		if !applied && r.rc == 0 {
			return 1
		}
		return r.rc
	}
	a, err := share.ParseAccounts(plan.Runners, plan.Member)
	if err == nil {
		err = checkPlan(n, a)
	}
	if err != nil {
		fail(err.Error() + "; nothing was changed")
		return finish(false)
	}
	if err := shareWriteStep(f, a, write, remove, stdout); err != nil {
		fail(err.Error())
		return finish(false)
	}
	return finish(true)
}

// checkPlan checks the service's answer against this computer, as the
// elevated client sees it, before anything is written with it: the
// service runs in a less trusted account than the administrator, and
// the plan's accounts get rights on the folder (or, on a removal, give
// what they own to the member). The runners must be this pairing's two
// local run accounts, by name; the member the one this pairing was
// installed for, as its configuration (which only an administrator can
// change) names it.
func checkPlan(n string, a share.Accounts) error {
	for i, r := range a.Runners {
		want, ok, err := planRunnerSID(n, i+1)
		switch {
		case err != nil:
			return fmt.Errorf("run account %d of pairing %s can't be looked up: %w", i+1, n, err)
		case !ok:
			return fmt.Errorf("pairing %s has no run account %d on this computer", n, i+1)
		case !want.Equals(r):
			return fmt.Errorf("the connector service named an account that is not pairing %s's run account %d", n, i+1)
		}
	}
	m, err := planMember(n)
	if err != nil {
		return fmt.Errorf("pairing %s's configuration can't be read: %w", n, err)
	}
	if want, err := windows.StringToSid(m); err != nil || !want.Equals(a.Member) {
		return fmt.Errorf("the connector service named a member that is not the one pairing %s is installed for", n)
	}
	return nil
}

// planRunnerSID and planMember are runner.LocalSID and the member's SID
// in the pairing's configuration; variables for tests.
var (
	planRunnerSID = runner.LocalSID
	planMember    = func(n string) (string, error) {
		c, err := channel.ReadServiceConfig(n)
		return c.Member, err
	}
)

// shareHold is share.Hold; a variable for tests.
var shareHold = share.Hold

// Texts of a client that ends before it has sent its word.
const (
	textShareServiceGone   = "the connector service stopped while this command was writing, so it stopped too; the share stays unfinished. Run the command again once the service runs."
	textShareClientTimeout = "this command ran too long, so it stopped before the connector service stops waiting for it; the share stays unfinished. Run the command again."
)

// shareExit ends the process; a test seam.
var shareExit = os.Exit

// shareClientWait is how long the client may write: a minute less than
// the service waits for its word (shareWait); a test seam.
var shareClientWait = shareWait - time.Minute

// shareElevated says whether this process is elevated; a test seam.
var shareElevated = func() bool { return windows.GetCurrentThreadEffectiveToken().IsElevated() }

// shareLock is installer.ShareLock; a test seam.
var shareLock = installer.ShareLock

// shareWriteStep is shareWrite; a test seam.
var shareWriteStep = shareWrite

// shareWrite changes the folder's access list for the share, and every
// list inside, and says what the person should know.
func shareWrite(f *share.Folder, a share.Accounts, write, remove bool, out io.Writer) error {
	var res share.WalkResult
	var err error
	if remove {
		res, err = f.Remove(a)
	} else {
		res, err = f.Apply(a, write)
	}
	if res.Owners > 0 {
		fmt.Fprintf(out, "%d files and folders a run account owned in %s are now the member's.\n", res.Owners, f.Path)
	}
	if err != nil {
		if remove {
			return fmt.Errorf("the share's entries could not all be removed: %w", err)
		}
		return fmt.Errorf("the share's entries could not all be written: %w", err)
	}
	if remove {
		return nil
	}
	if write && res.Linked > 0 {
		fmt.Fprintf(out, "Note: %d files in %s have a second name (a hard link), which may be outside it; runs can change them there too. The first: %s.\n",
			res.Linked, f.Path, strings.Join(res.LinkedPaths, ", "))
	}
	others, err := f.OtherWrite(a)
	if err != nil {
		return fmt.Errorf("its access list can't be read back: %w", err)
	}
	if len(others) > 0 {
		if write {
			fmt.Fprintf(out, "Note: other entries in %s's access list also give the run accounts write: %s.\n", f.Path, strings.Join(others, ", "))
		} else {
			fmt.Fprintf(out, "Warning: other entries in %s's access list give the run accounts write: %s. This share's deny entries stop that.\n", f.Path, strings.Join(others, ", "))
		}
	}
	return nil
}

// ownFolders are the connector's own folders, %ProgramData%\VettID and
// %ProgramFiles%\VettID, from Windows' known folders, each as written and
// as its final path (a link followed): a share may not be, hold or be
// inside either. One that can't be read is an error: the check would be
// incomplete.
func ownFolders() ([]string, error) {
	var out []string
	for _, id := range []*windows.KNOWNFOLDERID{windows.FOLDERID_ProgramData, windows.FOLDERID_ProgramFiles} {
		p, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			return nil, err
		}
		dir := filepath.Join(p, "VettID")
		out = append(out, dir)
		final, err := followedPath(dir)
		switch {
		case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		case err != nil:
			return nil, fmt.Errorf("%s: %w", dir, err)
		default:
			if !strings.EqualFold(final, dir) {
				out = append(out, final)
			}
		}
	}
	return out, nil
}

// followedPath is path's final path, links followed.
func followedPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	if int(n) >= len(buf) {
		return "", errors.New("its final path is too long")
	}
	s := windows.UTF16ToString(buf[:n])
	if t, ok := strings.CutPrefix(s, `\\?\`); ok && !strings.HasPrefix(t, `UNC\`) {
		return t, nil
	}
	return s, nil
}
