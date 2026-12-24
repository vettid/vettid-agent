//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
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
	// From here on the service has the share recorded as unfinished: every
	// way out tells it whether the list was written.
	finish := func(applied bool) int {
		if err := channel.SendShareDone(conn, channel.ShareDone{Applied: applied}); err != nil {
			fail(fmt.Sprintf("the connector service's channel failed: %v", err))
			return 1
		}
		rc, err := channel.Relay(conn, stdout)
		if err != nil {
			return fail(err.Error())
		}
		if !applied && rc == 0 {
			return 1
		}
		return rc
	}
	a, err := share.ParseAccounts(plan.Runners, plan.Member)
	if err != nil {
		fail(err.Error() + "; nothing was changed")
		return finish(false)
	}
	if err := shareWrite(f, a, write, remove, stdout); err != nil {
		fail(err.Error())
		return finish(false)
	}
	return finish(true)
}

// shareHold is share.Hold; a variable for tests.
var shareHold = share.Hold

// shareWrite changes the folder's access list for the share and says what
// the person should know.
func shareWrite(f *share.Folder, a share.Accounts, write, remove bool, out io.Writer) error {
	switch {
	case remove:
		if err := f.Remove(a); err != nil {
			return fmt.Errorf("the share's entries could not all be removed: %w", err)
		}
		if err := giveBack(f, a, out); err != nil {
			return err
		}
	case write:
		if err := f.Apply(a, true); err != nil {
			return fmt.Errorf("the share's entries could not all be written: %w", err)
		}
	default:
		if err := f.Apply(a, false); err != nil {
			return fmt.Errorf("the share's entries could not all be written: %w", err)
		}
		if err := giveBack(f, a, out); err != nil {
			return err
		}
	}
	if remove {
		return nil
	}
	others, err := f.OtherWrite(a)
	if err != nil {
		return fmt.Errorf("its access list can't be read back: %w", err)
	}
	if len(others) > 0 {
		if write {
			fmt.Fprintf(out, "Note: other entries in %s's access list also give the run accounts write: %s.\n", f.Path, strings.Join(others, ", "))
		} else {
			fmt.Fprintf(out, "Warning: other entries in %s's access list give the run accounts write: %s. This share's deny entries stop that on everything that inherits them; a file or folder inside whose own list doesn't inherit is not covered.\n", f.Path, strings.Join(others, ", "))
		}
	}
	return nil
}

// giveBack is share.Folder.GiveBack, with what it did said.
func giveBack(f *share.Folder, a share.Accounts, out io.Writer) error {
	res, err := f.GiveBack(a)
	if res.Owners > 0 {
		fmt.Fprintf(out, "%d files and folders a run account owned in %s are now the member's.\n", res.Owners, f.Path)
	}
	if res.Lists > 0 {
		fmt.Fprintf(out, "%d files and folders in %s had their own entries for a run account; those entries are removed.\n", res.Lists, f.Path)
	}
	if err != nil {
		return fmt.Errorf("what the run accounts own inside could not all be given to the member: %w", err)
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
