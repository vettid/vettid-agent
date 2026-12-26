//go:build windows

package main

import (
	"errors"
	"fmt"
	"path/filepath"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// fileListDirectory is FILE_LIST_DIRECTORY: holding it on a folder lets
// its holder read the attributes of what is in it.
const fileListDirectory = 0x1

// gitStatRunners is, while the stat entries are on (gitStatEntries),
// each slot's runner's SID for its stat entries (runfolders.StatRight on
// runs and on its own runs\<n>), at the service's start: "" for a slot
// whose runner account is not there. Git checks every folder of its
// repository's path from the drive's root, so each runner must already
// be able to read the attributes of the state folder dir and of every
// folder above it, which the service did not make and does not change;
// if one does not let it, no entry is set and why says so (transfers are
// then refused with it; other runs are not affected).
func gitStatRunners(n, dir string) (runners [runslots.Count]string, why string) {
	for slot := 1; slot <= runslots.Count; slot++ {
		sid, ok, err := localSID(n, slot)
		if err != nil {
			return [runslots.Count]string{}, fmt.Sprintf("slot %d's run account could not be looked up: %v", slot, err)
		}
		if !ok {
			continue
		}
		if err := statableAbove(sid, dir); err != nil {
			return [runslots.Count]string{}, err.Error()
		}
		runners[slot-1] = sid.String()
	}
	return runners, ""
}

// statableAbove checks that the run account sid can already read the
// attributes of dir and of every folder above it, up to the drive's
// root: each grants it FILE_READ_ATTRIBUTES, or the folder above grants
// it FILE_LIST_DIRECTORY. A test replaces it.
var statableAbove = func(sid *windows.SID, dir string) error {
	ac, err := taskdeny.NewAccess(sid)
	if err != nil {
		return err
	}
	defer ac.Close()
	granted := func(path string) (uint32, error) {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return 0, fmt.Errorf("the access of %s could not be read: %w", path, err)
		}
		return ac.Granted(sd)
	}
	for x := dir; ; {
		up := filepath.Dir(x)
		if up == x {
			return nil
		}
		g, err := granted(x)
		if err != nil {
			return err
		}
		if g&runfolders.StatRight == 0 {
			gu, err := granted(up)
			if err != nil {
				return err
			}
			if gu&fileListDirectory == 0 {
				return fmt.Errorf("the run account %s can't read the attributes of %s, which git transfers need; this service does not change that folder's access", sid, x)
			}
		}
		x = up
	}
}

// errGitStat is why git transfers are refused when the stat entries
// could not be set.
func errGitStat(why string) error {
	return errors.New("git transfers can't be run on this computer: " + why)
}
