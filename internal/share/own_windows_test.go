//go:build windows

package share

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// Windows' own folders are refused for a share: the Windows folder and
// Program Files with what is inside them, ProgramData and the users'
// profiles folder themselves; a member's folder inside the profiles
// folder, and an ordinary folder, pass.
func TestCheckSystem(t *testing.T) {
	path := func(id *windows.KNOWNFOLDERID) string {
		t.Helper()
		p, err := windows.KnownFolderPath(id, 0)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	win, pf, pd, users := path(windows.FOLDERID_Windows), path(windows.FOLDERID_ProgramFiles), path(windows.FOLDERID_ProgramData), path(windows.FOLDERID_UserProfiles)
	for _, p := range []string{win, filepath.Join(win, "System32"), pf, filepath.Join(pf, "Common Files"), pd, users} {
		var se *SystemError
		if err := CheckSystem(p); !errors.As(err, &se) {
			t.Errorf("%s: %v", p, err)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{home, filepath.Join(home, "Documents"), filepath.Join(pd, "SomeApp"), realTemp(t)} {
		if err := CheckSystem(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}
