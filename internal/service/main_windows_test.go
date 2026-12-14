//go:build windows

package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// leftProfiles is the SIDs of throwaway services whose profile was still
// in use when the service was deleted. A virtual account's profile stays
// in use for a while after its service goes, and each is over a gigabyte,
// so they are retried once the tests have run.
var (
	leftProfilesMu sync.Mutex
	leftProfiles   []string
)

// leftProfilesWait bounds the retry of all left-behind profiles together.
const leftProfilesWait = 4 * time.Minute

func TestMain(m *testing.M) {
	code := m.Run()
	leftProfilesMu.Lock()
	sids := append([]string(nil), leftProfiles...)
	leftProfilesMu.Unlock()
	end := time.Now().Add(leftProfilesWait)
	for _, sid := range sids {
		folder := profileFolder(sid)
		err := tryDeleteProfile(sid, time.Until(end))
		removed, before, after := "", int64(0), int64(0)
		if err != nil && folder != "" {
			if rerr := profileFolderRemovable(folder); rerr != nil {
				removed = "not removed: " + rerr.Error()
			} else if _, serr := os.Stat(folder); serr == nil {
				before = dirSizeMB(folder)
				// What is in use (the loaded registry hive) stays; the rest goes.
				removed = errString(os.RemoveAll(folder))
				after = dirSizeMB(folder)
			}
		}
		fmt.Fprintf(os.Stderr, "probe profile retry sid=%q folder=%q profile_deleted=%q folder_remove=%q size_mb_before=%d size_mb_after=%d\n", sid, folder, errString(err), removed, before, after)
	}
	os.Exit(code)
}

// profileFolderRemovable reports why folder may not be removed as a test
// profile, or nil: it must be one level below %SystemRoot%\ServiceProfiles
// or the profiles folder (ProfileList's ProfilesDirectory), and not a
// shared or temporary profile.
func profileFolderRemovable(folder string) error {
	if folder == "" || !filepath.IsAbs(folder) {
		return fmt.Errorf("not an absolute path: %q", folder)
	}
	clean := filepath.Clean(folder)
	if clean != folder && clean+`\` != folder {
		return fmt.Errorf("not a clean path: %q", folder)
	}
	var parents []string
	if root := os.Getenv("SystemRoot"); root != "" {
		parents = append(parents, filepath.Join(root, "ServiceProfiles"))
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetStringValue("ProfilesDirectory"); err == nil {
			if x, err := registry.ExpandString(v); err == nil && filepath.IsAbs(x) {
				parents = append(parents, filepath.Clean(x))
			}
		}
		k.Close()
	}
	base := filepath.Base(clean)
	switch strings.ToUpper(base) {
	case "", ".", "TEMP", "DEFAULT", "DEFAULT USER", "PUBLIC", "ALL USERS", "LOCALSERVICE", "NETWORKSERVICE":
		return fmt.Errorf("a shared or system profile: %q", folder)
	}
	if strings.HasPrefix(strings.ToUpper(base), "TEMP.") {
		return fmt.Errorf("a temporary profile: %q", folder)
	}
	for _, p := range parents {
		if strings.EqualFold(filepath.Dir(clean), p) {
			return nil
		}
	}
	return fmt.Errorf("not one level below %v: %q", parents, folder)
}

// Only a single folder below ServiceProfiles or the profiles folder may be
// removed as a test profile.
func TestProfileFolderRemovable(t *testing.T) {
	root := os.Getenv("SystemRoot")
	users := filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")
	for _, c := range []struct {
		folder string
		ok     bool
	}{
		{filepath.Join(root, "ServiceProfiles", "vettid-p4-abc"), true},
		{filepath.Join(users, "vtdp1234"), true},
		{"", false},
		{`%SystemRoot%\ServiceProfiles\x`, false},
		{root, false},
		{filepath.Join(root, "ServiceProfiles"), false},
		{filepath.Join(root, "ServiceProfiles", "LocalService"), false},
		{filepath.Join(root, "ServiceProfiles", "a", "b"), false},
		{users, false},
		{filepath.Join(users, "TEMP"), false},
		{filepath.Join(users, "TEMP.DESKTOP"), false},
		{filepath.Join(users, "Public"), false},
		{filepath.Join(users, "Default"), false},
		{os.Getenv("SystemDrive") + `\`, false},
		{root + `\ServiceProfiles\x\..\y`, false},
	} {
		if err := profileFolderRemovable(c.folder); (err == nil) != c.ok {
			t.Errorf("profileFolderRemovable(%q) = %v, want ok=%v", c.folder, err, c.ok)
		}
	}
}
