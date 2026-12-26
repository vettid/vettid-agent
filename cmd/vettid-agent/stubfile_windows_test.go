//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// platformBundleCases are the paths refused on Windows: network and
// device paths, and a device's name on a drive.
func platformBundleCases(dir string) []struct{ name, path, why string } {
	unc := `\\localhost\` + filepath.VolumeName(dir)[:1] + `$` + dir[2:] + `\b.bundle`
	return []struct{ name, path, why string }{
		{"UNC", unc, "network or device"},
		{"UNC with slashes", "//localhost/c$/b.bundle", "network or device"},
		{"device", `\\.\NUL`, "network or device"},
		{"long form", `\\?\` + filepath.Join(dir, "b.bundle"), "network or device"},
		{"NT form", `\??\` + filepath.Join(dir, "b.bundle"), "network or device"},
		{"drive-relative", filepath.VolumeName(dir) + "b.bundle", "not absolute"},
		{"a device's name", filepath.Join(dir, "NUL"), "not a regular file"},
	}
}

// TestBundleOnAFixedDrive: the bundle's drive must be a fixed local
// disk, by the path given (checked before the open, so a mapped network
// drive is never reached) and by the path the file was opened at (a link
// or junction in a parent folder followed). A junction to a folder on a
// local disk is taken.
func TestBundleOnAFixedDrive(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "b.bundle")
	if err := os.WriteFile(good, []byte("a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := driveType
	t.Cleanup(func() { driveType = orig })
	for _, tc := range []struct {
		name  string
		types []uint32 // the drive types answered, in turn
		calls int
	}{
		{"a mapped network drive", []uint32{windows.DRIVE_REMOTE}, 1},
		{"a removable drive", []uint32{windows.DRIVE_REMOVABLE}, 1},
		{"a drive that isn't there", []uint32{windows.DRIVE_NO_ROOT_DIR}, 1},
		{"opened elsewhere", []uint32{windows.DRIVE_FIXED, windows.DRIVE_REMOTE}, 2},
	} {
		calls := 0
		var roots []string
		driveType = func(root *uint16) uint32 {
			roots = append(roots, windows.UTF16PtrToString(root))
			calls++
			return tc.types[min(calls, len(tc.types))-1]
		}
		f, err := openBundle(good)
		if err == nil {
			f.Close()
			t.Fatalf("%s: taken", tc.name)
		}
		if !strings.Contains(err.Error(), "fixed local drive") || calls != tc.calls {
			t.Fatalf("%s: %v after %d drive checks (%q)", tc.name, err, calls, roots)
		}
		vol := strings.ToUpper(filepath.VolumeName(dir)) + `\`
		for _, r := range roots {
			if strings.ToUpper(r) != vol {
				t.Fatalf("%s: a drive checked as %q, want %q", tc.name, r, vol)
			}
		}
	}
	driveType = orig
	j := filepath.Join(t.TempDir(), "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, dir).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	f, err := openBundle(filepath.Join(j, "b.bundle"))
	if err != nil {
		t.Fatalf("by a junction to a local folder: %v", err)
	}
	f.Close()
}

// TestBundleFinalPath: the path a file was opened at must be on a drive
// letter; a network share's (\\?\UNC\...) is refused.
func TestBundleFinalPath(t *testing.T) {
	if root, err := bundleFinalPathForm(`\\?\C:\x\b.bundle`); err != nil || root != `C:\` {
		t.Fatalf("a drive's: %q, %v", root, err)
	}
	for _, p := range []string{`\\?\UNC\server\share\b.bundle`, `\\?\Volume{0}\b.bundle`, `C:\b.bundle`, `\\?\C:`, ``} {
		if _, err := bundleFinalPathForm(p); err == nil {
			t.Errorf("%q taken", p)
		}
	}
}

// A disk mounted in a folder of a fixed drive is checked by its own
// volume: the open handle's volume is asked, after its drive letter, and
// one that is not a fixed disk is refused.
func TestBundleOnAVolumeInAFolder(t *testing.T) {
	good := filepath.Join(t.TempDir(), "b.bundle")
	if err := os.WriteFile(good, []byte("a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := driveType
	t.Cleanup(func() { driveType = orig })
	var roots []string
	driveType = func(root *uint16) uint32 {
		r := windows.UTF16PtrToString(root)
		roots = append(roots, r)
		if strings.HasPrefix(r, `\\?\Volume{`) {
			return windows.DRIVE_REMOVABLE
		}
		return windows.DRIVE_FIXED
	}
	f, err := openBundle(good)
	if err == nil {
		f.Close()
		t.Fatal("a file on a removable volume mounted in a folder was taken")
	}
	if !strings.Contains(err.Error(), "fixed local drive") || len(roots) != 3 || !strings.HasSuffix(roots[2], `}\`) {
		t.Fatalf("%v after the checks %q", err, roots)
	}
	driveType = orig
	f, err = openBundle(good)
	if err != nil {
		t.Fatalf("a file on a fixed disk: %v", err)
	}
	f.Close()

	// A handle whose volume can't be named (a network share has none) is
	// refused.
	origName := finalPathName
	t.Cleanup(func() { finalPathName = origName })
	finalPathName = func(h windows.Handle, flags uint32) (string, error) {
		if flags == fileNameNormalizedGUID {
			return "", errors.New("no volume")
		}
		return origName(h, flags)
	}
	if f, err := openBundle(good); err == nil {
		f.Close()
		t.Fatal("a file whose volume can't be read was taken")
	}
}

func TestBundleVolumeRoot(t *testing.T) {
	if root, err := bundleVolumeRoot(`\\?\Volume{0a1b}\x\b.bundle`); err != nil || root != `\\?\Volume{0a1b}\` {
		t.Fatalf("a volume's: %q, %v", root, err)
	}
	for _, p := range []string{`\\?\UNC\server\share\b.bundle`, `\\?\C:\b.bundle`, `\\?\Volume{0a1b`, ``} {
		if _, err := bundleVolumeRoot(p); err == nil {
			t.Errorf("%q taken", p)
		}
	}
}
