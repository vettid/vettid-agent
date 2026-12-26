//go:build windows

package main

import (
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
