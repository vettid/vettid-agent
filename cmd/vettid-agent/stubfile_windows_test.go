//go:build windows

package main

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

// fakeInfo is a folder's entry as Lstat reads it.
type fakeInfo struct {
	os.FileInfo
	mode fs.FileMode
}

func (f fakeInfo) Mode() fs.FileMode { return f.mode }

// A link among the bundle's folders that names a share, a device or a
// drive that is not fixed is refused before the file is opened, without
// anything below it being read; a link to a local place ends the walk,
// and the open (with its check on the handle) goes on.
func TestBundleParentsNotRemote(t *testing.T) {
	origL, origR, origD := bundleLstat, bundleReadlink, driveType
	t.Cleanup(func() { bundleLstat, bundleReadlink, driveType = origL, origR, origD })
	driveType = func(root *uint16) uint32 {
		if strings.HasPrefix(strings.ToUpper(windows.UTF16PtrToString(root)), "Z:") {
			return windows.DRIVE_REMOTE
		}
		return windows.DRIVE_FIXED
	}
	const path = `C:\a\link\b\c\x.bundle`
	for _, tc := range []struct {
		target  string
		refused bool
	}{
		{`\\server\share\d`, true},
		{`\\?\UNC\server\share\d`, true},
		{`\??\UNC\server\share\d`, true},
		{`\\.\pipe\p`, true},
		{`\\?\GLOBALROOT\Device\Mup\server\share`, true},
		{`Z:\d`, true},
		{`\\?\Z:\d`, true},
		{`C:x`, true},
		{`C:\d`, false},
		{`\??\C:\d`, false},
		{`\\?\Volume{0a1b}\d`, false},
		{`\d`, false},
		{`d\e`, false},
	} {
		var read []string
		bundleLstat = func(p string) (fs.FileInfo, error) {
			read = append(read, p)
			if p == `C:\a\link` {
				return fakeInfo{mode: fs.ModeSymlink}, nil
			}
			return fakeInfo{mode: fs.ModeDir}, nil
		}
		bundleReadlink = func(p string) (string, error) {
			if p != `C:\a\link` {
				t.Fatalf("read the link %q", p)
			}
			return tc.target, nil
		}
		err := parentsNotRemote(path)
		if (err != nil) != tc.refused {
			t.Errorf("%q: %v", tc.target, err)
		}
		if !slices.Equal(read, []string{`C:\a`, `C:\a\link`}) {
			t.Errorf("%q: read %q; want nothing past the link", tc.target, read)
		}
	}
	// No link: every folder read, nothing refused.
	var read []string
	bundleLstat = func(p string) (fs.FileInfo, error) {
		read = append(read, p)
		return fakeInfo{mode: fs.ModeDir}, nil
	}
	if err := parentsNotRemote(path); err != nil || len(read) != 4 {
		t.Fatalf("no link: %v, read %q", err, read)
	}
	// Refused before the open: openBundle never reaches the file.
	bundleLstat = func(p string) (fs.FileInfo, error) {
		if p == `C:\a\link` {
			return fakeInfo{mode: fs.ModeIrregular}, nil
		}
		return fakeInfo{mode: fs.ModeDir}, nil
	}
	bundleReadlink = func(string) (string, error) { return `\\server\share`, nil }
	if _, err := openBundle(path); err == nil || !strings.Contains(err.Error(), "network share") {
		t.Fatalf("openBundle: %v", err)
	}
}

// A real junction among the bundle's folders is read as a link to a
// local place: the walk reads its target, judges its drive, and stops
// there; the file opens.
func TestBundleParentJunction(t *testing.T) {
	base := t.TempDir()
	real, junction := filepath.Join(base, "real"), filepath.Join(base, "j")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, real).CombinedOutput(); err != nil {
		t.Skipf("no junction: %v %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(real, "b.bundle"), []byte("a bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(junction)
	if err != nil || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 {
		t.Fatalf("the junction is not seen as one: %v %v", fi.Mode(), err)
	}
	target, err := os.Readlink(junction)
	if err != nil {
		t.Fatal(err)
	}
	if root, ok := targetRoot(target, true); !ok || !strings.EqualFold(root, filepath.VolumeName(real)+`\`) {
		t.Fatalf("the junction's target %q: root %q, %v", target, root, ok)
	}
	orig := driveType
	t.Cleanup(func() { driveType = orig })
	var roots []string
	driveType = func(root *uint16) uint32 {
		roots = append(roots, windows.UTF16PtrToString(root))
		return orig(root)
	}
	f, err := openBundle(filepath.Join(junction, "b.bundle"))
	if err != nil {
		t.Fatalf("through a local junction: %v", err)
	}
	f.Close()
	// The path's drive, the junction target's, the handle's path and its
	// volume.
	if len(roots) != 4 {
		t.Fatalf("drives checked: %q", roots)
	}
}

// A junction's target is taken only in a drive's or a volume's form:
// what is left of \??\GLOBALROOT\... once its prefix is read away, or
// any form that looks relative, is refused. A symbolic link's relative
// target is local, unless it starts with GLOBALROOT.
func TestTargetRootJunction(t *testing.T) {
	for _, tc := range []struct {
		target   string
		junction bool
		ok       bool
	}{
		{`GLOBALROOT\Device\Mup\server\share`, true, false},
		{`\GLOBALROOT\Device\Mup\server\share`, true, false},
		{`\??\GLOBALROOT\Device\Mup\server\share`, true, false},
		{`\Device\Mup\server\share`, true, false},
		{`d\e`, true, false},
		{`C:\d`, true, true},
		{`\??\C:\d`, true, true},
		{`\??\Volume{0a1b}\d`, true, true},
		{`GLOBALROOT\Device\Mup\server\share`, false, false},
		{`globalroot\x`, false, false},
		{`d\e`, false, true},
		{`\d`, false, true},
	} {
		if _, ok := targetRoot(tc.target, tc.junction); ok != tc.ok {
			t.Errorf("%q (junction %v): taken %v, want %v", tc.target, tc.junction, ok, tc.ok)
		}
	}
	// Through the walk: a junction whose target reads as relative is
	// refused before the open.
	origL, origR := bundleLstat, bundleReadlink
	t.Cleanup(func() { bundleLstat, bundleReadlink = origL, origR })
	bundleLstat = func(p string) (fs.FileInfo, error) {
		if p == `C:\a\j` {
			return fakeInfo{mode: fs.ModeIrregular}, nil
		}
		return fakeInfo{mode: fs.ModeDir}, nil
	}
	bundleReadlink = func(string) (string, error) { return `Device\Mup\server\share`, nil }
	if err := parentsNotRemote(`C:\a\j\x.bundle`); err == nil {
		t.Fatal("a junction whose target reads as relative was taken")
	}
}
