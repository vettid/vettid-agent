//go:build windows

package main

import "path/filepath"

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
