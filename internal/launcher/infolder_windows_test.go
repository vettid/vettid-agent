//go:build windows

package launcher

import "testing"

func TestInFolder(t *testing.T) {
	for _, c := range []struct {
		path, folder string
		in           bool
	}{
		{`C:\Users\m\proj`, `C:\Users\m\proj`, true},
		{`C:\Users\m\proj\`, `c:/users/M/PROJ`, true},
		{`C:\Users\m\proj\src\x`, `C:\Users\m\proj`, true},
		{`C:\Users\m\proj`, `C:\Users\m\proj\src`, false},
		{`C:\Users\m\projects`, `C:\Users\m\proj`, false},
		{`C:\Users\m\proj2\a`, `C:\Users\m\proj`, false},
		{`D:\Users\m\proj`, `C:\Users\m\proj`, false},
		{`C:\x`, `C:\`, true},
		{`C:\`, `C:\x`, false},
		{`C:\Users\Ä\a`, `C:\Users\ä`, true},
		{``, `C:\x`, false},
		{`C:\x`, ``, false},
		{`\\server\share\x`, `\\server\share`, false},
		{`x\y`, `x`, false},
		{"C:\\x\x00\\y", `C:\x`, false},
		// Only clean drive paths, on either side.
		{`C:\x`, `C:`, false},
		{`C:x`, `C:\`, false},
		{`C:\x`, `C:x`, false},
		{`C:\a\.\b`, `C:\a`, false},
		{`C:\a\..\b`, `C:\a`, false},
		{`C:\b`, `C:\a\..`, false},
		{`C:\a\b`, `C:\a\.`, false},
		{`C:\a\\b`, `C:\a`, false},
		{`C:\a\\`, `C:\a`, false},
		{`C:\a:s\b`, `C:\a:s`, false},
		{`C:\`, `C:\`, true},
		{`C:\\`, `C:\`, false},
		{`C:\x`, `C:\\`, false},
		// The prefix is cut in UTF-16 units, not bytes: U+023A (two bytes)
		// folds to U+2C65 (three).
		{`C:\Ⱥ\a`, `C:\ⱥ`, true},
		{`C:\ⱥ\a`, `C:\Ⱥ`, true},
		{`C:\Ⱥb\a`, `C:\ⱥ`, false},
	} {
		if got := InFolder(c.path, c.folder); got != c.in {
			t.Errorf("InFolder(%q, %q) = %v, want %v", c.path, c.folder, got, c.in)
		}
	}
}
