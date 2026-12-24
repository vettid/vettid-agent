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
	} {
		if got := InFolder(c.path, c.folder); got != c.in {
			t.Errorf("InFolder(%q, %q) = %v, want %v", c.path, c.folder, got, c.in)
		}
	}
}
