package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// longPath is path with every 8.3 short name expanded.
func longPath(t *testing.T, path string) string {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		t.Fatalf("the long name of %s: %v", path, err)
	}
	return windows.UTF16ToString(buf[:n])
}

// TestLinkShellReads has Windows' own shell (WScript.Shell) read a link
// Link.Bytes wrote: its target, arguments, working folder and comment.
func TestLinkShellReads(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	ps := filepath.Join(sys, `WindowsPowerShell\v1.0\powershell.exe`)
	if _, err := os.Stat(ps); err != nil {
		t.Skipf("no Windows PowerShell: %v", err)
	}
	// The folder's long name: the shell gives the target in that form, so
	// a temporary folder under an 8.3 short name (as on CI) compares by it.
	dir := longPath(t, t.TempDir())
	target := filepath.Join(dir, "vettid-agent.exe")
	if err := os.WriteFile(target, []byte("not a program"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := idList(target)
	if err != nil {
		t.Fatal(err)
	}
	l := Link{Target: target, IDList: id, Args: "pair --name work --wait-key", Dir: dir, Description: "Pair work", RunAs: true}
	b, err := l.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	lnk := filepath.Join(dir, "Pair work.lnk")
	if err := os.WriteFile(lnk, b, 0o600); err != nil {
		t.Fatal(err)
	}
	script := `$s = (New-Object -ComObject WScript.Shell).CreateShortcut($env:LNK); ` +
		`"$($s.TargetPath)|$($s.Arguments)|$($s.WorkingDirectory)|$($s.Description)"`
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Env = append(os.Environ(), "LNK="+lnk)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("reading it with the shell: %v: %s", err, out)
	}
	got := strings.TrimSpace(string(out))
	want := strings.Join([]string{l.Target, l.Args, l.Dir, l.Description}, "|")
	if !strings.EqualFold(got, want) {
		t.Fatalf("the shell reads %q, want %q", got, want)
	}
}
