//go:build linux

package polkitscan

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func writeFile(t *testing.T, p, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOSSource(t *testing.T) {
	presence := rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`)
	absence := rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`)
	scanUnder := func(root string) (Verdict, Reason) { return ScanRules(OSSource{}, DefaultDirs(root)) }

	t.Run("no folders", func(t *testing.T) {
		if v, r := scanUnder(t.TempDir()); v != None {
			t.Error(Describe(v, r))
		}
	})
	t.Run("real files, in each folder", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root+etc+"/10-a.rules", presence)
		writeFile(t, root+usr+"/10-a.rules", presence)
		writeFile(t, root+usr+"/note.txt", "`")
		if v, r := scanUnder(root); v != None {
			t.Error(Describe(v, r))
		}
		writeFile(t, root+"/usr/local/share/polkit-1/rules.d/50-x.rules", absence)
		if v, r := scanUnder(root); v != Found {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a file that is a link is not followed", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root+"/outside/x.rules", absence)
		if err := os.MkdirAll(root+etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root+"/outside/x.rules", root+etc+"/10-a.rules"); err != nil {
			t.Fatal(err)
		}
		if v, r := scanUnder(root); v != Undecided || r != ReasonSymlink {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a folder that is a link is not followed", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root+"/outside/x.rules", absence)
		if err := os.MkdirAll(root+"/etc/polkit-1", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root+"/outside", root+etc); err != nil {
			t.Fatal(err)
		}
		if v, r := scanUnder(root); v != Undecided || r != ReasonSymlink {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a link in a folder above is the kernel's to resolve", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root+"/real/rules.d/x.rules", presence)
		if err := os.MkdirAll(root+"/etc", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root+"/real", root+"/etc/polkit-1"); err != nil {
			t.Fatal(err)
		}
		if v, r := scanUnder(root); v != None {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a fifo is not opened for reading", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(root+etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(root+etc+"/10-a.rules", 0o644); err != nil {
			t.Fatal(err)
		}
		if v, r := scanUnder(root); v != Undecided || r != ReasonNotRegular {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a folder named .rules", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(root+etc+"/x.rules", 0o755); err != nil {
			t.Fatal(err)
		}
		if v, r := scanUnder(root); v != Undecided || r != ReasonRead && r != ReasonNotRegular {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a file over the bound", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root+etc+"/10-a.rules", strings.Repeat(" ", MaxFileSize+1))
		if v, r := scanUnder(root); v != Undecided || r != ReasonTooLarge {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a folder with too many names", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(root+etc, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := 0; i <= MaxDirEntries; i++ {
			if err := os.WriteFile(root+etc+"/f"+itoa(i), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if v, r := scanUnder(root); v != Undecided || r != ReasonTooMany {
			t.Error(Describe(v, r))
		}
	})
	t.Run("a file where a folder is", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root+"/etc/polkit-1/rules.d", "x")
		if v, r := scanUnder(root); v != None {
			t.Error(Describe(v, r)) // polkit's g_dir_open fails: no rules from it
		}
	})
}
