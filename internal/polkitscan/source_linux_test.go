//go:build linux

package polkitscan

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The tests don't run as root (some do): the files they make are theirs.
func TestMain(m *testing.M) {
	fileOwner = uint32(os.Getuid())
	os.Exit(m.Run())
}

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
	t.Run("a file that is a link out of the folder is not followed", func(t *testing.T) {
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

// A link in the same folder to a plain name is judged as its target, under
// the link's name; every other link, and an untrusted target, is Undecided.
func TestOSSourceLinks(t *testing.T) {
	presence := rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`)
	absence := rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`)
	// the tests don't run as root: files they make are theirs
	saved := fileOwner
	fileOwner = uint32(os.Getuid())
	defer func() { fileOwner = saved }()

	// folder: a fresh rules.d with the files of the case made by f; the scan is of it alone
	scanWith := func(t *testing.T, f func(dir string)) (Verdict, Reason) {
		t.Helper()
		root := t.TempDir()
		dir := root + usr
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		f(dir)
		return ScanRules(OSSource{}, DefaultDirs(root))
	}
	file := func(t *testing.T, p, text string, mode os.FileMode) {
		t.Helper()
		writeFile(t, p, text)
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, target, p string) {
		t.Helper()
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("a same-folder relative link is judged as its target", func(t *testing.T) {
		for text, want := range map[string]Verdict{presence: None, absence: Found} {
			v, r := scanWith(t, func(d string) {
				file(t, d+"/x.rules.choice", text, 0o644)
				link(t, "x.rules.choice", d+"/x.rules")
			})
			if v != want {
				t.Errorf("%s, want %s", Describe(v, r), want)
			}
		}
	})
	t.Run("the target's own name is not read, the link's is", func(t *testing.T) {
		// the target alone isn't a .rules name: not loaded; the link is
		v, _ := scanWith(t, func(d string) { file(t, d+"/x.choice", absence, 0o644) })
		if v != None {
			t.Error(v)
		}
		v, _ = scanWith(t, func(d string) {
			file(t, d+"/x.choice", absence, 0o644)
			link(t, "x.choice", d+"/y.rules")
		})
		if v != Found {
			t.Error(v)
		}
	})
	t.Run("the firewalld shape: the target counted once, both names listed", func(t *testing.T) {
		v, r := scanWith(t, func(d string) {
			file(t, d+"/"+firewalldChoice, string(stockText(t, "fedora-45/firewalld/"+firewalldChoice)), 0o644)
			link(t, firewalldChoice, d+"/"+firewalldLink)
		})
		if v != None || r != ReasonClear {
			t.Errorf("%s", Describe(v, r))
		}
	})

	refused := map[string]struct {
		make func(t *testing.T, d string)
		want Reason
	}{
		"a target with a slash": {func(t *testing.T, d string) {
			file(t, d+"/sub/x.choice", presence, 0o644)
			link(t, "sub/x.choice", d+"/x.rules")
		}, ReasonSymlink},
		"a target of ..": {func(t *testing.T, d string) { link(t, "..", d+"/x.rules") }, ReasonSymlink},
		"a target of .":  {func(t *testing.T, d string) { link(t, ".", d+"/x.rules") }, ReasonSymlink},
		"a target out of the folder": {func(t *testing.T, d string) {
			file(t, d+"/../outside.choice", presence, 0o644)
			link(t, "../outside.choice", d+"/x.rules")
		}, ReasonSymlink},
		"an absolute target in the same folder": {func(t *testing.T, d string) {
			file(t, d+"/x.choice", presence, 0o644)
			link(t, d+"/x.choice", d+"/x.rules")
		}, ReasonSymlink},
		"a link to a link": {func(t *testing.T, d string) {
			file(t, d+"/x.choice", presence, 0o644)
			link(t, "x.choice", d+"/mid")
			link(t, "mid", d+"/x.rules")
		}, ReasonSymlink},
		"a dangling link":  {func(t *testing.T, d string) { link(t, "nothing", d+"/x.rules") }, ReasonSymlink},
		"a link to itself": {func(t *testing.T, d string) { link(t, "x.rules", d+"/x.rules") }, ReasonSymlink},
		"a group-writable target": {func(t *testing.T, d string) {
			file(t, d+"/x.choice", presence, 0o664)
			link(t, "x.choice", d+"/x.rules")
		}, ReasonUntrusted},
		"an other-writable target": {func(t *testing.T, d string) {
			file(t, d+"/x.choice", presence, 0o646)
			link(t, "x.choice", d+"/x.rules")
		}, ReasonUntrusted},
		"a target not owned by root": {func(t *testing.T, d string) {
			file(t, d+"/x.choice", presence, 0o644)
			link(t, "x.choice", d+"/x.rules")
			fileOwner = uint32(os.Getuid()) + 1 // so the file's owner (this uid) is not the one wanted
		}, ReasonUntrusted},
		"a target that is a folder": {func(t *testing.T, d string) {
			if err := os.Mkdir(d+"/x.choice", 0o755); err != nil {
				t.Fatal(err)
			}
			link(t, "x.choice", d+"/x.rules")
		}, ReasonNotRegular},
		"a target that is a fifo": {func(t *testing.T, d string) {
			if err := syscall.Mkfifo(d+"/x.choice", 0o644); err != nil {
				t.Fatal(err)
			}
			link(t, "x.choice", d+"/x.rules")
		}, ReasonNotRegular},
		"an over-size target": {func(t *testing.T, d string) {
			file(t, d+"/x.choice", strings.Repeat(" ", MaxFileSize+1), 0o644)
			link(t, "x.choice", d+"/x.rules")
		}, ReasonTooLarge},
	}
	for name, c := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			owner := fileOwner
			defer func() { fileOwner = owner }()
			v, r := scanWith(t, func(d string) { c.make(t, d) })
			if v != Undecided || r != c.want {
				t.Errorf("%s, want undecided (%s)", Describe(v, r), c.want)
			}
		})
	}
	t.Run("a link beside a target that is also a .rules file", func(t *testing.T) {
		v, _ := scanWith(t, func(d string) {
			file(t, d+"/x.choice.rules", presence, 0o644)
			link(t, "x.choice.rules", d+"/y.rules")
		})
		if v != None {
			t.Error(v)
		}
	})
}

// A Fedora desktop as installed: the stock files of the set, and firewalld's
// name a link to its .choice file; read from a real folder.
func TestOSSourceFedoraKDEAsInstalled(t *testing.T) {
	saved := fileOwner
	fileOwner = uint32(os.Getuid())
	defer func() { fileOwner = saved }()
	root := t.TempDir()
	d := root + usr
	for _, pkg := range []string{"bolt", "brltty", "fedora-third-party", "flatpak", "fwupd", "geoclue2", "kde-settings", "NetworkManager", "PackageKit", "plasma-setup",
		"polkit", "polkit-pkla-compat", "sssd-common", "systemd", "systemd-networkd", "upower"} {
		files, _ := filepath.Glob(filepath.Join("testdata", "stock", "fedora-45", pkg, "*.rules"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			writeFile(t, d+"/"+filepath.Base(f), string(b))
		}
	}
	writeFile(t, d+"/"+firewalldChoice, string(stockText(t, "fedora-45/firewalld/"+firewalldChoice)))
	if err := os.Symlink(firewalldChoice, d+"/"+firewalldLink); err != nil {
		t.Fatal(err)
	}
	if v, r := ScanRules(OSSource{}, DefaultDirs(root)); v != None || !strings.HasPrefix(string(r), listedPrefix) {
		t.Errorf("with the list: %s", Describe(v, r))
	}
	// without the link's target readable as a trusted file, the folder is undecided
	if err := os.Chmod(d+"/"+firewalldChoice, 0o666); err != nil {
		t.Fatal(err)
	}
	if v, r := ScanRules(OSSource{}, DefaultDirs(root)); v != Undecided || r != ReasonUntrusted {
		t.Errorf("writable target: %s", Describe(v, r))
	}
}

// Every .rules file read, not only a link's target, must be owned by root and
// not writable by group or other.
func TestOSSourceUntrustedFiles(t *testing.T) {
	presence := rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`)
	cases := map[string]struct {
		mode  os.FileMode
		owner int // added to the test's uid for the owner wanted
	}{
		"a plain file not owned by root": {0o644, 1},
		"a group-writable file":          {0o664, 0},
		"an other-writable file":         {0o646, 0},
		"a file both writable":           {0o666, 0},
		"a file group-writable only":     {0o620, 0},
		"a trusted file":                 {0o644, 0},
		"a trusted file, mode 0600":      {0o600, 0},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			saved := fileOwner
			defer func() { fileOwner = saved }()
			root := t.TempDir()
			p := root + etc + "/10-a.rules"
			writeFile(t, p, presence)
			if err := os.Chmod(p, c.mode); err != nil {
				t.Fatal(err)
			}
			fileOwner = uint32(os.Getuid() + c.owner)
			v, r := ScanRules(OSSource{}, DefaultDirs(root))
			if c.mode&0o022 == 0 && c.owner == 0 {
				if v != None {
					t.Errorf("%s", Describe(v, r))
				}
				return
			}
			if v != Undecided || r != ReasonUntrusted {
				t.Errorf("%s, want undecided (untrusted)", Describe(v, r))
			}
		})
	}
}

// A folder swapped for a link, or for another folder, between the listing and
// the reading is not read: the files listed are not what polkitd would find.
func TestOSSourceFolderSwapped(t *testing.T) {
	presence := rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`)
	absence := rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`)
	setup := func(t *testing.T) (root string) {
		root = t.TempDir()
		writeFile(t, root+etc+"/10-a.rules", presence)
		writeFile(t, root+"/other/10-a.rules", absence)
		return root
	}
	t.Run("the folder, then a link in its place", func(t *testing.T) {
		root := setup(t)
		fol, err := OSSource{}.OpenDir(root + etc)
		if err != nil {
			t.Fatal(err)
		}
		defer fol.Close()
		if _, err := fol.Names(); err != nil {
			t.Fatal(err)
		}
		if _, err := fol.ReadFile("10-a.rules", MaxFileSize); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(root+etc, root+"/moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(root+"/other", root+etc); err != nil {
			t.Fatal(err)
		}
		if _, err := fol.ReadFile("10-a.rules", MaxFileSize); !isErr(err, ErrSymlink) {
			t.Errorf("a link in its place: %v", err)
		}
	})
	t.Run("the folder, then another folder in its place", func(t *testing.T) {
		root := setup(t)
		fol, err := OSSource{}.OpenDir(root + etc)
		if err != nil {
			t.Fatal(err)
		}
		defer fol.Close()
		if err := os.Rename(root+etc, root+"/moved"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(root+"/other", root+etc); err != nil {
			t.Fatal(err)
		}
		if _, err := fol.ReadFile("10-a.rules", MaxFileSize); !isErr(err, ErrAbsent) {
			t.Errorf("another folder in its place: %v", err)
		}
	})
	t.Run("the folder gone", func(t *testing.T) {
		root := setup(t)
		fol, err := OSSource{}.OpenDir(root + etc)
		if err != nil {
			t.Fatal(err)
		}
		defer fol.Close()
		if err := os.RemoveAll(root + etc); err != nil {
			t.Fatal(err)
		}
		if _, err := fol.ReadFile("10-a.rules", MaxFileSize); !isErr(err, ErrAbsent) {
			t.Errorf("gone: %v", err)
		}
	})
	t.Run("ScanRules, the swap after the listing", func(t *testing.T) {
		root := setup(t)
		src := swapSource{root: root}
		if v, r := ScanRules(src, DefaultDirs(root)); v != Undecided || r != ReasonSymlink {
			t.Errorf("%s", Describe(v, r))
		}
	})
}

// swapSource lists the /etc folder, then puts a link to another folder in its
// place before the first file is read.
type swapSource struct{ root string }

func (s swapSource) OpenDir(dir string) (Folder, error) {
	fol, err := OSSource{}.OpenDir(dir)
	if err != nil || dir != s.root+etc {
		return fol, err
	}
	return &swapFolder{Folder: fol, root: s.root}, nil
}

type swapFolder struct {
	Folder
	root string
}

func (f *swapFolder) Names() ([]string, error) {
	names, err := f.Folder.Names()
	if err == nil {
		if err = os.Rename(f.root+etc, f.root+"/moved"); err == nil {
			err = os.Symlink(f.root+"/other", f.root+etc)
		}
	}
	return names, err
}

// A folder swapped after its listing is undecided even if it held no .rules
// name, and even if the swap is after the last file was read.
func TestOSSourceFolderSwappedAfterReads(t *testing.T) {
	absence := rule(`if (!subject.isInGroup("g")) return polkit.Result.YES;`)
	presence := rule(`if (subject.isInGroup("g")) return polkit.Result.YES;`)
	// swap runs when the folder at dir is listed (after=false), or when its
	// last file was read (after=true: the first Check of the scan is after all reads)
	run := func(t *testing.T, files bool, swap func(root string), after bool) (Verdict, Reason) {
		root := t.TempDir()
		if err := os.MkdirAll(root+etc, 0o755); err != nil {
			t.Fatal(err)
		}
		if files {
			writeFile(t, root+etc+"/10-a.rules", presence)
		}
		writeFile(t, root+"/other/10-a.rules", absence)
		src := hookSource{root: root, swap: swap, after: after}
		return ScanRules(src, DefaultDirs(root))
	}
	moveAside := func(root string) {
		if err := os.Rename(root+etc, root+"/moved"); err != nil {
			panic(err)
		}
	}
	other := func(root string) {
		moveAside(root)
		if err := os.Rename(root+"/other", root+etc); err != nil {
			panic(err)
		}
	}
	link := func(root string) {
		moveAside(root)
		if err := os.Symlink(root+"/other", root+etc); err != nil {
			panic(err)
		}
	}
	for name, c := range map[string]struct {
		swap  func(string)
		files bool
		after bool
		want  Reason
	}{
		"empty folder, replaced by another": {other, false, false, ReasonGone},
		"empty folder, replaced by a link":  {link, false, false, ReasonSymlink},
		"after the last read, another":      {other, true, true, ReasonGone},
		"after the last read, a link":       {link, true, true, ReasonSymlink},
		"empty, after the (no) reads, link": {link, false, true, ReasonSymlink},
	} {
		if v, r := run(t, c.files, c.swap, c.after); v != Undecided || r != c.want {
			t.Errorf("%s: %s, want undecided (%s)", name, Describe(v, r), c.want)
		}
	}
	if v, r := run(t, true, func(string) {}, true); v != None {
		t.Errorf("no swap: %s", Describe(v, r))
	}
}

// hookSource runs swap on the /etc folder once its listing is done (or, with
// after, once the scan first calls Check on it, which is after every read).
type hookSource struct {
	root  string
	swap  func(root string)
	after bool
}

func (s hookSource) OpenDir(dir string) (Folder, error) {
	fol, err := OSSource{}.OpenDir(dir)
	if err != nil || dir != s.root+etc {
		return fol, err
	}
	return &hookFolder{Folder: fol, s: s}, nil
}

type hookFolder struct {
	Folder
	s hookSource
}

func (f *hookFolder) Names() ([]string, error) {
	names, err := f.Folder.Names()
	if !f.s.after {
		f.s.swap(f.s.root)
	}
	return names, err
}

func (f *hookFolder) Check() error {
	if f.s.after {
		f.s.swap(f.s.root)
	}
	return f.Folder.Check()
}
