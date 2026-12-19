//go:build linux

package runhelper

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func goodVarlinkFile() VarlinkFile {
	return VarlinkFile{V: 1,
		Kept: []VarlinkKept{
			{Path: "/run/systemd/resolve/io.systemd.Resolve", Interfaces: []string{"io.systemd", "io.systemd.Resolve", "io.systemd.service", "org.varlink.service"}},
			{Path: "/run/systemd/userdb/io.systemd.Multiplexer", Interfaces: []string{"io.systemd", "io.systemd.UserDatabase", "org.varlink.service"}},
		},
		Hidden: []VarlinkHidden{
			{Path: "/run/systemd/io.systemd.ManagedOOM", Reason: VarlinkReasonInterface},
			{Path: "/run/systemd/journal/syslog", Reason: VarlinkReasonNoAnswer},
		},
	}
}

func TestVarlinkFileCanonicalBytesOnly(t *testing.T) {
	b, err := goodVarlinkFile().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseVarlinkFile(b); err != nil {
		t.Fatalf("the file install writes: %v", err)
	}
	empty, _ := VarlinkFile{V: 1}.Marshal()
	if string(empty) != `{"v":1,"kept":[],"hidden":[]}` {
		t.Errorf("%s", empty)
	}
	if _, err := ParseVarlinkFile(empty); err != nil {
		t.Errorf("empty lists: %v", err)
	}
	s := string(b)
	bad := map[string]string{
		"white space":           strings.Replace(s, `{"v":1,`, `{"v": 1,`, 1),
		"a newline at the end":  s + "\n",
		"another key":           strings.Replace(s, `"v":1`, `"v":1,"x":2`, 1),
		"another version":       strings.Replace(s, `"v":1`, `"v":2`, 1),
		"keys in another order": `{"kept":[],"v":1,"hidden":[]}`,
		"null list":             `{"v":1,"kept":null,"hidden":[]}`,
		"a repeated key":        strings.Replace(s, `"v":1`, `"v":1,"v":1`, 1),
		"an escaped letter":     strings.Replace(s, `io.systemd.Resolve"`, "io.systemd.\x5cu0052esolve\"", 1),
		"trailing text":         s + "x",
		"not JSON":              "{",
		"empty":                 "",
	}
	for name, in := range bad {
		if _, err := ParseVarlinkFile([]byte(in)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestVarlinkFileContentRules(t *testing.T) {
	for name, mod := range map[string]func(*VarlinkFile){
		"a kept path out of /run/systemd":          func(f *VarlinkFile) { f.Kept[0].Path = "/run/other/x" },
		"a relative path":                          func(f *VarlinkFile) { f.Hidden[0].Path = "run/systemd/x" },
		"an unclean path":                          func(f *VarlinkFile) { f.Hidden[0].Path = "/run/systemd/a/../b" },
		"the folder itself":                        func(f *VarlinkFile) { f.Hidden[0].Path = "/run/systemd/" },
		"an exempt path, kept":                     func(f *VarlinkFile) { f.Kept[0].Path = "/run/systemd/notify" },
		"an exempt path, hidden":                   func(f *VarlinkFile) { f.Hidden[0].Path = "/run/systemd/journal/dev-log" },
		"a path on both lists":                     func(f *VarlinkFile) { f.Hidden[0].Path = f.Kept[0].Path },
		"a path twice":                             func(f *VarlinkFile) { f.Hidden = append(f.Hidden, f.Hidden[1]) },
		"kept out of order":                        func(f *VarlinkFile) { f.Kept[0], f.Kept[1] = f.Kept[1], f.Kept[0] },
		"hidden out of order":                      func(f *VarlinkFile) { f.Hidden[0], f.Hidden[1] = f.Hidden[1], f.Hidden[0] },
		"a kept entry without org.varlink.service": func(f *VarlinkFile) { f.Kept[0].Interfaces = []string{"io.systemd"} },
		"a kept entry with no interfaces":          func(f *VarlinkFile) { f.Kept[0].Interfaces = []string{} },
		"a kept interface that is not allowed":     func(f *VarlinkFile) { f.Kept[0].Interfaces = []string{"io.systemd.Manager"} },
		"a prefix of an allowed interface":         func(f *VarlinkFile) { f.Kept[0].Interfaces = []string{"io.systemd.Resolve.Monitor"} },
		"interfaces out of order":                  func(f *VarlinkFile) { f.Kept[0].Interfaces = []string{"org.varlink.service", "io.systemd"} },
		"an interface twice":                       func(f *VarlinkFile) { f.Kept[0].Interfaces = []string{"io.systemd", "io.systemd"} },
		"a reason that is no word of ours":         func(f *VarlinkFile) { f.Hidden[0].Reason = "because" },
		"no reason":                                func(f *VarlinkFile) { f.Hidden[0].Reason = "" },
	} {
		f := goodVarlinkFile()
		mod(&f)
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseVarlinkFile(b); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// varlinkFileCase puts a file in a folder of its own and reads it as the
// helper does, with the test's own account as "root".
type varlinkFileCase struct {
	t    *testing.T
	dir  string
	path string
}

func newVarlinkFileCase(t *testing.T) *varlinkFileCase {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return &varlinkFileCase{t: t, dir: dir, path: filepath.Join(dir, VarlinkFileName)}
}

func (c *varlinkFileCase) write(b []byte, mode os.FileMode) {
	c.t.Helper()
	if err := os.WriteFile(c.path, b, mode); err != nil {
		c.t.Fatal(err)
	}
	if err := os.Chmod(c.path, mode); err != nil {
		c.t.Fatal(err)
	}
}

func (c *varlinkFileCase) read() VarlinkState {
	_, st := readVarlinkFileAt(c.path, uint32(os.Getuid()), false)
	return st
}

func TestVarlinkFileStates(t *testing.T) {
	good, _ := goodVarlinkFile().Marshal()
	t.Run("absent: judging off", func(t *testing.T) {
		if st := newVarlinkFileCase(t).read(); st != VarlinkAbsent {
			t.Errorf("%v", st)
		}
	})
	t.Run("valid", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write(good, 0o644)
		f, st := readVarlinkFileAt(c.path, uint32(os.Getuid()), false)
		if st != VarlinkValid || len(f.Kept) != 2 || len(f.Hidden) != 2 {
			t.Errorf("%v %+v", st, f)
		}
		c.write(good, 0o600)
		if c.read() != VarlinkValid {
			t.Errorf("0600 is within 0644")
		}
	})
	t.Run("invalid JSON", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write([]byte("{not json"), 0o644)
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("valid JSON that is not canonical", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write([]byte(`{ "v": 1, "kept": [], "hidden": [] }`), 0o644)
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("too large", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write([]byte(strings.Repeat(" ", maxVarlinkFile+1)), 0o644)
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root reads a file of any mode; the FIFO and folder cases below are unreadable to root too")
		}
		c := newVarlinkFileCase(t)
		c.write(good, 0o644)
		if err := os.Chmod(c.path, 0); err != nil {
			t.Fatal(err)
		}
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("a file of another owner", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write(good, 0o644)
		_, st := readVarlinkFileAt(c.path, uint32(os.Getuid())+1, false)
		if st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	for _, mode := range []os.FileMode{0o664, 0o666, 0o646, 0o744, os.ModeSetuid | 0o644} {
		t.Run("mode "+mode.String(), func(t *testing.T) {
			c := newVarlinkFileCase(t)
			c.write(good, mode)
			if st := c.read(); st != VarlinkBad {
				t.Errorf("%v", st)
			}
		})
	}
	t.Run("a link", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		real := filepath.Join(t.TempDir(), "real.json")
		if err := os.WriteFile(real, good, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, c.path); err != nil {
			t.Fatal(err)
		}
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("a link to nothing", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		if err := os.Symlink(filepath.Join(c.dir, "nowhere"), c.path); err != nil {
			t.Fatal(err)
		}
		if st := c.read(); st != VarlinkBad {
			t.Errorf("a dangling link is not an absent file: %v", st)
		}
	})
	t.Run("a FIFO in its place", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		if err := unix.Mkfifo(c.path, 0o644); err != nil {
			t.Fatal(err)
		}
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("a folder in its place", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		if err := os.Mkdir(c.path, 0o755); err != nil {
			t.Fatal(err)
		}
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("a folder others can write", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write(good, 0o644)
		if err := os.Chmod(c.dir, 0o777); err != nil {
			t.Fatal(err)
		}
		if st := c.read(); st != VarlinkBad {
			t.Errorf("%v", st)
		}
	})
	t.Run("the folders above are checked as service.json's are", func(t *testing.T) {
		c := newVarlinkFileCase(t)
		c.write(good, 0o644)
		// With the walk on, a temporary folder is not root's.
		if os.Getuid() != 0 {
			if _, st := readVarlinkFileAt(c.path, uint32(os.Getuid()), true); st != VarlinkBad {
				t.Errorf("%v", st)
			}
		}
	})
}

// Each state of the file decides what the guard does with a socket on
// neither list (AGENT-LINUX-CHECKER §8): absent turns the judging off
// (the install part makes that "not checked"); valid judges; every other
// state refuses.
func TestVarlinkFileStateDecidesTheJudging(t *testing.T) {
	good, _ := VarlinkFile{V: 1}.Marshal()
	for _, tc := range []struct {
		name  string
		setup func(c *varlinkFileCase)
		want  string // the check's answer with a socket that would be hidden on neither list
	}{
		{"absent", func(c *varlinkFileCase) {}, ""},
		{"valid", func(c *varlinkFileCase) { c.write(good, 0o644) }, HiddenNewSock},
		{"invalid", func(c *varlinkFileCase) { c.write([]byte("x"), 0o644) }, HiddenFile},
		{"wrong mode", func(c *varlinkFileCase) { c.write(good, 0o666) }, HiddenFile},
		{"a link", func(c *varlinkFileCase) { _ = os.Symlink(filepath.Join(c.dir, "x"), c.path) }, HiddenFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newVarlinkFileCase(t)
			tc.setup(c)
			h := newHiddenTree(t)
			h.cfg.File, h.cfg.State = readVarlinkFileAt(c.path, uint32(os.Getuid()), false)
			fakeVarlink(t, h.sys("resolve/new"), infoBad)
			g := NewHiddenGuard(h.cfg)
			g.Start(func(string) {})
			defer g.Close()
			if got := g.Check(time.Time{}); got != tc.want {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
}

// Each list holds 4096 entries at most.
func TestVarlinkFileEntryBound(t *testing.T) {
	mk := func(kept, hidden int) []byte {
		f := VarlinkFile{V: 1}
		for i := 0; i < kept; i++ {
			f.Kept = append(f.Kept, VarlinkKept{Path: fmt.Sprintf("/run/systemd/k/%05d", i), Interfaces: []string{"org.varlink.service"}})
		}
		for i := 0; i < hidden; i++ {
			f.Hidden = append(f.Hidden, VarlinkHidden{Path: fmt.Sprintf("/run/systemd/h/%05d", i), Reason: VarlinkReasonInterface})
		}
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		kept, hidden int
		ok           bool
	}{{maxVarlinkEntries, maxVarlinkEntries, true}, {maxVarlinkEntries + 1, 0, false}, {0, maxVarlinkEntries + 1, false}} {
		if _, err := ParseVarlinkFile(mk(tc.kept, tc.hidden)); (err == nil) != tc.ok {
			t.Errorf("%d kept, %d hidden: %v", tc.kept, tc.hidden, err)
		}
	}
}

// sizedVarlinkFile is a canonical file of exactly size bytes (4096 hidden
// sockets with long names).
func sizedVarlinkFile(t *testing.T, size int) (VarlinkFile, []byte) {
	t.Helper()
	build := func(extra int) (VarlinkFile, []byte) {
		f := VarlinkFile{V: 1}
		per, rest := extra/maxVarlinkEntries, extra%maxVarlinkEntries
		for i := 0; i < maxVarlinkEntries; i++ {
			pad := per
			if i < rest {
				pad++
			}
			f.Hidden = append(f.Hidden, VarlinkHidden{Path: fmt.Sprintf("/run/systemd/x%04d", i) + strings.Repeat("a", pad), Reason: VarlinkReasonInterface})
		}
		b, err := f.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return f, b
	}
	_, b0 := build(0)
	f, b := build(size - len(b0))
	if len(b) != size {
		t.Fatalf("built %d bytes, want %d", len(b), size)
	}
	return f, b
}

// The parser has the reader's limit, so install can't write a file the helper
// refuses: exactly at the limit is accepted (parsed and read), one byte over
// is refused by both.
func TestVarlinkFileSizeLimit(t *testing.T) {
	f, at := sizedVarlinkFile(t, maxVarlinkFile)
	if g, err := ParseVarlinkFile(at); err != nil || len(g.Hidden) != len(f.Hidden) {
		t.Fatalf("at the limit: %v", err)
	}
	c := newVarlinkFileCase(t)
	c.write(at, 0o644)
	if st := c.read(); st != VarlinkValid {
		t.Errorf("read at the limit: %v", st)
	}
	_, over := sizedVarlinkFile(t, maxVarlinkFile+1)
	if _, err := ParseVarlinkFile(over); err == nil {
		t.Error("one byte over was parsed")
	}
	c2 := newVarlinkFileCase(t)
	c2.write(over, 0o644)
	if st := c2.read(); st != VarlinkBad {
		t.Errorf("read one byte over: %v", st)
	}
}

// BadPath names the socket the helper would refuse.
func TestVarlinkFileBadPath(t *testing.T) {
	ok := []string{"io.systemd", "org.varlink.service"}
	for name, c := range map[string]struct {
		f    VarlinkFile
		want string
	}{
		"none":            {VarlinkFile{V: 1, Hidden: []VarlinkHidden{{"/run/systemd/a", VarlinkReasonInterface}}}, ""},
		"outside":         {VarlinkFile{V: 1, Hidden: []VarlinkHidden{{"/run/systemd/a", VarlinkReasonInterface}, {"/run/other/b", VarlinkReasonInterface}}}, "/run/other/b"},
		"reason":          {VarlinkFile{V: 1, Hidden: []VarlinkHidden{{"/run/systemd/a", "x"}}}, "/run/systemd/a"},
		"order":           {VarlinkFile{V: 1, Hidden: []VarlinkHidden{{"/run/systemd/b", VarlinkReasonInterface}, {"/run/systemd/a", VarlinkReasonInterface}}}, "/run/systemd/a"},
		"twice":           {VarlinkFile{V: 1, Kept: []VarlinkKept{{"/run/systemd/a", ok}}, Hidden: []VarlinkHidden{{"/run/systemd/a", VarlinkReasonInterface}}}, "/run/systemd/a"},
		"no service":      {VarlinkFile{V: 1, Kept: []VarlinkKept{{"/run/systemd/a", []string{"io.systemd"}}}}, "/run/systemd/a"},
		"other interface": {VarlinkFile{V: 1, Kept: []VarlinkKept{{"/run/systemd/a", []string{"io.systemd.Manager", "org.varlink.service"}}}}, "/run/systemd/a"},
		"duplicate iface": {VarlinkFile{V: 1, Kept: []VarlinkKept{{"/run/systemd/a", []string{"io.systemd", "io.systemd", "org.varlink.service"}}}}, "/run/systemd/a"},
		// With only five interfaces allowed, a list over the limit always holds a
		// duplicate too, so this case cannot tell the limit check apart from the
		// duplicate check; it pins the answer, not which check gives it.
		"too many ifaces": {VarlinkFile{V: 1, Kept: []VarlinkKept{{"/run/systemd/a", append(slices.Repeat([]string{"io.systemd"}, maxVarlinkInterfaces), "org.varlink.service")}}}, "/run/systemd/a"},
		"not UTF-8":       {VarlinkFile{V: 1, Hidden: []VarlinkHidden{{"/run/systemd/a\xff", VarlinkReasonInterface}}}, "/run/systemd/a\xff"},
	} {
		if got := c.f.BadPath(); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
