//go:build linux

package readlog

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// With no log active, noting does nothing and costs nothing.
func TestNoteWithoutALogIsANoOp(t *testing.T) {
	File("/nonexistent/x")
	Dir("/nonexistent")
	Entry("/nonexistent/x")
}

// Each kind of change the pass must see: a file rewritten in place (same
// inode, same size), a link retargeted, a name added to or removed from a
// folder, a path that appears, a file replaced by a rename.
func TestChanged(t *testing.T) {
	d := t.TempDir()
	f, link, dir, missing, ren := filepath.Join(d, "f"), filepath.Join(d, "l"), filepath.Join(d, "dir"), filepath.Join(d, "missing"), filepath.Join(d, "ren")
	write(t, f, "aaaa")
	write(t, ren, "one")
	if err := os.Symlink("t1", link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "a"), "x")
	cases := []struct {
		name   string
		note   func()
		change func()
		path   string
	}{
		{"in place", func() { File(f) }, func() { write(t, f, "bbbb") }, f},
		{"link target", func() { File(link) }, func() { os.Remove(link); os.Symlink("t2", link) }, link},
		{"folder gains a name", func() { Dir(dir) }, func() { write(t, filepath.Join(dir, "b"), "y") }, dir},
		{"folder loses a name", func() { Dir(dir) }, func() { os.Remove(filepath.Join(dir, "a")) }, dir},
		{"a path appears", func() { File(missing) }, func() { write(t, missing, "z") }, missing},
		{"rename over", func() { File(ren) }, func() { write(t, ren+".new", "two"); os.Rename(ren+".new", ren) }, ren},
	}
	for _, c := range cases {
		l := Start()
		c.note()
		if got := l.Changed(); len(got) != 0 {
			t.Fatalf("%s: changed before any change: %v", c.name, got)
		}
		c.change()
		if got := l.Changed(); !slices.Equal(got, []string{c.path}) {
			t.Errorf("%s: changed = %v", c.name, got)
		}
		l.Stop()
	}
}

// A file's content is not what an entry or a folder note looks at, and a
// listing is not what a file note looks at: the readers note what they read.
func TestKindsAreSeparate(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	write(t, f, "aaaa")
	l := Start()
	Entry(f)
	Entry(d)
	write(t, f, "bbbb")
	write(t, filepath.Join(d, "g"), "new")
	if got := l.Changed(); len(got) != 0 {
		t.Errorf("an entry's content or a folder's names counted: %v", got)
	}
	l.Stop()
}

// The first state stands: a path noted twice is compared with the first read.
func TestFirstReadStands(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "f")
	write(t, f, "one")
	l := Start()
	File(f)
	write(t, f, "two")
	File(f)
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("%v", got)
	}
	l.Stop()
	write(t, f, "three")
	File(f) // no log is active: nothing noted
	if l.Len() != 1 {
		t.Errorf("len %d", l.Len())
	}
}

func TestAtNames(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "f"), "one")
	fd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	l := Start()
	FileAt(fd, "f")
	DirAt(fd)
	write(t, filepath.Join(d, "f"), "two")
	write(t, filepath.Join(d, "g"), "x")
	got := l.Changed()
	real, _ := filepath.EvalSymlinks(d)
	if !slices.Equal(got, []string{real + "/f", real}) {
		t.Errorf("%v", got)
	}
	l.Stop()
}
