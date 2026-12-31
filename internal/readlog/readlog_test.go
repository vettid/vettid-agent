//go:build linux

package readlog

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

// The mode, owner and group of what was read are part of what was seen.
func TestModeIsPartOfTheSignature(t *testing.T) {
	d := t.TempDir()
	f, dir := filepath.Join(d, "f"), filepath.Join(d, "d")
	write(t, f, "x")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	l := Start()
	defer l.Stop()
	File(f)
	Dir(dir)
	Entry(f)
	if len(l.Changed()) != 0 {
		t.Fatal(l.Changed())
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); len(got) != 3 {
		t.Errorf("%v", got)
	}
	if os.Geteuid() == 0 {
		g := filepath.Join(d, "g")
		write(t, g, "y")
		l2 := Start()
		defer l2.Stop()
		File(g)
		if err := os.Chown(g, 12345, 12345); err != nil {
			t.Fatal(err)
		}
		if got := l2.Changed(); !slices.Equal(got, []string{g}) {
			t.Errorf("an owner change: %v", got)
		}
	}
}

// A file over MaxHashed is known by its size, inode and times, and its ctime
// too: the same size and mtime put back by utimes is still a change.
func TestBigFileIsKnownByItsStatIncludingCtime(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "big")
	if err := os.WriteFile(f, make([]byte, MaxHashed+1), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	l := Start()
	defer l.Stop()
	File(f)
	if len(l.Changed()) != 0 {
		t.Fatal(l.Changed())
	}
	// same size, same mtime, other content: only the ctime tells
	fh, err := os.OpenFile(f, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.WriteAt([]byte{1}, 5); err != nil {
		t.Fatal(err)
	}
	fh.Close()
	mt := st.ModTime()
	if err := os.Chtimes(f, mt, mt); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("a big file rewritten with its times put back: %v", got)
	}
}

// An error and an absence are not the same state: a path that is absent and
// appears is a change, and a lookup that fails for another reason is its own
// state, neither absent nor a file.
func TestErrorAgainstAbsence(t *testing.T) {
	d := t.TempDir()
	a := filepath.Join(d, "a")
	l := Start()
	defer l.Stop()
	File(a)
	if len(l.Changed()) != 0 {
		t.Fatal(l.Changed())
	}
	write(t, a, "now there")
	if got := l.Changed(); !slices.Equal(got, []string{a}) {
		t.Errorf("an absence then a file: %v", got)
	}
	long := filepath.Join(d, strings.Repeat("x", 300)) // ENAMETOOLONG: not ENOENT
	sig := sigOf(kFile, long)
	if sig == "absent" || !strings.HasPrefix(sig, "error:") {
		t.Errorf("a failed lookup: %q", sig)
	}
	if sigOf(kFile, filepath.Join(d, "nope")) == sig {
		t.Error("an error is the same as an absence")
	}
}

// A link that is followed: the content of what it leads to is noted, and the
// target changes too.
func TestFollowedLinkContentAndTarget(t *testing.T) {
	d := t.TempDir()
	t1, t2, ln := filepath.Join(d, "t1"), filepath.Join(d, "t2"), filepath.Join(d, "ln")
	write(t, t1, "one")
	write(t, t2, "one")
	if err := os.Symlink("t1", ln); err != nil {
		t.Fatal(err)
	}
	l := Start()
	defer l.Stop()
	FollowFile(ln)
	write(t, t1, "two")
	if got := l.Changed(); !slices.Equal(got, []string{ln}) {
		t.Errorf("the content behind a followed link: %v", got)
	}
	write(t, t1, "one")
	if len(l.Changed()) != 0 {
		t.Fatalf("%v", l.Changed())
	}
	if err := os.Remove(ln); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("t2", ln); err != nil { // another file with the same content
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{ln}) {
		t.Errorf("the link's target: %v", got)
	}
}

// A folder is noted by its names, not by their number: a file renamed in it
// is a change.
func TestFolderNamesNotJustTheirNumber(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "a"), "")
	write(t, filepath.Join(d, "b"), "")
	l := Start()
	defer l.Stop()
	Dir(d)
	if err := os.Rename(filepath.Join(d, "a"), filepath.Join(d, "c")); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{d}) {
		t.Errorf("%v", got)
	}
}

// A link to a folder is followed for its listing: a name added behind the
// link is a change.
func TestFolderBehindALink(t *testing.T) {
	d := t.TempDir()
	real := filepath.Join(d, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	ln := filepath.Join(d, "ln")
	if err := os.Symlink("real", ln); err != nil {
		t.Fatal(err)
	}
	l := Start()
	defer l.Stop()
	Dir(ln)
	write(t, filepath.Join(real, "new"), "")
	if got := l.Changed(); !slices.Equal(got, []string{ln}) {
		t.Errorf("%v", got)
	}
}

// Anything that is not a regular file is not read: a FIFO does not block the
// look at it, and one swapped for a file is a change.
func TestNotRegularIsNotRead(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "p")
	if err := unix.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	l := Start()
	defer l.Stop()
	File(p)
	FollowFile(p)
	if len(l.Changed()) != 0 {
		t.Fatalf("%v", l.Changed())
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	write(t, p, "") // an empty file reads as a FIFO that has nothing in it
	if len(l.Changed()) == 0 {
		t.Error("a FIFO swapped for an empty file")
	}
}

// A listing cut at its limit is never the same twice: it counts as changed.
func TestCutListingIsChanged(t *testing.T) {
	old := maxNames
	maxNames = 3
	defer func() { maxNames = old }()
	d := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d"} {
		write(t, filepath.Join(d, n), "")
	}
	l := Start()
	defer l.Stop()
	Dir(d)
	if got := l.Changed(); !slices.Equal(got, []string{d}) {
		t.Errorf("%v", got)
	}
}

// A descriptor whose path can't be read can't be noted, which counts as a
// change: a folder that was removed while it was open is one. A folder name
// looked up before it is opened is noted by its absence.
func TestDescriptorWithoutAPathIsChanged(t *testing.T) {
	d := t.TempDir()
	sub := filepath.Join(d, "gone")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(sub, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := os.Remove(sub); err != nil {
		t.Fatal(err)
	}
	l := Start()
	DirAt(fd)
	FileAt(fd, "x")
	got := l.Changed()
	l.Stop()
	if !slices.Equal(got, []string{UnnotedPath}) {
		t.Errorf("%v", got)
	}
	l2 := Start()
	defer l2.Stop()
	pfd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pfd)
	DirAtName(pfd, "updates")
	if len(l2.Changed()) != 0 {
		t.Fatal(l2.Changed())
	}
	if err := os.Mkdir(filepath.Join(d, "updates"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := l2.Changed(); !slices.Equal(got, []string{filepath.Join(d, "updates")}) {
		t.Errorf("an absent folder that appears: %v", got)
	}
}

// An account file is noted by each line's name, uid and gid: a member's own
// real name changed (chfn) holds no pass; a uid changed does.
func TestAccountsIgnoreTheRealName(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "passwd")
	write(t, f, "root:x:0:0:root:/root:/bin/sh\nmember:x:1000:1000:Old Name:/home/member:/bin/sh\n")
	l := Start()
	defer l.Stop()
	Accounts(f)
	write(t, f, "root:x:0:0:root:/root:/bin/sh\nmember:x:1000:1000:New Name,,,:/home/member:/bin/bash\n")
	if got := l.Changed(); len(got) != 0 {
		t.Errorf("a real-name and shell change: %v", got)
	}
	write(t, f, "root:x:0:0:root:/root:/bin/sh\nmember:x:1001:1000:New Name:/home/member:/bin/sh\n")
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("a uid change: %v", got)
	}
	write(t, f, "root:x:0:0:root:/root:/bin/sh\nmember:x:1000:1000:Old Name:/home/member:/bin/sh\n")
	write(t, f, "root:x:0:0:root:/root:/bin/sh\nother:x:1000:1000:Old Name:/home/member:/bin/sh\n")
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("a name change: %v", got)
	}
}

// The group alone is part of the signature (root only: a chgrp).
func TestGroupIsPartOfTheSignature(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to change a group")
	}
	f := filepath.Join(t.TempDir(), "f")
	write(t, f, "x")
	l := Start()
	defer l.Stop()
	File(f)
	if err := os.Chown(f, -1, 4321); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("%v", got)
	}
}

// A file that is opened is opened without blocking: a FIFO that took the
// place of a file between the lookup and the open does not hang the look at it.
func TestFileIsOpenedWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p")
	if err := unix.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- fileSig(p, false) }()
	select {
	case got := <-done:
		if !strings.HasPrefix(got, "not-regular:") {
			t.Errorf("%q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the look at a FIFO blocked")
	}
}

// An account file is opened without blocking and only a regular file is read:
// a FIFO that took its place does not hang the look at it.
func TestAccountsAreOpenedWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	if err := unix.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- acctsSig(p) }()
	select {
	case got := <-done:
		if !strings.HasPrefix(got, "accounts-not-regular:") {
			t.Errorf("%q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the look at a FIFO blocked")
	}
	l := Start()
	defer l.Stop()
	Accounts(p)
	if len(l.Changed()) != 0 {
		t.Errorf("%v", l.Changed())
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	write(t, p, "")
	if len(l.Changed()) == 0 {
		t.Error("a FIFO swapped for an empty file")
	}
}

// An account file over the reader's limit is not read: it is known by its
// size, inode and times, so a change of it is still seen.
func TestAccountsOverTheLimitAreKnownByTheirStat(t *testing.T) {
	f := filepath.Join(t.TempDir(), "passwd")
	line := "member:x:1000:1000:Name:/home/member:/bin/sh\n"
	big := strings.Repeat(line, MaxAccounts/len(line)+2)
	write(t, f, big)
	if got := acctsSig(f); !strings.Contains(got, "stat:") || strings.Contains(got, "accounts:") {
		t.Fatalf("%q", got)
	}
	l := Start()
	defer l.Stop()
	Accounts(f)
	if len(l.Changed()) != 0 {
		t.Fatalf("%v", l.Changed())
	}
	write(t, f, big+"x")
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("a change of a file over the limit: %v", got)
	}
}

// The mode, the owner and group, and the number of fields of a line are part
// of what is noted of an account file; a real name still is not.
func TestAccountsNoteModeOwnerAndFieldCount(t *testing.T) {
	f := filepath.Join(t.TempDir(), "passwd")
	const base = "root:x:0:0:root:/root:/bin/sh\nmember:x:1000:1000:Old Name:/home/member:/bin/sh\n"
	write(t, f, base)
	l := Start()
	defer l.Stop()
	Accounts(f)
	write(t, f, strings.Replace(base, "Old Name", "New Name", 1))
	if got := l.Changed(); len(got) != 0 {
		t.Fatalf("a real-name change: %v", got)
	}
	if err := os.Chmod(f, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("a mode change: %v", got)
	}
	if err := os.Chmod(f, 0o644); err != nil {
		t.Fatal(err)
	}
	write(t, f, base)
	if got := l.Changed(); len(got) != 0 {
		t.Fatalf("back as it was: %v", got)
	}
	write(t, f, strings.Replace(base, "/bin/sh\nmember", "/bin/sh:extra\nmember", 1))
	if got := l.Changed(); !slices.Equal(got, []string{f}) {
		t.Errorf("a field added to a line: %v", got)
	}
	if os.Geteuid() == 0 {
		write(t, f, base)
		if err := os.Chown(f, 0, 12345); err != nil {
			t.Fatal(err)
		}
		if got := l.Changed(); !slices.Equal(got, []string{f}) {
			t.Errorf("a group change: %v", got)
		}
	}
}
