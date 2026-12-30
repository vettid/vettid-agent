//go:build linux

package checker

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// readDirFD gives every entry with its type from the folder (a link is not
// followed), and entriesAt leaves out a name that is gone when it is asked
// about, with no error.
func TestReadDirFDTypesFromFstatat(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(filepath.Join(dir, "sub"), 0o755))
	must(os.WriteFile(filepath.Join(dir, "file"), nil, 0o644))
	must(os.Symlink("sub", filepath.Join(dir, "link")))
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	must(err)
	defer unix.Close(fd)
	ents, err := readDirFD(fd)
	must(err)
	got := map[string]bool{}
	var names []string
	for _, e := range ents {
		got[e.Name()] = e.IsDir()
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if !slices.Equal(names, []string{"file", "link", "sub"}) || !got["sub"] || got["link"] || got["file"] {
		t.Errorf("%v %v", names, got)
	}
	for _, e := range ents {
		if e.Name() == "link" && e.Type()&os.ModeSymlink == 0 {
			t.Errorf("a link's type: %v", e.Type())
		}
	}
	// names for the folder that are not all there: the missing one is left out
	ents, err = entriesAt(fd, []string{"file", "vanished", "sub"})
	must(err)
	if len(ents) != 2 || ents[0].Name() != "file" || ents[1].Name() != "sub" {
		t.Errorf("%v", ents)
	}
}

// An error of fstatat on one entry (anything but "gone") fails the whole
// listing: the pass must not take the entries it could look at for all the
// pairings there are.
func TestEntriesAtFailsOnAnErrorOfOneEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if ents, err := entriesAt(fd, []string{"file", "bad\x00name", "file"}); err == nil || ents != nil {
		t.Errorf("an entry that can't be asked about did not fail the listing: %v %v", ents, err)
	}
	if ents, err := entriesAt(fd, []string{"file", strings.Repeat("a", 300)}); err == nil || ents != nil {
		t.Errorf("a name that is too long did not fail the listing: %v %v", ents, err)
	}
}
