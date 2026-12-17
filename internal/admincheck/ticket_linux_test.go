//go:build linux

package admincheck

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func ticketFixture(t *testing.T) (dir string, lookup func(string) (string, error)) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "ts")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"alice", "1001", "bob", "1002"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, func(uid string) (string, error) {
		if uid == "1001" {
			return "alice", nil
		}
		return "", errors.New("no such account")
	}
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestDropTicketRemovesTheInvokersFiles(t *testing.T) {
	dir, lookup := ticketFixture(t)
	if err := DropTicket("1001", 0, lookup, dir, uint32(os.Getuid()), false); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, "alice")) {
		t.Error("the login name's file is still there")
	}
	// The number is not touched in the original sudo's folder: it could be
	// the login name of another account.
	for _, kept := range []string{"1001", "bob", "1002"} {
		if !exists(filepath.Join(dir, kept)) {
			t.Errorf("%s was removed", kept)
		}
	}
	// Again: nothing to remove is not an error.
	if err := DropTicket("1001", 0, lookup, dir, uint32(os.Getuid()), false); err != nil {
		t.Error(err)
	}
}

func TestDropTicketRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		uid    string
		euid   int
		lookup func(string) (string, error)
		owner  func() uint32
		err    bool
	}{
		"not root":            {"1001", 1000, nil, nil, false},
		"no SUDO_UID":         {"", 0, nil, nil, false},
		"not a number":        {"alice", 0, nil, nil, true},
		"root's uid":          {"0", 0, nil, nil, true},
		"an unknown uid":      {"1005", 0, nil, nil, true},
		"a name with a /":     {"1001", 0, func(string) (string, error) { return "../x", nil }, nil, true},
		"an empty name":       {"1001", 0, func(string) (string, error) { return "", nil }, nil, true},
		"a dot name":          {"1001", 0, func(string) (string, error) { return "..", nil }, nil, true},
		"a folder not root's": {"1001", 0, nil, func() uint32 { return uint32(os.Getuid()) + 1 }, true},
	} {
		dir, lookup := ticketFixture(t)
		if c.lookup != nil {
			lookup = c.lookup
		}
		owner := uint32(os.Getuid())
		if c.owner != nil {
			owner = c.owner()
		}
		err := DropTicket(c.uid, c.euid, lookup, dir, owner, false)
		if (err != nil) != c.err {
			t.Errorf("%s: %v", name, err)
		}
		for _, n := range []string{"alice", "1001", "bob", "1002"} {
			if !exists(filepath.Join(dir, n)) {
				t.Errorf("%s: %s was removed", name, n)
			}
		}
	}
}

// A name that is a link is removed as a link: what it points at stays, and
// a link in place of the folder is not followed.
func TestDropTicketFollowsNoLink(t *testing.T) {
	dir, lookup := ticketFixture(t)
	target := filepath.Join(t.TempDir(), "precious")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "alice")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "alice")); err != nil {
		t.Fatal(err)
	}
	if err := DropTicket("1001", 0, lookup, dir, uint32(os.Getuid()), false); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, "alice")) || !exists(target) {
		t.Error("the link was followed, or not removed")
	}
	// The folder itself a link: refused, and nothing removed behind it.
	dir2, lookup2 := ticketFixture(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir2, link); err != nil {
		t.Fatal(err)
	}
	if err := DropTicket("1001", 0, lookup2, link, uint32(os.Getuid()), false); err == nil {
		t.Error("a link in place of the folder was followed")
	}
	if !exists(filepath.Join(dir2, "alice")) {
		t.Error("removed through a link")
	}
	// An absent folder is no error.
	if err := DropTicket("1001", 0, lookup, filepath.Join(t.TempDir(), "none"), uint32(os.Getuid()), false); err != nil {
		t.Error(err)
	}
}

// In sudo-rs's folder only the uid's file is removed, never the login name's.
func TestDropTicketInSudoRsFolderRemovesOnlyTheUID(t *testing.T) {
	dir, lookup := ticketFixture(t)
	if err := DropTicket("1001", 0, lookup, dir, uint32(os.Getuid()), true); err != nil {
		t.Fatal(err)
	}
	if exists(filepath.Join(dir, "1001")) {
		t.Error("the uid's file is still there")
	}
	for _, kept := range []string{"alice", "bob", "1002"} {
		if !exists(filepath.Join(dir, kept)) {
			t.Errorf("%s was removed", kept)
		}
	}
	// No account lookup is needed there.
	dir2, _ := ticketFixture(t)
	if err := DropTicket("1001", 0, func(string) (string, error) { return "", errors.New("no") }, dir2, uint32(os.Getuid()), true); err != nil {
		t.Error(err)
	}
}
