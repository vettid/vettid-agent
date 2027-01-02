//go:build linux

package checker

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A policy-check folder like §2's, in a temporary folder owned by the
// test's own uid: req, tmp and quarantine, each 0700.
func newPolicyEnv(t *testing.T) (Chain, string) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"", "pc", "pc/tmp", "pc/req", "pc/quarantine"} {
		p := filepath.Join(root, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return Chain{Start: root, Rel: []string{"pc"}, Owner: uint32(os.Geteuid())}, filepath.Join(root, "pc")
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// A valid request is removed unanswered (§3.6), and every bad shape of
// §3.1 is removed too, without blocking and without following a link.
func TestEmptyPolicyRequestsRemovesEveryShape(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	req := filepath.Join(dir, "req")
	hex := func(c string) string { return strings.Repeat(c, 32) }
	write := func(name, content string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(req, name), []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(filepath.Join(req, name), mode)
	}
	write(hex("0"), string(RequestBody(hex("0"))), 0o600) // a valid request
	write(hex("1"), "not json", 0o600)
	write(hex("2"), `{"v":1,"id":"`+hex("9")+`"}`, 0o600) // another id
	write(hex("3"), string(RequestBody(hex("3"))), 0o644) // mode
	write("short", string(RequestBody("short")), 0o600)   // not an id
	write(hex("A"), string(RequestBody(hex("A"))), 0o600) // upper case
	write(hex("4"), strings.Repeat("x", MaxRequest+1), 0o600)
	write(hex("8"), string(RequestBody(hex("8"))), 0o600)
	if err := os.Link(filepath.Join(req, hex("8")), filepath.Join(dir, "tmp", "second-link")); err != nil {
		t.Fatal(err) // hex("8") has two links
	}
	if err := os.Symlink(filepath.Join(req, hex("0")), filepath.Join(req, hex("5"))); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(req, hex("6")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(req, hex("7"), "sub", "deeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(hex("7")+"/sub/f", "x", 0o600)
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(req, hex("7"), "out")); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { EmptyPolicyRequests(ch, time.Now()); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("blocked")
	}
	if n := entries(t, req); len(n) != 0 {
		t.Errorf("req/ not empty: %v", n)
	}
	if b, err := os.ReadFile(keep); err != nil || string(b) != "keep" {
		t.Error("a link was followed")
	}
	// Nothing else is written: no answer anywhere, nothing quarantined.
	if n := entries(t, filepath.Join(dir, "quarantine")); len(n) != 0 {
		t.Errorf("quarantine: %v", n)
	}
	if n := entries(t, dir); len(n) != 3 {
		t.Errorf("the folder: %v", n)
	}
}

// An entry that can't be removed is renamed into quarantine/ of the policy
// check folder (§2), and req/ is left empty of it (§3.1).
func TestEmptyPolicyRequestsQuarantinesWhatCannotBeRemoved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can remove it; the root test covers the unremovable entry")
	}
	ch, dir := newPolicyEnv(t)
	bad := filepath.Join(dir, "req", strings.Repeat("7", 32))
	if err := os.MkdirAll(filepath.Join(bad, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, "sub", "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bad, "sub"), 0o500); err != nil { // f can't be unlinked
		t.Fatal(err)
	}
	t.Cleanup(func() {
		filepath.Walk(dir, func(p string, i os.FileInfo, err error) error { _ = os.Chmod(p, 0o700); return nil })
	})
	EmptyPolicyRequests(ch, time.Now())
	if n := entries(t, filepath.Join(dir, "req")); len(n) != 0 {
		t.Errorf("req/ not empty: %v", n)
	}
	if q := entries(t, filepath.Join(dir, "quarantine")); len(q) != 1 {
		t.Errorf("quarantine: %v", q)
	}
}

// tmp/ keeps an entry younger than 60 seconds by ctime and loses an older
// one (a helper that died while writing).
func TestEmptyPolicyRequestsCleansOldTmp(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	old := filepath.Join(dir, "tmp", "req-"+strings.Repeat("a", 32))
	if err := os.WriteFile(old, []byte(`{"v":1,`), 0o600); err != nil {
		t.Fatal(err)
	}
	EmptyPolicyRequests(ch, time.Now())
	if n := entries(t, filepath.Join(dir, "tmp")); len(n) != 1 {
		t.Errorf("a young entry was removed: %v", n)
	}
	EmptyPolicyRequests(ch, time.Now().Add(59*time.Second))
	if n := entries(t, filepath.Join(dir, "tmp")); len(n) != 1 {
		t.Errorf("an entry of 59 seconds was removed: %v", n)
	}
	EmptyPolicyRequests(ch, time.Now().Add(61*time.Second))
	if n := entries(t, filepath.Join(dir, "tmp")); len(n) != 0 {
		t.Errorf("an old entry is left: %v", n)
	}
}

// A folder that is missing, or wrong, is left alone and nothing fails.
func TestEmptyPolicyRequestsWithAWrongChainDoesNothing(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	good := filepath.Join(dir, "req", strings.Repeat("1", 32))
	if err := os.WriteFile(good, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o770); err != nil { // open to the group: the chain is wrong
		t.Fatal(err)
	}
	EmptyPolicyRequests(ch, time.Now())
	if _, err := os.Lstat(good); err != nil {
		t.Error("an entry was removed under a wrong chain")
	}
	EmptyPolicyRequests(Chain{Start: t.TempDir(), Rel: []string{"missing"}, Owner: ch.Owner}, time.Now())
}

// An entry of req/ that can't be looked at, or a req/ that can't be opened,
// counts as still there.
func TestStuckLeftCountsWhatItCannotSeeAsThere(t *testing.T) {
	ch, pc := newPolicyEnv(t)
	names := []string{strings.Repeat("a", 32)}
	if StuckLeft(ch, names) {
		t.Error("an entry that is not there counts as there")
	}
	old := stuckStat
	t.Cleanup(func() { stuckStat = old })
	stuckStat = func(int, string, *unix.Stat_t, int) error { return unix.EACCES }
	if !StuckLeft(ch, names) {
		t.Error("an entry that can't be looked at counts as gone")
	}
	stuckStat = old
	if err := os.Remove(filepath.Join(pc, "req")); err != nil {
		t.Fatal(err)
	}
	if !StuckLeft(ch, names) {
		t.Error("a req/ that can't be opened counts as gone")
	}
}
