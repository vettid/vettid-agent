//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/polkitscan"
	"github.com/vettid/vettid-agent/internal/readlog"
)

func realPath(t *testing.T, p string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Each reader of the pass notes what it reads, so that a change made after the
// read (in place, with the folder's time and inode unchanged) is seen at the
// pass's end (RUNTIME §11.4, "Limits of the pass").
func TestReadersNoteWhatTheyRead(t *testing.T) {
	root := realPath(t, t.TempDir())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	actions := filepath.Join(root, "usr/share/polkit-1/actions")
	rules := filepath.Join(root, "etc/polkit-1/rules.d")
	must(os.MkdirAll(actions, 0o755))
	must(os.MkdirAll(rules, 0o755))
	policy := filepath.Join(actions, "a.policy")
	must(os.WriteFile(policy, []byte("<a/>"), 0o644))
	must(os.Symlink("a.policy", filepath.Join(actions, "b.policy")))
	rule := filepath.Join(rules, "50.rules")
	must(os.WriteFile(rule, []byte("// x\n"), 0o644))
	in := InputsUnder(root)

	for _, c := range []struct {
		name   string
		read   func()
		change func()
		want   string
	}{
		{"D's file", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() { must(os.WriteFile(policy, []byte("<b/>"), 0o644)) }, policy},
		{"D's folder listing", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() { must(os.WriteFile(filepath.Join(actions, "new.policy"), nil, 0o644)) }, actions},
		{"D's link target", func() { _, _, err := Digest(in, nowNs, int64(time.Second)); must(err) }, func() {
			must(os.Remove(filepath.Join(actions, "b.policy")))
			must(os.Symlink("new.policy", filepath.Join(actions, "b.policy")))
		}, filepath.Join(actions, "b.policy")},
		{"the scan of the rules", func() {
			f, err := polkitscan.OSSource{}.OpenDir(rules)
			must(err)
			defer f.Close()
			if _, err := f.Names(); err != nil {
				t.Fatal(err)
			}
			_, _ = f.ReadFile("50.rules", 1<<20) // refused as not root's here: noted before it is judged
		}, func() { must(os.WriteFile(rule, []byte("// y\n"), 0o644)) }, rule},
		{"the scan's folder listing", func() {
			f, err := polkitscan.OSSource{}.OpenDir(rules)
			must(err)
			defer f.Close()
			if _, err := f.Names(); err != nil {
				t.Fatal(err)
			}
		}, func() { must(os.WriteFile(filepath.Join(rules, "60.rules"), nil, 0o644)) }, rules},
		{"a group source's folder", func() {
			must(os.MkdirAll(filepath.Join(root, "etc/userdb"), 0o755))
			if _, err := groupDirNames(filepath.Join(root, "etc/userdb")); err != nil {
				t.Fatal(err)
			}
		}, func() {
			must(os.WriteFile(filepath.Join(root, "etc/userdb/x.user"), nil, 0o644))
		}, filepath.Join(root, "etc/userdb")},
		{"nsswitch.conf", func() { _, _ = readRegularFile(filepath.Join(root, "etc/nsswitch.conf"), 1<<16) }, func() {
			must(os.WriteFile(filepath.Join(root, "etc/nsswitch.conf"), []byte("group: files\n"), 0o644))
		}, filepath.Join(root, "etc/nsswitch.conf")},
		{"a package-owned file", func() { _, _, _, _, err := digestFile(context.Background(), policy, "sha256", false); must(err) }, func() { must(os.WriteFile(policy, []byte("<c/>"), 0o644)) }, policy},
	} {
		must(os.WriteFile(policy, []byte("<a/>"), 0o644))
		must(os.WriteFile(rule, []byte("// x\n"), 0o644))
		_ = os.Remove(filepath.Join(actions, "new.policy"))
		_ = os.Remove(filepath.Join(rules, "60.rules"))
		_ = os.RemoveAll(filepath.Join(root, "etc/userdb"))
		_ = os.Remove(filepath.Join(root, "etc/nsswitch.conf"))
		_ = os.Remove(filepath.Join(actions, "b.policy"))
		must(os.Symlink("a.policy", filepath.Join(actions, "b.policy")))
		l := readlog.Start()
		c.read()
		if got := l.Changed(); len(got) != 0 {
			t.Fatalf("%s: changed before the change: %v", c.name, got)
		}
		c.change()
		if got := l.Changed(); !slices.Contains(got, c.want) {
			t.Errorf("%s: %s is not among the changed: %v", c.name, c.want, got)
		}
		l.Stop()
	}
}

// The package records that the pass reads through a descriptor are noted by
// the path of the folder (the descriptor's), here a dpkg-style info folder.
func TestRecordReaderNotesTheFileItReads(t *testing.T) {
	d := realPath(t, t.TempDir())
	if err := os.WriteFile(filepath.Join(d, "x.list"), []byte("/a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fd, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	l := Start0(t)
	defer l.Stop()
	if _, err := readRecordAt(int(fd.Fd()), "x.list", 1<<20, uint32(os.Geteuid()), -1, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "x.list"), []byte("/b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := l.Changed(); !slices.Equal(got, []string{filepath.Join(d, "x.list")}) {
		t.Errorf("%v", got)
	}
	// the pass's own files are not noted: admin.json is written by the pass
	if err := os.WriteFile(filepath.Join(d, AdminName), []byte("{}"), 0o640); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(filepath.Join(d, AdminName), AdminMode)
	l2 := Start0(t)
	defer l2.Stop()
	_, _ = ReadOwnedFileAt(int(fd.Fd()), AdminName, MaxAdmin, uint32(os.Geteuid()), -1, AdminMode)
	if l2.Len() != 0 {
		t.Errorf("the pass's own file was noted: %d", l2.Len())
	}
}

func Start0(t *testing.T) *readlog.Log {
	t.Helper()
	return readlog.Start()
}

func nowNs() int64 { t, _ := Boottime(); return t }
