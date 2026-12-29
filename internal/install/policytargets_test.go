//go:build !windows

package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vettid/vettid-agent/internal/checker"
)

var sampleTargets = []string{
	"/usr/share/polkit-1/actions/org.example.policy",
	"/opt/with space/a b.policy",
	"/opt/50%/x.policy",
	`/opt/back\slash/y.policy`,
}

// The drop-in's text is a golden, with the paths escaped for a unit file:
// a space as it is, a % as %%, a backslash as it is.
func TestPolicyCheckTargetsTextGolden(t *testing.T) {
	text, kept, skipped := PolicyCheckTargetsText(sampleTargets)
	if want := read(t, "vettid-policycheck.path.targets.conf"); text != want {
		t.Errorf("drop-in:\n%s\nwant:\n%s", text, want)
	}
	if len(kept) != 4 || len(skipped) != 0 {
		t.Errorf("kept %v, skipped %v", kept, skipped)
	}
	if again, _, _ := PolicyCheckTargetsText(append(slices.Clone(sampleTargets), sampleTargets...)); again != text {
		t.Error("a path given twice, or the order, changed the text")
	}
	if none, _, _ := PolicyCheckTargetsText(nil); none != "" {
		t.Errorf("no target gave %q", none)
	}
}

// What a unit file can't hold is not written and is told: a path that ends in
// a backslash (it would continue the line), one with white space at an end
// (cut off), a relative or unclean one, one with a control character.
func TestPolicyCheckTargetsUnwritable(t *testing.T) {
	bad := []string{`/opt/x\`, "/opt/x ", " /opt/x", "/opt/x\t", "rel/x", "/opt//x", "/opt/../x", "/opt/new\nline", "/", "/opt/\x01"}
	text, kept, skipped := PolicyCheckTargetsText(append([]string{"/opt/good"}, bad...))
	if !slices.Equal(kept, []string{"/opt/good"}) || len(skipped) != len(bad) {
		t.Errorf("kept %v, skipped %q", kept, skipped)
	}
	if strings.Count(text, "PathChanged=") != 1 || !strings.Contains(text, "PathChanged=/opt/good\n") {
		t.Errorf("%q", text)
	}
	if text, _, _ := PolicyCheckTargetsText(bad); text != "" {
		t.Errorf("only bad paths gave %q", text)
	}
}

// The writer: root's 0644 by a temporary file and a rename, no write and no
// reload when the set is the same, a reload when it changes, and the drop-in
// and its folder gone when there is no target.
func TestSyncPolicyTargets(t *testing.T) {
	f := newFakeHost(t)
	p := f.path(UnitDir + "/" + PolicyCheckPathDropInDir + "/" + PolicyCheckTargetsFile)
	reloads := func() int {
		n := 0
		for _, c := range f.calls {
			if c == "systemctl daemon-reload" {
				n++
			}
		}
		return n
	}
	if ch, _, err := f.SyncPolicyTargets(nil); err != nil || ch || reloads() != 0 {
		t.Fatalf("nothing to write: %v %v %d", ch, err, reloads())
	}
	if ch, _, err := f.SyncPolicyTargets(sampleTargets); err != nil || !ch || reloads() != 1 {
		t.Fatalf("first write: %v %v %d", ch, err, reloads())
	}
	st, err := os.Lstat(p)
	if err != nil || st.Mode().Perm() != 0o644 || !st.Mode().IsRegular() {
		t.Fatalf("%v %v", st, err)
	}
	if uid, ok := fileUID(st); ok && uid != uint32(os.Getuid()) {
		t.Errorf("owner %d", uid)
	}
	ino := inode(st)
	// the same set in another order: no rewrite, no reload
	rev := slices.Clone(sampleTargets)
	slices.Reverse(rev)
	if ch, _, err := f.SyncPolicyTargets(rev); err != nil || ch || reloads() != 1 {
		t.Fatalf("same set: %v %v %d", ch, err, reloads())
	}
	if st2, _ := os.Lstat(p); inode(st2) != ino {
		t.Error("the file was rewritten for the same set")
	}
	// one more target: written (a new file, by a rename) and reloaded
	if ch, _, err := f.SyncPolicyTargets(append(slices.Clone(sampleTargets), "/opt/more.policy")); err != nil || !ch || reloads() != 2 {
		t.Fatalf("changed set: %v %v %d", ch, err, reloads())
	}
	if st2, _ := os.Lstat(p); inode(st2) == ino {
		t.Error("the file was changed in place, not replaced")
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Errorf("%d entries in the drop-in folder (a temporary file left?)", len(ents))
	}
	// a link at the destination is replaced, never followed
	other := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(other, []byte("keep"), 0o600)
	os.Remove(p)
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if ch, _, err := f.SyncPolicyTargets(sampleTargets); err != nil || !ch {
		t.Fatalf("over a link: %v %v", ch, err)
	}
	if b, _ := os.ReadFile(other); string(b) != "keep" {
		t.Errorf("the link was followed: %q", b)
	}
	if st3, _ := os.Lstat(p); !st3.Mode().IsRegular() {
		t.Error("the link stayed")
	}
	// no target: the drop-in and its folder go, with a reload
	n := reloads()
	if ch, _, err := f.SyncPolicyTargets(nil); err != nil || !ch || reloads() != n+1 {
		t.Fatalf("no target: %v %v", ch, err)
	}
	if _, err := os.Lstat(filepath.Dir(p)); err == nil {
		t.Error("the folder stayed")
	}
	// a failed reload is an error, and the file is there for the next try
	f.fail = "systemctl daemon-reload"
	if _, _, err := f.SyncPolicyTargets(sampleTargets); err == nil {
		t.Error("a failed reload was not an error")
	}
}

// The uninstall of the last pairing removes the drop-in with the path unit.
func TestRemoveCheckerRemovesTheTargetsDropIn(t *testing.T) {
	f := newFakeHost(t)
	if _, err := AddChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.SyncPolicyTargets(sampleTargets); err != nil {
		t.Fatal(err)
	}
	if err := RemoveChecker(f.Host, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(f.path(UnitDir + "/" + PolicyCheckPathDropInDir)); err == nil {
		t.Error("the drop-in folder stayed after the last uninstall")
	}
}

// Every allowed helper program is watched by the path unit, written as the
// unit file needs.
func TestPolicyCheckWatchHasTheHelpers(t *testing.T) {
	text := PolicyCheckWatchText()
	helpers := checker.HelperPrograms()
	if len(helpers) == 0 {
		t.Fatal("no helper programs")
	}
	for _, p := range helpers {
		if !strings.Contains(text, "\nPathChanged="+p+"\n") {
			t.Errorf("helper %s is not watched", p)
		}
	}
	if got := policyCheckWatchText([]string{"/a b/h%x", `/c\d`, "/bad\\"}); !strings.Contains(got, "PathChanged=/a b/h%%x\n") || !strings.Contains(got, `PathChanged=/c\d`+"\n") || strings.Contains(got, "/bad") {
		t.Errorf("escaping:\n%s", got)
	}
}
