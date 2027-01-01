//go:build linux

package runhelper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/checker"
)

// askFolders makes the three folders the schedule uses, as install's tmpfiles
// do (each 0700): a pairing's tmp/, req/ and state/ below a checker folder,
// the shared policy-check folder's tmp/ and req/, and the pass's state folder.
// owner is the folders' owner as the chain checks it.
func askFolders(t *testing.T, base string, owner uint32) (pairing, policy, pass checker.Chain) {
	t.Helper()
	for _, d := range []string{"", "n", "n/tmp", "n/req", "n/res", "n/state", "pc", "pc/tmp", "pc/req", "pc/quarantine", "var"} {
		p := filepath.Join(base, d)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rel := func(d string) []string { return append(strings.Split(strings.Trim(base, "/"), "/"), d) }
	if owner != 0 { // a test's own folders are walked from the base
		rel = func(d string) []string { return []string{d} }
	}
	start := "/"
	if owner != 0 {
		start = base
	}
	return checker.Chain{Start: start, Rel: rel("n"), Owner: owner},
		checker.Chain{Start: start, Rel: rel("pc"), Owner: owner},
		checker.Chain{Start: start, Rel: rel("var"), Owner: owner}
}

// The schedule over real folders: the request is written as §3.1 says (the
// policy-check folder's own check lists it), the file is the canonical
// policycheck.json, a second schedule value (a helper that started again)
// reads it and keeps to the same schedule, and Settle restarts the window on
// the file.
func askOnRealFolders(t *testing.T, base string, owner uint32) {
	pairing, policy, pass := askFolders(t, base, owner)
	state := &checker.PassState{Chain: pass}
	s := newAskSchedule(pairing, policy, state)
	s.Ask()
	names := dirNames(t, filepath.Join(base, "pc", "req"))
	if len(names) != 1 || !checker.ValidID(names[0]) {
		t.Fatalf("req/: %v", names)
	}
	fi, err := os.Lstat(filepath.Join(base, "pc", "req", names[0]))
	if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("%v %v", fi, err)
	}
	b, err := os.ReadFile(filepath.Join(base, "n", "state", checker.PolicyAskFile))
	if err != nil {
		t.Fatal(err)
	}
	a, err := checker.ParsePolicyAsk(b)
	if err != nil || a.First == 0 || a.First != a.Last {
		t.Fatalf("%q %+v %v", b, a, err)
	}
	if n := dirNames(t, filepath.Join(base, "n", "tmp")); len(n) != 0 {
		t.Errorf("tmp/ of the pairing: %v", n)
	}
	// A helper that started again keeps to the schedule: no second request
	// in the same minute.
	newAskSchedule(pairing, policy, state).Ask()
	if n := dirNames(t, filepath.Join(base, "pc", "req")); len(n) != 1 {
		t.Errorf("a second request inside the minute: %v", n)
	}
	// A pass of this boot that ended a moment ago is read from the real
	// record.
	boot, err := checker.BootID()
	if err != nil {
		t.Fatal(err)
	}
	now, _ := checker.Boottime()
	if err := state.WriteRecord(checker.PassRecord{BootID: boot, Start: now - 1, End: now}); err != nil {
		t.Fatal(err)
	}
	s2 := newAskSchedule(pairing, policy, state)
	rec, err := s2.record()
	if err != nil || rec.End != now {
		t.Fatalf("%+v %v", rec, err)
	}
	// Settle restarts the window on the file and keeps the last time.
	newAskSchedule(pairing, policy, state).Settle()
	b, _ = os.ReadFile(filepath.Join(base, "n", "state", checker.PolicyAskFile))
	a2, err := checker.ParsePolicyAsk(b)
	if err != nil || a2.First != 0 || a2.Last != a.Last {
		t.Fatalf("%q %+v %v", b, a2, err)
	}
	// And the next check asks at once.
	newAskSchedule(pairing, policy, state).Ask()
	if n := dirNames(t, filepath.Join(base, "pc", "req")); len(n) != 2 {
		t.Errorf("req/ after the restart: %v", n)
	}
}

func dirNames(t *testing.T, dir string) []string {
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

func TestAskOnFolders(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a root's folders are the root test's")
	}
	askOnRealFolders(t, t.TempDir(), uint32(os.Geteuid()))
}

// The same as root's, from "/" through root's folders, with the request
// checked against the same walk the oneshot makes.
func TestRootAskOnFolders(t *testing.T) {
	rootTest(t)
	base := rootTempBase(t)
	t.Cleanup(func() { os.RemoveAll(base) })
	askOnRealFolders(t, base, 0)
	// A request that a pass would remove is the valid one: the oneshot's own
	// start empties req/ with §3.1's checks, and quarantines nothing.
	_, policy, _ := askFolders(t, base, 0)
	checker.EmptyPolicyRequests(policy, time.Now())
	if n := dirNames(t, filepath.Join(base, "pc", "req")); len(n) != 0 {
		t.Errorf("req/: %v", n)
	}
	if n := dirNames(t, filepath.Join(base, "pc", "quarantine")); len(n) != 0 {
		t.Errorf("quarantine/: %v", n)
	}
	// A folder that is not root's is refused and nothing is asked.
	if err := unix.Chown(filepath.Join(base, "pc", "req"), 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := checker.RequestPolicyPass(policy); err == nil {
		t.Error("a req/ of another owner")
	}
}
