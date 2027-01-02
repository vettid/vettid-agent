//go:build linux

package checker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// failing replaces the calls that remove an entry and move it to the
// quarantine for one test; a nil argument leaves the real call.
func failing(t *testing.T, unlink, rename error) {
	t.Helper()
	oldU, oldR := unlinkat, renameat
	t.Cleanup(func() { unlinkat, renameat = oldU, oldR })
	if unlink != nil {
		unlinkat = func(int, string, int) error { return unlink }
	}
	if rename != nil {
		renameat = func(int, string, int, string) error { return rename }
	}
}

func putRequest(t *testing.T, dir, id string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "req", id), RequestBody(id), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A valid request that can't be unlinked is quarantined, as an invalid entry
// is (§3.1, §3.6): req/ is left empty of it and nothing is reported.
func TestEmptyPolicyRequestsQuarantinesAValidRequestThatCannotBeUnlinked(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	id := strings.Repeat("a", 32)
	putRequest(t, dir, id)
	failing(t, unix.EROFS, nil)
	if stuck := EmptyPolicyRequests(ch, time.Now()); len(stuck) != 0 {
		t.Errorf("stuck: %v", stuck)
	}
	if n := entries(t, filepath.Join(dir, "req")); len(n) != 0 {
		t.Errorf("req/ is not empty: %v", n)
	}
	if n := entries(t, filepath.Join(dir, "quarantine")); len(n) != 1 {
		t.Errorf("quarantine: %v", n)
	}
}

// A quarantine that can't be used costs nothing while removal works, and a
// request that can't be removed with no quarantine is reported: the entry
// stays, and the pass says so.
func TestEmptyPolicyRequestsReportsWhatNeitherRemovalNorQuarantineMoves(t *testing.T) {
	id, bad := strings.Repeat("a", 32), strings.Repeat("b", 32)
	setup := func(t *testing.T) (Chain, string) {
		ch, dir := newPolicyEnv(t)
		putRequest(t, dir, id)
		if err := os.WriteFile(filepath.Join(dir, "req", bad), []byte("not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		return ch, dir
	}
	t.Run("the quarantine fails, removal works", func(t *testing.T) {
		ch, dir := setup(t)
		failing(t, nil, unix.EROFS)
		if stuck := EmptyPolicyRequests(ch, time.Now()); len(stuck) != 0 {
			t.Errorf("stuck: %v", stuck)
		}
		if n := entries(t, filepath.Join(dir, "req")); len(n) != 0 {
			t.Errorf("req/: %v", n)
		}
	})
	t.Run("the removal fails, the rename fails", func(t *testing.T) {
		ch, dir := setup(t)
		failing(t, unix.EROFS, unix.EROFS)
		stuck := EmptyPolicyRequests(ch, time.Now())
		if len(stuck) != 2 || stuck[0] != id || stuck[1] != bad {
			t.Errorf("stuck: %v", stuck)
		}
		if n := entries(t, filepath.Join(dir, "req")); len(n) != 2 {
			t.Errorf("req/: %v", n)
		}
		if n := entries(t, filepath.Join(dir, "quarantine")); len(n) != 0 {
			t.Errorf("quarantine: %v", n)
		}
	})
	t.Run("the removal fails, the quarantine folder can't be opened", func(t *testing.T) {
		ch, dir := setup(t)
		if err := os.Remove(filepath.Join(dir, "quarantine")); err != nil {
			t.Fatal(err)
		}
		failing(t, unix.EROFS, nil)
		if stuck := EmptyPolicyRequests(ch, time.Now()); len(stuck) != 2 {
			t.Errorf("stuck: %v", stuck)
		}
	})
	t.Run("a request that arrives after the listing is not reported", func(t *testing.T) {
		ch, dir := setup(t)
		late := strings.Repeat("c", 32)
		failing(t, unix.EROFS, unix.EROFS)
		// the quarantine is tried for each entry after the listing: put one more in then
		renameat = func(int, string, int, string) error {
			_ = os.WriteFile(filepath.Join(dir, "req", late), RequestBody(late), 0o600)
			return unix.EROFS
		}
		for _, s := range EmptyPolicyRequests(ch, time.Now()) {
			if s == late {
				t.Errorf("a request that came later is reported: %v", s)
			}
		}
	})
}

// A valid request that can't be removed is taken for a pending one: no
// request is written while it stands (the next pass, within a minute, makes
// the helper's check), and an entry that is not a valid request is not taken
// for one.
func TestRequestPolicyPassWritesNothingWhileAValidRequestIsStuck(t *testing.T) {
	ch, dir := newPolicyEnv(t)
	id, bad := strings.Repeat("a", 32), strings.Repeat("b", 32)
	putRequest(t, dir, id)
	failing(t, unix.EROFS, unix.EROFS)
	if stuck := EmptyPolicyRequests(ch, time.Now()); len(stuck) != 1 || stuck[0] != id {
		t.Fatalf("stuck: %v", stuck)
	}
	if err := RequestPolicyPass(ch); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, filepath.Join(dir, "req")); len(n) != 1 || n[0] != id {
		t.Errorf("req/: %v", n)
	}
	// an entry that is not a request, stuck as well, does not count
	if err := os.Remove(filepath.Join(dir, "req", id)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "req", bad), []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequestPolicyPass(ch); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, filepath.Join(dir, "req")); len(n) != 2 {
		t.Errorf("req/: %v", n)
	}
}

// An entry is named only if its name is a request's id; any other name, as one
// that the checker's own naming would lowercase or trim to another file's, is
// "other".
func TestStuckCodesNameOnlyARequestID(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, n := range []string{"ABC.so", "...so", "abc", strings.ToUpper(id), id + ".so", ".."} {
		eq(t, n, StuckCodes([]string{n}), []string{"req_stuck:other"})
	}
	eq(t, "an id", StuckCodes([]string{id}), []string{"req_stuck:" + id})
	eq(t, "StuckName", []string{StuckName(id), StuckName("ABC.so")}, []string{id, "other"})
}

// The stuck entries' codes are in name order, without repeats, at most four,
// and each is a code admin.json takes.
func TestStuckCodes(t *testing.T) {
	got := StuckCodes([]string{strings.Repeat("b", 32), "with space", strings.Repeat("a", 32), "odd\x01"})
	eq(t, "codes", got, []string{"req_stuck:" + strings.Repeat("a", 32), "req_stuck:" + strings.Repeat("b", 32), "req_stuck:other"})
	var ids, want []string
	for _, c := range "fedcba" {
		ids = append(ids, strings.Repeat(string(c), 32))
	}
	for _, c := range "abcd" {
		want = append(want, "req_stuck:"+strings.Repeat(string(c), 32))
	}
	eq(t, "at most four", StuckCodes(ids), want)
	for _, c := range got {
		if !codeRE.MatchString(c) {
			t.Errorf("%q is not a code", c)
		}
	}
	if len(StuckCodes(nil)) != 0 {
		t.Error("codes for no entry")
	}
}

// With the codes added to a pass's parts, every pairing's policy part is not
// checked and names the entry (so the elevated status can); a pass without
// them writes clear; a part that found an administrator is left as it is.
func TestPassWithStuckCodesWritesNotChecked(t *testing.T) {
	p := newPassT(t, "alpha", "bravo")
	p.run()
	if got, _ := p.admin("alpha"); got.Result != ResultClear {
		t.Fatalf("without the codes: %+v", got)
	}
	codes := StuckCodes([]string{strings.Repeat("a", 32)})
	p.env.Base = WithStuckCodes(p.env.Base, codes)
	p.run()
	for _, n := range []string{"alpha", "bravo"} {
		got, _ := p.admin(n)
		eq(t, n+" not checked", got.NotChecked, codes)
		if got.Result != ResultNotChecked {
			t.Errorf("%s: %+v", n, got)
		}
	}
	// an administrator found stays the result, with no not-checked code
	base := func(*Pairing) func(context.Context) AdminPolicy {
		return func(context.Context) AdminPolicy {
			a := AdminPolicy{}
			a.Result, a.Admin = ResultAdmin, []string{"polkit:x"}
			return a
		}
	}
	a := WithStuckCodes(base, codes)(&Pairing{Name: "alpha"})(context.Background())
	if len(a.NotChecked) != 0 || a.Result != ResultAdmin {
		t.Errorf("%+v", a)
	}
}
