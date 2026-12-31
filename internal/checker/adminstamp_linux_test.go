//go:build linux

package checker

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// The writer stamps the part: boot_id and written_boottime always, and
// order_boottime = the time for any part but policycheck:deadline; a deadline
// part keeps the old order only from the current boot, else writes 0.
func TestWriterStampsTheOrder(t *testing.T) {
	e := newAdminEnv(t)
	boot, now := bootA, int64(500)
	e.w.Boot = func() (string, error) { return boot, nil }
	e.w.BootNow = func() (int64, error) { return now, nil }
	write := func(p AdminPolicy) AdminPolicy {
		t.Helper()
		if _, err := e.w.WritePolicy(context.Background(), agreed(p)); err != nil {
			t.Fatal(err)
		}
		return e.read().Policy
	}
	got := write(clearPolicy(hexD))
	if got.BootID != bootA || got.Written != 500 || got.Order != 500 {
		t.Fatalf("%+v", got)
	}
	now = 700
	got = write(NotCheckedPolicy(CodePolicyDeadline))
	if got.Written != 700 || got.Order != 500 {
		t.Errorf("a deadline part in the same boot carries the order: %+v", got)
	}
	boot, now = bootB, 30
	got = write(NotCheckedPolicy(CodePolicyDeadline))
	if got.BootID != bootB || got.Written != 30 || got.Order != 0 {
		t.Errorf("a deadline part after a reboot writes 0: %+v", got)
	}
	now = 40
	if got = write(NotCheckedPolicy(CodePolicyConfig)); got.Order != 40 {
		t.Errorf("another not-checked part is a part that wasn't a deadline: %+v", got)
	}
	e.w.Boot = func() (string, error) { return "", errors.New("no") }
	if got = write(clearPolicy(hexD)); got.BootID != "" || got.Written != 0 || got.Order != 0 {
		t.Errorf("no boot id: %+v", got)
	}
}

// A part with policycheck:read_changed keeps the old order like a deadline
// part does (it was not checked now); the other code of a changed policy,
// external:policy_changed, is a part that was checked twice and is stamped now.
func TestWriterStampsTheOrderOfReadChanged(t *testing.T) {
	e := newAdminEnv(t)
	boot, now := bootA, int64(500)
	e.w.Boot = func() (string, error) { return boot, nil }
	e.w.BootNow = func() (int64, error) { return now, nil }
	write := func(p AdminPolicy) AdminPolicy {
		t.Helper()
		if _, err := e.w.WritePolicy(context.Background(), agreed(p)); err != nil {
			t.Fatal(err)
		}
		return e.read().Policy
	}
	write(clearPolicy(hexD))
	now = 700
	if got := write(NotCheckedPolicy(CodePolicyReadChanged)); got.Written != 700 || got.Order != 500 {
		t.Errorf("read_changed carries the order: %+v", got)
	}
	now = 800
	if got := write(NotCheckedPolicy(CodePolicyChanged)); got.Order != 800 {
		t.Errorf("policy_changed is stamped now: %+v", got)
	}
	boot, now = bootB, 30
	if got := write(NotCheckedPolicy(CodePolicyReadChanged)); got.Order != 0 {
		t.Errorf("read_changed after a reboot writes 0: %+v", got)
	}
}

// The new fields are part of the strict format.
func TestAdminFormatHasTheBootFields(t *testing.T) {
	e := newAdminEnv(t)
	pol := clearPolicy(hexD)
	pol.BootID, pol.Written, pol.Order = bootA, 5, 4
	f0 := AdminFile{V: 1, Made: 1, Policy: pol}
	for _, np := range f0.Parts.Named() {
		*np.Part = UnbuiltPart(np.Name, 1)
	}
	f0.Result = f0.Canon().Merge()
	e.put(f0)
	b, _ := os.ReadFile(e.path())
	for _, w := range []string{`"boot_id":"` + bootA + `"`, `"written_boottime":5`, `"order_boottime":4`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("missing %s in %s", w, b)
		}
	}
	for _, bad := range []AdminPolicy{func() AdminPolicy { q := pol; q.BootID = "not a boot id"; return q }(),
		func() AdminPolicy { q := pol; q.Written = -1; return q }(), func() AdminPolicy { q := pol; q.Order = -1; return q }()} {
		f := AdminFile{V: 1, Made: 1, Policy: bad}
		for _, np := range f.Parts.Named() {
			*np.Part = UnbuiltPart(np.Name, 1)
		}
		f.Result = f.Canon().Merge()
		if _, err := f.Marshal(); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}
