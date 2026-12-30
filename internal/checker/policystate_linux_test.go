//go:build linux

package checker

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The record round-trips through its file (0600, nothing left behind), a
// missing one is ErrNoRecord, and anything that isn't exactly what the writer
// makes is refused.
func TestPassRecordFile(t *testing.T) {
	p := newPassT(t)
	s := p.env.State
	if _, err := s.ReadRecord(); !errors.Is(err, ErrNoRecord) {
		t.Fatalf("%v", err)
	}
	want := PassRecord{BootID: bootA, Start: 5, End: NoEnd}
	if err := s.WriteRecord(want); err != nil {
		t.Fatal(err)
	}
	got, err := s.ReadRecord()
	if err != nil || got != want || got.Ended() {
		t.Fatalf("%+v %v", got, err)
	}
	st, err := os.Stat(filepath.Join(p.root, "state", RecordName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	want.End = 9
	if err := s.WriteRecord(want); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ReadRecord(); !got.Ended() || got.End != 9 {
		t.Fatalf("%+v", got)
	}
	ents, _ := os.ReadDir(filepath.Join(p.root, "state"))
	if len(ents) != 1 {
		t.Errorf("left behind: %v", ents)
	}
	for _, bad := range []string{`{"boot_id":"x","start":1,"end":-1}`, ` {"boot_id":"` + bootA + `","start":1,"end":-1}`,
		`{"boot_id":"` + bootA + `","start":5,"end":2}`, `{"boot_id":"` + bootA + `","start":1,"end":-1,"x":1}`} {
		if err := os.WriteFile(filepath.Join(p.root, "state", RecordName), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadRecord(); err == nil || errors.Is(err, ErrNoRecord) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := s.WriteRecord(PassRecord{BootID: "no", Start: 1, End: NoEnd}); err == nil {
		t.Error("a bad record was written")
	}
	if err := s.RemoveRecord(); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveRecord(); err != nil { // already gone
		t.Fatal(err)
	}
}

// A file of another owner or mode in the state folder is not a record, and a
// folder that is open to others is not used.
func TestPassStateFolderChecks(t *testing.T) {
	p := newPassT(t)
	path := filepath.Join(p.root, "state", RecordName)
	if err := os.WriteFile(path, []byte(`{"boot_id":"`+bootA+`","start":1,"end":-1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.env.State.ReadRecord(); err == nil || errors.Is(err, ErrNoRecord) {
		t.Errorf("a record with mode 0644: %v", err)
	}
	if err := os.Chmod(filepath.Join(p.root, "state"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := p.env.State.SetMarker("alpha"); err == nil {
		t.Error("a marker was set in a folder open to others")
	}
}

// The markers: set, listed, cleared (one that isn't there is no error), only
// for a valid pairing name.
func TestPassMarkers(t *testing.T) {
	p := newPassT(t)
	s := p.env.State
	for _, n := range []string{"alpha", "bravo"} {
		if err := s.SetMarker(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetMarker("../x"); err == nil {
		t.Error("a bad name")
	}
	eq(t, "markers", p.markers(), []string{"alpha", "bravo"})
	if err := s.ClearMarker("alpha"); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearMarker("alpha"); err != nil {
		t.Fatal(err)
	}
	eq(t, "markers", p.markers(), []string{"bravo"})
}

// What lifts an unfinished record (§11.4): a part written in the current boot
// when the record is from another boot, or when both are from this boot and
// the part was written after the record's start. So a part that the elevated
// status wrote after a reboot lifts the record from before it; a part from
// another boot, an older one, or a record that ended, lifts nothing.
func TestRecordLifts(t *testing.T) {
	part := func(boot string, w int64) AdminPolicy { return AdminPolicy{BootID: boot, Written: w} }
	for _, tc := range []struct {
		name string
		boot string // the current boot
		rec  PassRecord
		p    AdminPolicy
		want bool
	}{
		{"same boot, part after the start", bootA, PassRecord{BootID: bootA, Start: 10, End: NoEnd}, part(bootA, 11), true},
		{"same boot, part before the start", bootA, PassRecord{BootID: bootA, Start: 10, End: NoEnd}, part(bootA, 9), false},
		{"same boot, part at the start", bootA, PassRecord{BootID: bootA, Start: 10, End: NoEnd}, part(bootA, 10), false},
		{"status after a reboot, record from before it", bootB, PassRecord{BootID: bootA, Start: 900, End: NoEnd}, part(bootB, 5), true},
		{"part from the old boot, record from this one", bootB, PassRecord{BootID: bootB, Start: 1, End: NoEnd}, part(bootA, 99), false},
		{"part and record both from the old boot", bootB, PassRecord{BootID: bootA, Start: 1, End: NoEnd}, part(bootA, 99), false},
		{"a part with no boot id", bootA, PassRecord{BootID: bootA, Start: 1, End: NoEnd}, part("", 99), false},
		{"a record that ended", bootA, PassRecord{BootID: bootA, Start: 1, End: 5}, part(bootA, 9), false},
	} {
		if got := tc.rec.Lifts(tc.p, tc.boot); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	if (PassRecord{BootID: bootA, Start: 1, End: NoEnd}).Lifts(part(bootA, 9), "") {
		t.Error("with no boot id of this boot nothing lifts")
	}
}

// PartCounts is the one reading of the record and the marker: a marker, a
// missing record (whatever the boot), or one that can't be read or isn't
// valid means a part does not count, and no part lifts a missing record; a
// record that ended lets it count; one with no end from this boot younger
// than PassRecordFresh is a pass under way and lets it count; any other with
// no end lets it count only when the part lifts it.
func TestPartCounts(t *testing.T) {
	part := func(boot string, w int64) AdminPolicy { return AdminPolicy{BootID: boot, Written: w} }
	unfinished := PassRecord{BootID: bootA, Start: 10, End: NoEnd}
	ended := PassRecord{BootID: bootA, Start: 1, End: 5}
	stale := 10 + int64(PassRecordFresh) // the unfinished record's start, 720 s on
	for _, tc := range []struct {
		name   string
		rec    PassRecord
		err    error
		marker bool
		p      AdminPolicy
		now    int64
		want   bool
	}{
		{"unfinished, under way (fresh), a part from before it", unfinished, nil, false, part(bootA, 9), stale - 1, true},
		{"unfinished, under way, a marker", unfinished, nil, true, part(bootA, 9), stale - 1, false},
		{"unfinished, a start after now counts as long ago", unfinished, nil, false, part(bootA, 9), 9, false},
		{"unfinished from another boot is never under way", PassRecord{BootID: bootB, Start: 10, End: NoEnd}, nil, false, part(bootB, 9), 11, false},
		{"empty record", PassRecord{}, nil, false, part(bootA, 9), stale, false},
		{"ended, a part from another boot", ended, nil, false, part(bootB, 3), stale, true},
		{"ended, no marker", ended, nil, false, part(bootA, 9), 0, true},
		{"ended, a marker", ended, nil, true, part(bootA, 9), 0, false},
		{"ended from another boot", PassRecord{BootID: bootB, Start: 1, End: 5}, nil, false, part(bootA, 9), 0, true},
		{"missing, a part of this boot", PassRecord{}, ErrNoRecord, false, part(bootA, 99999), 0, false},
		{"missing, whatever the boot", PassRecord{}, ErrNoRecord, false, part(bootB, 5), 0, false},
		{"unreadable", PassRecord{}, ErrBadAdmin, false, part(bootA, 99999), 0, false},
		{"unfinished, the part lifts it", unfinished, nil, false, part(bootA, 11), 0, true},
		{"unfinished, a part from before it", unfinished, nil, false, part(bootA, 9), 0, false},
		{"unfinished, the part lifts it, a marker", unfinished, nil, true, part(bootA, 11), 0, false},
		{"unfinished from another boot, a part of this boot", PassRecord{BootID: bootB, Start: 900, End: NoEnd}, nil, false, part(bootA, 5), 0, true},
	} {
		now := tc.now
		if now == 0 {
			now = stale
		}
		if got := PartCounts(tc.rec, tc.err, tc.marker, tc.p, bootA, now); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
