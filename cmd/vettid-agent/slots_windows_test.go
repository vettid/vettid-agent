//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
	"github.com/vettid/vettid-agent/internal/runstart"
	"github.com/vettid/vettid-agent/internal/taskdeny"
)

// fakeLogon answers checkLogon for the test: code[slot] is the runner
// account's refusal (0: accepted); tries counts each slot's attempts;
// each attempt's password must be want[slot], and the slice it was given
// is kept so the test can check it was cleared afterwards.
type fakeLogon struct {
	// dir is the state directory: each logon must find its slot's
	// attempt mark there.
	dir   string
	code  map[int]uint32
	want  map[int]string
	tries map[int]int
	bad   []string
	seen  [][]byte
}

func useFakeLogon(t *testing.T, want map[int]string) *fakeLogon {
	t.Helper()
	f := &fakeLogon{code: map[int]uint32{}, want: want, tries: map[int]int{}}
	orig := checkLogon
	checkLogon = func(_ string, slot int, pw []byte) error {
		f.tries[slot]++
		if m, _ := filepath.Glob(filepath.Join(f.dir, "runners", "slot"+string(rune('0'+slot))+".*.attempt")); len(m) != 1 {
			f.bad = append(f.bad, "slot "+string(rune('0'+slot))+"'s logon came with no attempt mark written")
		}
		if string(pw) != f.want[slot] {
			f.bad = append(f.bad, "slot "+string(rune('0'+slot))+" got another password")
		}
		f.seen = append(f.seen, pw)
		if c := f.code[slot]; c != 0 {
			return &runner.LogonError{Name: "vtdr-test-" + string(rune('0'+slot)), Code: windows.Errno(c)}
		}
		return nil
	}
	t.Cleanup(func() { checkLogon = orig })
	return f
}

// cleared checks the logon got each slot's own password, and that every
// password it was given has been cleared since.
func (f *fakeLogon) cleared(t *testing.T) {
	t.Helper()
	for _, b := range f.bad {
		t.Error(b)
	}
	for i, pw := range f.seen {
		for _, c := range pw {
			if c != 0 {
				t.Errorf("logon %d's password was not cleared", i+1)
				break
			}
		}
	}
	f.bad, f.seen = nil, nil
}

func testStateDir(t *testing.T) (string, string) {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Not made yet: openSlots makes it private, as on a first start.
	return filepath.Join(t.TempDir(), "state"), u.User.Sid.String()
}

var testLog = slog.New(slog.NewTextHandler(io.Discard, nil))

func joined(ss *serviceSlots) string { return strings.Join(ss.lines(), "\n") }

// The service's slots at its start: always opened (the crash records
// and the start pass run), each slot out of use while no password pair
// is stored; with a pair, each tried once and both free; the host
// carries the slots, the runners op and the status lines.
func TestOpenSlots(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir

	ss := openSlots("test", dir, svc, testLog)
	if ss.slots == nil {
		t.Fatalf("no passwords: no slots (%s)", ss.why)
	}
	if got := joined(ss); got != "Run slot 1: out of use: no runner passwords are stored yet.\nRun slot 2: out of use: no runner passwords are stored yet." {
		t.Errorf("no passwords: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "records")); err != nil {
		t.Errorf("no passwords: the records' folder (the recovery pass) %v", err)
	}
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one")}); err == nil {
		t.Error("setRunners with one password: no error")
	}
	// The store's own answer, before and after a write, with no restart
	// between: the query reads the store, not what this start loaded.
	if stored, err := ss.runnersStored(); err != nil || stored {
		t.Errorf("before the write: stored %v, %v", stored, err)
	}
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	if stored, err := ss.runnersStored(); err != nil || !stored {
		t.Errorf("after the write: stored %v, %v", stored, err)
	}
	if got := joined(ss); !strings.Contains(got, "no runner passwords are stored yet") {
		t.Errorf("after the write, before a restart, the slots: %q", got)
	}
	// Every "stored" is flushed first: not known while the flush fails,
	// stored once it succeeds, and flushed again at each query.
	origFlush := flushPasswords
	t.Cleanup(func() { flushPasswords = origFlush })
	flushes, fail := 0, true
	flushPasswords = func(p *runslots.Passwords) error {
		flushes++
		if fail {
			return errors.New("a disk error")
		}
		return origFlush(p)
	}
	if stored, err := ss.runnersStored(); err == nil || stored || !strings.Contains(err.Error(), "a disk error") {
		t.Errorf("the flush failing: stored %v, %v", stored, err)
	}
	fail = false
	for i := 0; i < 2; i++ {
		if stored, err := ss.runnersStored(); err != nil || !stored {
			t.Errorf("flushed (%d): stored %v, %v", i, stored, err)
		}
	}
	if flushes != 3 {
		t.Errorf("flushes %d, want 3", flushes)
	}
	adminSeen := make(chan struct{}, 1)
	h := hostWithSlots(filepath.Join(dir, "state"), channel.ServiceConfig{}, testLog, ss, adminSeen)
	if sl, ok := h.Slots.(slotsLive); !ok || sl.s != ss.slots || h.SetRunners == nil || h.RunnersStored == nil || h.SlotLines == nil {
		t.Errorf("the host: slots %#v, runners op %v, status lines %v", h.Slots, h.SetRunners != nil, h.SlotLines != nil)
	}
	// The channel's administrator finding reaches the host, which then
	// ends the member's runs.
	if h.MemberAdminSeen != (<-chan struct{})(adminSeen) || h.AbortRuns == nil {
		t.Errorf("the host: administrator finding wired %v, runs abort %v", h.MemberAdminSeen != nil, h.AbortRuns != nil)
	} else {
		before := ss.memberRunCtx()
		h.AbortRuns()
		if before.Err() == nil {
			t.Error("the host's AbortRuns did not end the member's runs")
		}
	}
	// The host offers proxies, with no administrator check of their own
	// at each opening: the channel's admission and the finding above
	// cover the member.
	if h.ToolProxies == nil {
		t.Error("the host offers no proxies")
	} else if px := h.ToolProxies(proxyEnv{}, nil, testLog); px == nil || px.env.CheckAdmin != nil || !px.env.AdminAtAdmission {
		t.Errorf("the host's proxies: %v", px)
	} else {
		px.Shut()
	}
	ss.Close()
	if logon.tries[1]+logon.tries[2] != 0 {
		t.Errorf("logons with no pair stored: %v", logon.tries)
	}

	ss = openSlots("test", dir, svc, testLog)
	defer ss.Close()
	if got := joined(ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("a pair stored: %q", got)
	}
	if logon.tries[1] != 1 || logon.tries[2] != 1 {
		t.Errorf("logon tries: %v, want one each", logon.tries)
	}
	logon.cleared(t)
}

// A wrong password (1326), and an unknown refusal, are lasting: marked,
// the slot unusable, never tried again at the next start, and tried
// again once a new pair is stored. The account's own state (locked out,
// disabled, expired, no batch right) keeps the slot out of use for this
// start only, saying why, and is tried again at the next start.
func TestOpenSlotsRefusals(t *testing.T) {
	for _, c := range []struct {
		name    string
		code    uint32
		lasting bool
		says    string
	}{
		{"wrong password", 1326, true, "a wrong password"},
		{"unknown refusal", 5, true, "refused its stored password"},
		{"locked out", 1909, false, "is locked out"},
		{"disabled", 1331, false, "is disabled"},
		{"account expired", 1793, false, "has expired"},
		{"password expired", 1330, false, "an expired password"},
		{"no batch right", 1385, false, "batch logon right"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
			dir, svc := testStateDir(t)
			logon.dir = dir
			ss := openSlots("test", dir, svc, testLog)
			if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
				t.Fatal(err)
			}
			ss.Close()
			logon.code[2] = c.code
			ss = openSlots("test", dir, svc, testLog)
			got := joined(ss)
			ss.Close()
			if !strings.Contains(got, "Run slot 1: free.") || !strings.Contains(got, "Run slot 2: out of use:") || !strings.Contains(got, c.says) {
				t.Errorf("refused: %q", got)
			}
			if c.lasting != strings.Contains(got, "an administrator stores a new pair") || c.lasting == strings.Contains(got, "tried again at the service's next start") {
				t.Errorf("lasting %v, but status says %q", c.lasting, got)
			}
			ss = openSlots("test", dir, svc, testLog)
			// One try at the refusing start; one more at this start only
			// for a refusal that is not lasting.
			want := 2
			if c.lasting {
				want = 1
			}
			if logon.tries[2] != want {
				t.Errorf("the next start: slot 2 tried %d times in all, want %d", logon.tries[2], want)
			}
			if c.lasting {
				logon.code[2] = 0
				if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Cc3#-three")}); err != nil {
					t.Fatal(err)
				}
				logon.want[2] = "Cc3#-three"
				ss.Close()
				ss = openSlots("test", dir, svc, testLog)
				if logon.tries[2] != 2 || joined(ss) != "Run slot 1: free.\nRun slot 2: free." {
					t.Errorf("a new pair: slot 2 tried %d times in all, lines %q", logon.tries[2], joined(ss))
				}
			}
			ss.Close()
			logon.cleared(t)
		})
	}
}

// Once one password of the pair is refused, the others are not tried,
// at that start or a later one, until a new pair is stored.
func TestOpenSlotsStopsAtRefusal(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	logon.code[1] = 1326
	for i := 0; i < 2; i++ {
		ss = openSlots("test", dir, svc, testLog)
		got := joined(ss)
		ss.Close()
		if logon.tries[1] != 1 || logon.tries[2] != 0 {
			t.Errorf("start %d: logons %v, want slot 1 once and slot 2 never", i, logon.tries)
		}
		if !strings.Contains(got, "Run slot 1: out of use:") || !strings.Contains(got, "a wrong password") ||
			!strings.Contains(got, "Run slot 2: out of use: not tried, since slot 1's password of the same pair was refused or has no known answer; an administrator stores a new pair (vettid-agent install --repair --name test)") {
			t.Errorf("start %d: %q", i, got)
		}
	}
	// A new pair is tried again in full.
	logon.code[1] = 0
	ss = openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Cc3#-three"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	logon.want[1] = "Cc3#-three"
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	if got := joined(ss); got != "Run slot 1: free.\nRun slot 2: free." || logon.tries[2] != 1 {
		t.Errorf("a new pair: logons %v, lines %q", logon.tries, got)
	}
	ss.Close()
	logon.cleared(t)
}

// A later slot's mark stops an earlier untried one too: slot 2 marked
// refused (or left attempted) and slot 1 untried, slot 1 is not tried.
func TestOpenSlotsStopsAtLaterMark(t *testing.T) {
	for _, mark := range []string{"refused", "attempted"} {
		t.Run(mark, func(t *testing.T) {
			logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
			dir, svc := testStateDir(t)
			logon.dir = dir
			ss := openSlots("test", dir, svc, testLog)
			if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
				t.Fatal(err)
			}
			ss.Close()
			pws, err := runslots.OpenPasswords(filepath.Join(dir, "runners"), svc)
			if err != nil {
				t.Fatal(err)
			}
			sealed, _, err := pws.Load()
			if err != nil {
				t.Fatal(err)
			}
			if mark == "refused" {
				err = pws.Refuse(sealed.Generation, 2, "a wrong password")
			} else {
				err = pws.Begin(sealed.Generation, 2)
			}
			if err != nil {
				t.Fatal(err)
			}
			pws.Close()
			ss = openSlots("test", dir, svc, testLog)
			got := joined(ss)
			ss.Close()
			if logon.tries[1] != 0 || logon.tries[2] != 0 {
				t.Errorf("logons %v, want none", logon.tries)
			}
			if !strings.Contains(got, "Run slot 1: out of use: not tried, since slot 2's password of the same pair was refused or has no known answer") {
				t.Errorf("%q", got)
			}
			logon.cleared(t)
		})
	}
}

// A logon whose answer was never kept (the service crashed with its
// attempt mark written) counts as refused: not tried again; and when
// the attempt mark cannot be written, no logon is made.
func TestOpenSlotsAttemptMark(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	pws, err := runslots.OpenPasswords(filepath.Join(dir, "runners"), svc)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _, err := pws.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := pws.Begin(sealed.Generation, 2); err != nil {
		t.Fatal(err)
	}
	pws.Close()
	ss = openSlots("test", dir, svc, testLog)
	got := joined(ss)
	ss.Close()
	if logon.tries[2] != 0 || !strings.Contains(got, "Run slot 2: out of use: an earlier logon with its stored password has no known answer") {
		t.Errorf("a leftover attempt: slot 2 tried %d times, %q", logon.tries[2], got)
	}

	// The attempt mark cannot be written (its write's temporary file is
	// blocked by a folder that is not empty), so no logon for slot 1.
	dir2, _ := testStateDir(t)
	logon.dir = dir2
	ss = openSlots("test", dir2, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	pws, err = runslots.OpenPasswords(filepath.Join(dir2, "runners"), svc)
	if err != nil {
		t.Fatal(err)
	}
	sealed, _, _ = pws.Load()
	pws.Close()
	blocker := filepath.Join(dir2, "runners", "slot1."+sealed.Generation+".attempt.new")
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocker, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before := logon.tries[1]
	ss = openSlots("test", dir2, svc, testLog)
	got = joined(ss)
	ss.Close()
	if logon.tries[1] != before || !strings.Contains(got, "Run slot 1: out of use: its logon attempt cannot be recorded, so it is not tried") {
		t.Errorf("an attempt mark that cannot be written: slot 1 tried %d more times, %q", logon.tries[1]-before, got)
	}
	logon.cleared(t)
}

// The tick retries what keeps an out-of-use slot out of use, and its
// stop waits for it to end.
func TestTick(t *testing.T) {
	useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	// A record left by a crash, read at the next start, keeps slot 1 out
	// of use until it is gone.
	if err := ss.slots.Records().Creating(1); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	defer ss.Close()
	if st := ss.slots.Status()[0]; st.State != runslots.OutOfUse {
		t.Fatalf("slot 1 with a record: %v", st.State)
	}
	if err := ss.slots.Records().Clear(1); err != nil {
		t.Fatal(err)
	}
	stop := ss.startTick(context.Background(), 20*time.Millisecond)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		ss.mu.Lock()
		free := ss.slots.Status()[0].State == runslots.Free
		ss.mu.Unlock()
		if free {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the tick did not free slot 1")
		}
	}
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick's stop did not return")
	}
}

// A refusal for this start only whose attempt mark cannot be removed:
// the mark left counts as refused at the next start, so status says the
// slot needs a new pair now, not that it is tried again.
func TestOpenSlotsEndFails(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	orig := endAttempt
	endAttempt = func(p *runslots.Passwords, gen string, slot int) error {
		if slot == 2 {
			return os.ErrPermission
		}
		return orig(p, gen, slot)
	}
	t.Cleanup(func() { endAttempt = orig })
	logon.code[2] = 1909 // locked out: for this start only
	ss = openSlots("test", dir, svc, testLog)
	got := joined(ss)
	ss.Close()
	if !strings.Contains(got, "Run slot 2: out of use: the runner account vtdr-test-2 is locked out, and its logon attempt mark could not be cleared, so it is not tried again until an administrator stores a new pair.") ||
		strings.Contains(got, "tried again at the service's next start") {
		t.Errorf("status: %q", got)
	}
	endAttempt = orig
	logon.code[2] = 0
	ss = openSlots("test", dir, svc, testLog)
	got = joined(ss)
	ss.Close()
	if logon.tries[2] != 1 || !strings.Contains(got, "has no known answer") {
		t.Errorf("the next start: slot 2 tried %d times in all, %q", logon.tries[2], got)
	}
	logon.cleared(t)
}

// A state folder the state package's check refuses (here one any user
// may change) holds nothing of the service's: no password store, no
// slots, no logon, and no folder made in it; status says why.
func TestOpenSlotsRefusedStateDir(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	ss := openSlots("test", dir, svc, testLog)
	defer ss.Close()
	if ss.slots != nil || ss.pws != nil || !ss.stateRefused {
		t.Errorf("a refused state folder: slots %v, password store %v, refused %v", ss.slots != nil, ss.pws != nil, ss.stateRefused)
	}
	if got := joined(ss); !strings.HasPrefix(got, "Runs: not set up: the state folder is refused: ") {
		t.Errorf("status: %q", got)
	}
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err == nil {
		t.Error("setRunners under a refused state folder: no error")
	}
	if n, err := os.ReadDir(dir); err != nil || len(n) != 0 {
		t.Errorf("the refused folder holds %d entries (%v), want none", len(n), err)
	}
	if logon.tries[1]+logon.tries[2] != 0 {
		t.Errorf("logons under a refused state folder: %v", logon.tries)
	}
}

// A failed End whose mark is gone after all (only its removal was not
// confirmed) is tried again at the next start; one whose mark cannot be
// read back says the removal is unconfirmed; and a failed End after an
// accepted logon leaves the slot free now and its mark counted as an
// unanswered attempt at the next start.
func TestOpenSlotsEndUnconfirmed(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	origEnd, origMark := endAttempt, markOf
	t.Cleanup(func() { endAttempt, markOf = origEnd, origMark })
	// Removed, but reported unconfirmed.
	endAttempt = func(p *runslots.Passwords, gen string, slot int) error {
		if err := origEnd(p, gen, slot); err != nil {
			return err
		}
		if slot == 2 {
			return os.ErrDeadlineExceeded
		}
		return nil
	}
	logon.code[2] = 1909
	ss = openSlots("test", dir, svc, testLog)
	got := joined(ss)
	ss.Close()
	if !strings.Contains(got, "Run slot 2: out of use: the runner account vtdr-test-2 is locked out; it is tried again at the service's next start.") {
		t.Errorf("a removal confirmed by the read back: %q", got)
	}
	// Not removed, and the read back fails.
	endAttempt = func(p *runslots.Passwords, gen string, slot int) error {
		if slot == 2 {
			return os.ErrPermission
		}
		return origEnd(p, gen, slot)
	}
	markOf = func(*runslots.Passwords, string, int) (runslots.Mark, string, error) {
		return runslots.Refused, "", os.ErrPermission
	}
	ss = openSlots("test", dir, svc, testLog)
	got = joined(ss)
	ss.Close()
	if !strings.Contains(got, "the removal of its logon attempt mark is unconfirmed; if the mark remains, it is not tried again until an administrator stores a new pair.") {
		t.Errorf("an unconfirmed removal: %q", got)
	}
	logon.cleared(t)

	// After an accepted logon: free now, an unanswered attempt next.
	dir2, _ := testStateDir(t)
	logon.dir = dir2
	endAttempt, markOf = origEnd, origMark
	ss = openSlots("test", dir2, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	logon.code[2] = 0
	endAttempt = func(p *runslots.Passwords, gen string, slot int) error {
		if slot == 2 {
			return os.ErrPermission
		}
		return origEnd(p, gen, slot)
	}
	ss = openSlots("test", dir2, svc, testLog)
	got = joined(ss)
	ss.Close()
	// The mark is left: the slot is unusable at once, not only at the
	// next start.
	if got != "Run slot 1: free.\nRun slot 2: out of use: its logon attempt mark could not be cleared, so it is not tried again until an administrator stores a new pair." {
		t.Errorf("an accepted logon whose End failed: %q", got)
	}
	endAttempt = origEnd
	before := logon.tries[2]
	ss = openSlots("test", dir2, svc, testLog)
	got = joined(ss)
	ss.Close()
	if logon.tries[2] != before || !strings.Contains(got, "Run slot 2: out of use: an earlier logon with its stored password has no known answer") {
		t.Errorf("the next start: slot 2 tried %d more times, %q", logon.tries[2]-before, got)
	}
	logon.cleared(t)
}

// countHolds counts Hold and Release.
type countHolds struct {
	mu    sync.Mutex
	holds int
	max   int
}

func (c *countHolds) Hold() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.holds++
	c.max = max(c.max, c.holds)
}

func (c *countHolds) Release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.holds--
}

func (c *countHolds) now() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.holds, c.max
}

// startRun's refusals before a run: no slots, a batch file and a missing
// launcher are refused before any slot is taken or the service held; a
// run whose spec cannot be built (here no runner account, and then a pair
// stored since the service's start) gives its slot back free, and holds
// the service from its Take until its answer's time has passed (still
// held just before it, released after).
func TestStartRunRefusals(t *testing.T) {
	origKept, origLauncher := answerKept, launcherPath
	answerKept = 400 * time.Millisecond
	t.Cleanup(func() { answerKept, launcherPath = origKept, origLauncher })
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	cmd := finalPath(t, filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	launcherPath = func() (string, error) { return cmd, nil } // any file that is there
	h := &countHolds{}
	bg := context.Background()

	none := &serviceSlots{why: "a test"}
	if o := none.startRun(bg, h, cmd, nil, time.Second); o.Err == nil || o.Slot != 0 {
		t.Errorf("no slots: %+v", o)
	}

	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	defer ss.Close()

	batch := filepath.Join(t.TempDir(), "x.cmd")
	if err := os.WriteFile(batch, []byte("exit 0\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := ss.startRun(bg, h, finalPath(t, batch), nil, time.Second); o.Err == nil || o.Slot != 0 || !strings.Contains(o.Err.Error(), "batch") {
		t.Errorf("a batch file: %+v", o)
	}
	launcherPath = func() (string, error) { return filepath.Join(t.TempDir(), "no-launcher.exe"), nil }
	if o := ss.startRun(bg, h, cmd, nil, time.Second); o.Err == nil || o.Slot != 0 || !strings.Contains(o.Err.Error(), "the launcher") {
		t.Errorf("no launcher: %+v", o)
	}
	launcherPath = func() (string, error) { return cmd, nil }
	if holds, most := h.now(); holds != 0 || most != 0 {
		t.Errorf("refused before a Take: held %d (at most %d), want never", holds, most)
	}

	// The hold starts at the Take, inside the call: timed from before it.
	taken := time.Now()
	o := ss.startRun(bg, h, cmd, []string{"/c", "exit 0"}, time.Second)
	if o.Err == nil || o.Started || o.Slot == 0 || !strings.Contains(o.Err.Error(), "runner account") {
		t.Errorf("no runner account: %+v", o)
	}
	if holds, most := h.now(); most != 1 || holds != 1 {
		t.Errorf("from the Take: held %d now (at most %d), want 1", holds, most)
	}
	time.Sleep(answerKept/2 - time.Since(taken))
	if holds, _ := h.now(); holds != 1 {
		t.Errorf("before the answer's time: held %d, want 1", holds)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if holds, _ := h.now(); holds == 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the hold was not released after the answer's time")
		}
	}
	if since := time.Since(taken); since < answerKept {
		t.Errorf("the hold was released %v after the run, before its answer's time %v", since, answerKept)
	}
	// The refusal is the slot's own (no runner account): it is unusable.
	if got := joined(ss); !strings.HasPrefix(got, "Run slot 1: out of use: slot 1's runner account") || !strings.HasSuffix(got, "Run slot 2: free.") {
		t.Errorf("the slots after the refused run: %q", got)
	}

	// A pair stored since the start is not used before the next start.
	if err := ss.setRunners([][]byte{[]byte("Cc3#-three"), []byte("Dd4$-four")}); err != nil {
		t.Fatal(err)
	}
	if o := ss.startRun(bg, h, cmd, nil, time.Second); o.Err == nil || !strings.Contains(o.Err.Error(), "take effect at its next start") {
		t.Errorf("a pair stored since the start: %+v", o)
	}
	// A newer pair is not the slot's own refusal: slot 2 stays free.
	if got := joined(ss); !strings.HasSuffix(got, "Run slot 2: free.") {
		t.Errorf("the slots after a run refused for a newer pair: %q", got)
	}
}

// finalPath is path's final name as Windows spells it (runs.Prepare
// takes nothing else: %SystemRoot% may differ from it in case).
func finalPath(t *testing.T, path string) string {
	t.Helper()
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
}

// A run's logon, read from Start's error: a lasting refusal (1326) marks
// the password refused and makes the slot unusable after the run, as the
// check at the start does; one for now (locked out) clears the attempt
// mark and makes the slot unusable until the next start; a logon that
// succeeded clears the attempt mark and leaves the slot as it is.
func TestRunLogonOutcome(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	defer ss.Close()
	gen := ss.gen

	if err := ss.pws.Begin(gen, 1); err != nil {
		t.Fatal(err)
	}
	why := ss.logonOutcome(gen, 1, "vtdr-test-1", 1326, errors.New("a test refusal"))
	if why == nil || !strings.Contains(why.Error(), "a wrong password") || !strings.Contains(why.Error(), "stores a new pair") {
		t.Errorf("a wrong password at a run: %v", why)
	}
	if m, _, err := ss.pws.MarkOf(gen, 1); m != runslots.Refused || err != nil {
		t.Errorf("slot 1's mark after a wrong password at a run: %v %v", m, err)
	}
	if err := ss.slots.Unusable(1, why); err != nil {
		t.Fatal(err)
	}
	if got := joined(ss); !strings.Contains(got, "Run slot 1: out of use: the runner account vtdr-test-1 refused its stored password (a wrong password)") {
		t.Errorf("status after a wrong password at a run: %q", got)
	}

	if err := ss.pws.Begin(gen, 2); err != nil {
		t.Fatal(err)
	}
	why = ss.logonOutcome(gen, 2, "vtdr-test-2", 1909, errors.New("a test refusal"))
	if why == nil || !strings.Contains(why.Error(), "is locked out; it is tried again at the service's next start") {
		t.Errorf("a locked-out runner at a run: %v", why)
	}
	if m, _, err := ss.pws.MarkOf(gen, 2); m != runslots.NotTried || err != nil {
		t.Errorf("slot 2's mark after a refusal for now: %v %v", m, err)
	}

	// A logon that succeeded (Start refused later, or started): the mark
	// goes, and the slot is not made unusable.
	dir2, _ := testStateDir(t)
	logon.dir = dir2
	ss2 := openSlots("test", dir2, svc, testLog)
	if err := ss2.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss2.Close()
	ss2 = openSlots("test", dir2, svc, testLog)
	defer ss2.Close()
	if err := ss2.pws.Begin(ss2.gen, 1); err != nil {
		t.Fatal(err)
	}
	if why := ss2.logonOutcome(ss2.gen, 1, "vtdr-test-1", 0, nil); why != nil {
		t.Errorf("a refusal after the logon: %v", why)
	}
	if m, _, err := ss2.pws.MarkOf(ss2.gen, 1); m != runslots.NotTried || err != nil {
		t.Errorf("slot 1's mark after a logon that succeeded: %v %v", m, err)
	}
}

// runFixture is a service's slots with a stored pair, a stand-in runner
// SID and launcher, and a copy of cmd.exe as the program: startProgram
// is replaced by each test.
type runFixture struct {
	ss    *serviceSlots
	dir   string
	prog  string
	logon *fakeLogon
	h     *countHolds
}

func newRunFixture(t *testing.T) *runFixture {
	t.Helper()
	origKept, origLauncher, origSID, origStart := answerKept, launcherPath, localSID, startProgram
	t.Cleanup(func() { answerKept, launcherPath, localSID, startProgram = origKept, origLauncher, origSID, origStart })
	answerKept = 20 * time.Millisecond
	cmd := finalPath(t, filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"))
	launcherPath = func() (string, error) { return cmd, nil }
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	self := u.User.Sid.String()
	localSID = func(string, int) (*windows.SID, bool, error) {
		s, err := windows.StringToSid(self)
		return s, err == nil, err
	}
	b, err := os.ReadFile(cmd)
	if err != nil {
		t.Fatal(err)
	}
	progDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(progDir, "prog.exe"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	f := &runFixture{logon: useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"}), h: &countHolds{}}
	f.prog = finalPath(t, filepath.Join(progDir, "prog.exe"))
	var svc string
	f.dir, svc = testStateDir(t)
	f.logon.dir = f.dir
	f.ss = openSlots("test", f.dir, svc, testLog)
	if err := f.ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	f.ss.Close()
	f.ss = openSlots("test", f.dir, svc, testLog)
	t.Cleanup(f.ss.Close)
	return f
}

// attemptMarked says whether slot's attempt mark is written.
func (f *runFixture) attemptMarked(t *testing.T, slot int) bool {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(f.dir, "runners", fmt.Sprintf("slot%d.*.attempt", slot)))
	return len(m) == 1
}

// The program file is held through Start (a write to it is refused while
// Start runs, and taken after); the slot's attempt mark is written before
// the logon and removed at it (AfterLogon), and the password's bytes are
// whole until then; a refusal after the resume whose cleanup finished
// gives its Started and its folder check to the outcome.
func TestRunHeldThroughStart(t *testing.T) {
	f := newRunFixture(t)
	var writeErr error
	marked, sawPassword, goneAtLogon := false, false, false
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		p, _ := windows.UTF16PtrFromString(f.prog)
		h, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			windows.CloseHandle(h)
		}
		writeErr = err
		marked = f.attemptMarked(t, s.Slot)
		sawPassword = string(s.Password) == f.logon.want[s.Slot]
		clear(s.Password)
		s.AfterLogon(0, nil)
		goneAtLogon = !f.attemptMarked(t, s.Slot)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Started: true, LinkRead: true, BecameLink: true, Tag: 0xa000000c,
			Err: errors.New("a test refusal after the resume")}
	}
	o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
	if !errors.Is(writeErr, windows.ERROR_SHARING_VIOLATION) {
		t.Errorf("a write to the program during Start: %v, want a sharing violation (held)", writeErr)
	}
	if !marked || !sawPassword || !goneAtLogon {
		t.Errorf("at the logon: attempt mark before it %v, gone right after it %v; the slot's password %v", marked, goneAtLogon, sawPassword)
	}
	if f.attemptMarked(t, o.Slot) {
		t.Error("the attempt mark is still there after the logon")
	}
	if !o.Started || !o.BecameLink || o.Tag != 0xa000000c || o.Err == nil {
		t.Errorf("the outcome of a refusal after the resume: %+v", o)
	}
	if err := os.WriteFile(f.prog, []byte("x"), 0o755); err != nil {
		t.Errorf("a write to the program after Start: %v", err)
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after the refused run: %q", got)
	}
}

// A slot whose password is marked refused is not run: the run is refused
// and the slot made unusable in Done; the next run takes the other slot.
// A failed End after a good logon, with the mark still there, makes the
// slot unusable too.
func TestRunSlotOwnRefusals(t *testing.T) {
	f := newRunFixture(t)
	if err := f.ss.pws.Refuse(f.ss.gen, 1, "the runner account vtdr-test-1 refused its stored password (a wrong password); an administrator stores a new pair"); err != nil {
		t.Fatal(err)
	}
	started := 0
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		started++
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
	if o.Slot != 1 || started != 0 || o.Err == nil || strings.Count(o.Err.Error(), "refused its stored password") != 1 {
		t.Errorf("a run on a marked slot: %+v (the reason once), started %d times", o, started)
	}
	if got := joined(f.ss); !strings.Contains(got, "Run slot 1: out of use: the runner account vtdr-test-1 refused its stored password") {
		t.Errorf("status after the marked slot's run: %q", got)
	}
	if o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second); o.Slot != 2 || started != 1 {
		t.Errorf("the next run: slot %d, started %d times", o.Slot, started)
	}

	g := newRunFixture(t)
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	orig := endAttempt
	t.Cleanup(func() { endAttempt = orig })
	endAttempt = func(*runslots.Passwords, string, int) error { return os.ErrPermission }
	o = g.ss.startRun(context.Background(), g.h, g.prog, nil, time.Second)
	endAttempt = orig
	if got := joined(g.ss); !strings.Contains(got, "Run slot 1: out of use: its logon attempt mark could not be cleared, so it is not tried again until an administrator stores a new pair.") {
		t.Errorf("status after a failed End at a run: %q (outcome %+v)", got, o)
	}
	if o := g.ss.startRun(context.Background(), g.h, g.prog, nil, time.Second); o.Slot != 2 {
		t.Errorf("the run after a failed End: slot %d", o.Slot)
	}
}

// readOutput keeps at most maxRunOutput and reads the rest to its end;
// awaitOutput cuts a reader that does not finish in time and says the
// output is truncated.
func TestRunOutput(t *testing.T) {
	small := readOutput(strings.NewReader("hello"))
	if string(small.b) != "hello" || small.truncated {
		t.Errorf("a small output: %q %v", small.b, small.truncated)
	}
	exact := readOutput(bytes.NewReader(make([]byte, maxRunOutput)))
	if len(exact.b) != maxRunOutput || exact.truncated {
		t.Errorf("an output of exactly the bound: %d %v", len(exact.b), exact.truncated)
	}
	big := bytes.NewReader(make([]byte, maxRunOutput+12345))
	over := readOutput(big)
	if len(over.b) != maxRunOutput || !over.truncated || big.Len() != 0 {
		t.Errorf("an output past the bound: kept %d, truncated %v, %d left unread", len(over.b), over.truncated, big.Len())
	}
	// A read that fails, under the bound or past it, keeps what was read
	// and says truncated.
	failed := readOutput(io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(errors.New("read failed"))))
	if string(failed.b) != "partial" || !failed.truncated {
		t.Errorf("a read that fails under the bound: %q %v", failed.b, failed.truncated)
	}
	failedPast := readOutput(io.MultiReader(bytes.NewReader(make([]byte, maxRunOutput)), iotest.ErrReader(errors.New("read failed"))))
	if len(failedPast.b) != maxRunOutput || !failedPast.truncated {
		t.Errorf("a read that fails at the bound: %d %v", len(failedPast.b), failedPast.truncated)
	}

	done := make(chan outputRead, 1)
	done <- outputRead{b: []byte("in time")}
	if rd := awaitOutput(done, func() { t.Error("cut a reader that finished") }, time.Second); string(rd.b) != "in time" || rd.truncated {
		t.Errorf("a reader in time: %+v", rd)
	}
	late := make(chan outputRead, 1)
	cut := false
	rd := awaitOutput(late, func() { cut = true; late <- outputRead{b: []byte("part")} }, 20*time.Millisecond)
	if !cut || string(rd.b) != "part" || !rd.truncated {
		t.Errorf("a reader cut off: cut %v, %+v", cut, rd)
	}
}

// waitRun ends at the program's exit, a failed wait, the caller's or the
// service's stop, or the time limit, saying which.
func TestWaitRun(t *testing.T) {
	bg := context.Background()
	running := func(time.Duration) (uint32, error) { time.Sleep(time.Millisecond); return 0, runstart.ErrNotExited }
	if w := waitRun(bg, bg, func(time.Duration) (uint32, error) { return 7, nil }, time.Millisecond, time.Now().Add(time.Second)); !w.exited || w.exit != 7 {
		t.Errorf("an exit: %+v", w)
	}
	if w := waitRun(bg, bg, func(time.Duration) (uint32, error) { return 0, os.ErrInvalid }, time.Millisecond, time.Now().Add(time.Second)); w.err == nil || w.exited {
		t.Errorf("a failed wait: %+v", w)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	if w := waitRun(ctx, bg, running, time.Millisecond, time.Now().Add(time.Minute)); !w.stopped {
		t.Errorf("the caller's stop: %+v", w)
	}
	if w := waitRun(bg, ctx, running, time.Millisecond, time.Now().Add(time.Minute)); !w.stopped {
		t.Errorf("the service's stop: %+v", w)
	}
	if w := waitRun(bg, bg, running, time.Millisecond, time.Now().Add(20*time.Millisecond)); !w.timedOut || w.stopped {
		t.Errorf("the time limit: %+v", w)
	}
	// No time left: one look, a wait of 0, then timed out.
	var waits []time.Duration
	record := func(d time.Duration) (uint32, error) { waits = append(waits, d); return 0, runstart.ErrNotExited }
	if w := waitRun(bg, bg, record, time.Second, time.Now().Add(-time.Second)); !w.timedOut || len(waits) != 1 || waits[0] != 0 {
		t.Errorf("no time left: %+v, waits %v", w, waits)
	}
	// A step longer than the time left is cut to it.
	waits = nil
	sleepy := func(d time.Duration) (uint32, error) {
		waits = append(waits, d)
		time.Sleep(d)
		return 0, runstart.ErrNotExited
	}
	began := time.Now()
	if w := waitRun(bg, bg, sleepy, time.Hour, time.Now().Add(50*time.Millisecond)); !w.timedOut || len(waits) == 0 || waits[0] > 50*time.Millisecond || time.Since(began) > 5*time.Second {
		t.Errorf("a step past the deadline: %+v, waits %v", w, waits)
	}
}

// A stop between the run's setup and its launch: nothing is started, the
// attempt mark is gone, the slot is free, and the outcome says stopped.
func TestRunStoppedBeforeLaunch(t *testing.T) {
	f := newRunFixture(t)
	orig := beforeLaunch
	t.Cleanup(func() { beforeLaunch = orig })
	beforeLaunch = func(ss *serviceSlots) { ss.runCancel() }
	started := 0
	startProgram = func(runstart.Spec) (*runstart.Run, error) { started++; return nil, errors.New("not to be called") }
	o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
	if started != 0 || !o.Stopped || o.Started || o.Slot == 0 {
		t.Errorf("a stop before the launch: started %d times, %+v", started, o)
	}
	if f.attemptMarked(t, o.Slot) {
		t.Error("the attempt mark is left after a stop before the launch")
	}
	if got := joined(f.ss); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("the slots after a stop before the launch: %q", got)
	}
}

// A slot whose sealed password cannot be opened at a run (here its entry
// altered after the start) is out of use, its mark gone; the other slot
// runs.
func TestRunOpenFails(t *testing.T) {
	f := newRunFixture(t)
	path := filepath.Join(f.dir, "runners", "passwords")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Generation string   `json:"generation"`
		Slots      [][]byte `json:"slots"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Slots[0][len(rec.Slots[0])-1] ^= 1 // the blob's signature: its form is kept, DPAPI refuses it
	b, _ = json.Marshal(rec)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	started := 0
	startProgram = func(s runstart.Spec) (*runstart.Run, error) {
		started++
		clear(s.Password)
		s.AfterLogon(0, nil)
		return nil, &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a test refusal")}
	}
	o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
	if o.Slot != 1 || started != 0 || o.Err == nil {
		t.Errorf("a run on an altered entry: %+v, started %d times", o, started)
	}
	if f.attemptMarked(t, 1) {
		t.Error("the attempt mark is left after the password could not be opened")
	}
	if got := joined(f.ss); !strings.HasPrefix(got, "Run slot 1: out of use: ") || !strings.Contains(got, "runner password") {
		t.Errorf("status after an altered entry: %q", got)
	}
	if o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second); o.Slot != 2 || started != 1 {
		t.Errorf("the next run: slot %d, started %d times", o.Slot, started)
	}
}

// How a run's wait ended reaches its outcome, each part apart.
func TestOutcomeApply(t *testing.T) {
	for _, w := range []waitResult{{exited: true, exit: 3}, {timedOut: true}, {stopped: true}, {err: os.ErrInvalid}} {
		var o runOutcome
		o.apply(w)
		if o.Exited != w.exited || o.Exit != w.exit || o.TimedOut != w.timedOut || o.Stopped != w.stopped || o.WaitErr != w.err {
			t.Errorf("apply(%+v): %+v", w, o)
		}
	}
}

// A refused start's folder result at the caller: a refusal that made no
// read says so (LinkRead false: not known clean), one read and clean
// says read with no link, and a pending refusal's read, finished by
// Done's cleanup, gives its link and tag.
func TestRunFolderRead(t *testing.T) {
	for _, c := range []struct {
		name string
		e    *runstart.Error
		read bool
		link bool
		tag  uint32
	}{
		{"not read", &runstart.Error{Step: runstart.StepLauncherResume, Started: true}, false, false, 0},
		{"read and clean", &runstart.Error{Step: runstart.StepLauncherResume, Started: true, LinkRead: true}, true, false, 0},
		{"pending, read", &runstart.Error{Step: runstart.StepLauncherResume, Started: true, Pending: true, LinkRead: true, BecameLink: true, Tag: 0xa0000003}, true, true, 0xa0000003},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRunFixture(t)
			startProgram = func(s runstart.Spec) (*runstart.Run, error) {
				clear(s.Password)
				s.AfterLogon(0, nil)
				c.e.Err = errors.New("a test refusal after the resume")
				return nil, c.e
			}
			o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
			if !o.Started || o.LinkRead != c.read || o.BecameLink != c.link || o.Tag != c.tag {
				t.Errorf("the outcome: started %v, read %v, link %v, tag %#x; want read %v, link %v, tag %#x",
					o.Started, o.LinkRead, o.BecameLink, o.Tag, c.read, c.link, c.tag)
			}
		})
	}
}

// A slot whose attempt mark is left is not run, with the same words as
// at the start, once in the outcome's error, and is out of use.
func TestRunAttemptLeft(t *testing.T) {
	f := newRunFixture(t)
	if err := f.ss.pws.Begin(f.ss.gen, 1); err != nil {
		t.Fatal(err)
	}
	startProgram = func(runstart.Spec) (*runstart.Run, error) { return nil, errors.New("not to be called") }
	o := f.ss.startRun(context.Background(), f.h, f.prog, nil, time.Second)
	if o.Slot != 1 || o.Err == nil || o.Err.Error() != errAttemptLeft.Error() || strings.Count(o.Err.Error(), "no known answer") != 1 {
		t.Errorf("a run on a slot with its mark left: %+v", o)
	}
	if got := joined(f.ss); !strings.Contains(got, "Run slot 1: out of use: "+errAttemptLeft.Error()+".") {
		t.Errorf("status: %q", got)
	}
}

// A run refused because a run account is not denied scheduled tasks
// holds runs: the other slot goes out of use, every later run is refused
// before it takes a slot, and a restart keeps the hold, with no logon
// tried, until it is cleared.
func TestTaskHoldKept(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	if logon.tries[1] != 1 || logon.tries[2] != 1 {
		t.Fatalf("logons: %v", logon.tries)
	}
	cause := fmt.Errorf("%w: C:\\Windows\\Tasks has no deny entry for it", taskdeny.ErrMissing)
	why := ss.holdTasks(cause, 1)
	if why == nil || !strings.HasPrefix(why.Error(), "runs are held: a run was refused because a run account is not denied scheduled tasks (C:\\Windows\\Tasks has no deny entry for it)") {
		t.Errorf("why: %v", why)
	}
	if got := joined(ss); !strings.Contains(got, "Run slot 2: out of use: runs are held:") {
		t.Errorf("slots after the hold: %q", got)
	}
	if _, o, ok := ss.prepareRun(context.Background(), nil, `C:\Windows\System32\cmd.exe`, nil); ok || o.Err == nil || !strings.HasPrefix(o.Err.Error(), "runs are held:") {
		t.Errorf("a run while held: ok %v, %v", ok, o.Err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	if logon.tries[1] != 1 || logon.tries[2] != 1 {
		t.Errorf("a restart while held tried a logon: %v", logon.tries)
	}
	if got := joined(ss); !strings.Contains(got, "Run slot 1: out of use: runs are held:") || !strings.Contains(got, "Run slot 2: out of use: runs are held:") {
		t.Errorf("slots after a restart: %q", got)
	}
	if err := ss.pws.ClearTaskHold(); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, testLog)
	defer ss.Close()
	if logon.tries[1] != 2 || logon.tries[2] != 2 || strings.Contains(joined(ss), "held") {
		t.Errorf("after the hold was cleared: logons %v, slots %q", logon.tries, joined(ss))
	}
	logon.cleared(t)
}

// clearTaskHold ends a kept hold only when the service's own check of
// both run accounts' entries passes; with no hold it changes nothing.
func TestClearTaskHoldChecks(t *testing.T) {
	useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	ss := openSlots("test", dir, svc, testLog)
	defer ss.Close()
	sids := map[int]*windows.SID{}
	for slot, s := range map[int]string{1: "S-1-5-21-1-2-3-2001", 2: "S-1-5-21-1-2-3-2002"} {
		sids[slot], _ = windows.StringToSid(s)
	}
	saveSID, saveCheck := localSID, taskDenyCheck
	t.Cleanup(func() { localSID, taskDenyCheck = saveSID, saveCheck })
	localSID = func(n string, slot int) (*windows.SID, bool, error) {
		if n != "test" {
			t.Errorf("looked up pairing %q", n)
		}
		return sids[slot], true, nil
	}
	var checked []string
	missing := map[string]bool{}
	taskDenyCheck = func(sid *windows.SID) error {
		checked = append(checked, sid.String())
		if missing[sid.String()] {
			return fmt.Errorf("%w: C:\\Windows\\Tasks has no deny entry for it", taskdeny.ErrMissing)
		}
		return nil
	}
	// With no hold kept, both slots are still checked, and a missing
	// entry is refused.
	missing["S-1-5-21-1-2-3-2001"] = true
	if was, err := ss.clearTaskHold(); was || err == nil || !strings.Contains(err.Error(), "slot 1's run account is not denied") {
		t.Errorf("no hold, an entry missing: %v, %v", was, err)
	}
	delete(missing, "S-1-5-21-1-2-3-2001")
	checked = nil
	if was, err := ss.clearTaskHold(); was || err != nil || len(checked) != 2 {
		t.Errorf("no hold: %v, %v, checked %v", was, err, checked)
	}
	if err := ss.pws.HoldTasks("runs are held: x"); err != nil {
		t.Fatal(err)
	}
	missing["S-1-5-21-1-2-3-2002"] = true
	if was, err := ss.clearTaskHold(); !was || err == nil || !strings.Contains(err.Error(), "slot 2's run account is not denied scheduled tasks (C:\\Windows\\Tasks has no deny entry for it)") {
		t.Errorf("an entry missing: %v, %v", was, err)
	}
	if _, held := ss.pws.TaskHold(); !held {
		t.Error("the hold was ended with an entry missing")
	}
	delete(missing, "S-1-5-21-1-2-3-2002")
	if was, err := ss.clearTaskHold(); !was || err != nil {
		t.Errorf("entries there: %v, %v", was, err)
	}
	if _, held := ss.pws.TaskHold(); held {
		t.Error("the hold is still kept")
	}
}

// An upgrade's hold, in the program folder, holds runs at the start
// (no logon tried) and at each run, across restarts, until it is
// removed; one whose presence can't be read holds too.
func TestUpgradeHold(t *testing.T) {
	logon := useFakeLogon(t, map[int]string{1: "Aa1!-one", 2: "Bb2@-two"})
	dir, svc := testStateDir(t)
	logon.dir = dir
	ss := openSlots("test", dir, svc, testLog)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	progDir := t.TempDir()
	savedPD := serviceProgramDir
	t.Cleanup(func() { serviceProgramDir = savedPD })
	serviceProgramDir = func() (string, error) { return progDir, nil }
	hold := filepath.Join(progDir, channel.UpgradeHoldName)
	if err := os.WriteFile(hold, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		ss = openSlots("test", dir, svc, testLog)
		if logon.tries[1] != 0 || logon.tries[2] != 0 {
			t.Errorf("start %d tried a logon while held: %v", i, logon.tries)
		}
		if got := joined(ss); !strings.Contains(got, "Run slot 1: out of use: runs are held: an upgrade or repair of this pairing is under way") {
			t.Errorf("start %d: %q", i, got)
		}
		ss.Close()
	}
	// Made while the service runs: the next run is refused.
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	ss = openSlots("test", dir, svc, testLog)
	defer ss.Close()
	if logon.tries[1] != 1 || logon.tries[2] != 1 {
		t.Errorf("after the hold: logons %v", logon.tries)
	}
	if err := os.WriteFile(hold, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, o, ok := ss.prepareRun(context.Background(), nil, `C:\Windows\System32\cmd.exe`, nil); ok || o.Err == nil || !strings.Contains(o.Err.Error(), "install --repair --name test") {
		t.Errorf("a run while held: ok %v, %v", ok, o.Err)
	}
	serviceProgramDir = func() (string, error) { return "", errors.New("no program path") }
	if why, held := upgradeHeld("test"); !held || !strings.Contains(why, "could not be read: no program path") {
		t.Errorf("an unreadable hold: %v %q", held, why)
	}
	serviceProgramDir = func() (string, error) { return progDir, nil }
	logon.cleared(t)
}
