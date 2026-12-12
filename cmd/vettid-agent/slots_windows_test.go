//go:build windows

package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runner"
	"github.com/vettid/vettid-agent/internal/runslots"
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
	return t.TempDir(), u.User.Sid.String()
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
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	h := hostWithSlots(filepath.Join(dir, "state"), channel.ServiceConfig{}, testLog, ss)
	if sl, ok := h.Slots.(slotsLive); !ok || sl.s != ss.slots || h.SetRunners == nil || h.SlotLines == nil {
		t.Errorf("the host: slots %#v, runners op %v, status lines %v", h.Slots, h.SetRunners != nil, h.SlotLines != nil)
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
	if !strings.Contains(got, "Run slot 2: out of use: the runner account vtdr-test-2 is locked out, and its logon attempt mark could not be cleared, so it is not tried again; an administrator stores a new pair.") ||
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
