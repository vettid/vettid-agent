//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/channel"
	"github.com/vettid/vettid-agent/internal/runslots"
)

// fakeLogon answers checkLogon for the test: refuse[slot] says the runner
// refuses, and tries counts each slot's attempts.
type fakeLogon struct {
	refuse map[int]bool
	tries  map[int]int
}

func useFakeLogon(t *testing.T) *fakeLogon {
	t.Helper()
	f := &fakeLogon{refuse: map[int]bool{}, tries: map[int]int{}}
	orig := checkLogon
	checkLogon = func(_ string, slot int, pw []byte) error {
		f.tries[slot]++
		if len(pw) == 0 {
			return errors.New("no password reached the logon")
		}
		if f.refuse[slot] {
			return errors.New("the runner account vtdr-test refused its stored password: The user name or password is incorrect.")
		}
		return nil
	}
	t.Cleanup(func() { checkLogon = orig })
	return f
}

func testStateDir(t *testing.T) (string, string) {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return t.TempDir(), u.User.Sid.String()
}

// The service's slots at its start: none without both passwords (and
// status says why); with both, each tried once and both slots free; a
// refused password marks its slot unusable, is never tried again at the
// next start, and is tried again once a new one is stored. The host
// carries the slots, the runners op and the status lines.
func TestOpenSlots(t *testing.T) {
	logon := useFakeLogon(t)
	dir, svc := testStateDir(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	ss := openSlots("test", dir, svc, log)
	if ss.slots != nil || !strings.Contains(strings.Join(ss.lines(), "\n"), "no runner passwords are stored yet") {
		t.Fatalf("no passwords: slots %v, lines %q", ss.slots != nil, ss.lines())
	}
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one")}); err == nil {
		t.Error("setRunners with one password: no error")
	}
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	h := hostWithSlots(filepath.Join(dir, "state"), channel.ServiceConfig{}, log, ss)
	if h.Slots != nil || h.SetRunners == nil || h.SlotLines == nil {
		t.Errorf("the host without slots: slots %v, runners op %v, status lines %v", h.Slots != nil, h.SetRunners != nil, h.SlotLines != nil)
	}
	ss.Close()

	ss = openSlots("test", dir, svc, log)
	if ss.slots == nil {
		t.Fatalf("both passwords stored: no slots (%s)", ss.why)
	}
	if got := strings.Join(ss.lines(), "\n"); got != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("status lines: %q", got)
	}
	if logon.tries[1] != 1 || logon.tries[2] != 1 {
		t.Errorf("logon tries: %v, want one each", logon.tries)
	}
	h = hostWithSlots(filepath.Join(dir, "state"), channel.ServiceConfig{}, log, ss)
	if sl, ok := h.Slots.(slotsLive); !ok || sl.s != ss.slots {
		t.Errorf("the host's slots: %#v, want the service's", h.Slots)
	}
	ss.Close()

	logon.refuse[2] = true
	ss = openSlots("test", dir, svc, log)
	got := strings.Join(ss.lines(), "\n")
	if !strings.Contains(got, "Run slot 1: free.") || !strings.Contains(got, "Run slot 2: out of use:") || !strings.Contains(got, "refused its stored password") ||
		!strings.Contains(got, "incorrect; an administrator stores a new one.") {
		t.Errorf("slot 2 refused: %q", got)
	}
	if logon.tries[2] != 2 {
		t.Errorf("slot 2's tries: %d, want 2", logon.tries[2])
	}
	if _, err := ss.slots.Take(false); err != nil {
		t.Errorf("Take with slot 1 free: %v", err)
	}
	ss.Close()

	ss = openSlots("test", dir, svc, log)
	if logon.tries[2] != 2 || !strings.Contains(strings.Join(ss.lines(), "\n"), "refused its stored password") {
		t.Errorf("the next start: slot 2 tried %d times (want no new try), lines %q", logon.tries[2], ss.lines())
	}
	logon.refuse[2] = false
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Cc3#-three")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, log)
	defer ss.Close()
	if logon.tries[2] != 3 || strings.Join(ss.lines(), "\n") != "Run slot 1: free.\nRun slot 2: free." {
		t.Errorf("a new password: slot 2 tried %d times, lines %q", logon.tries[2], ss.lines())
	}
}

// The tick retries what keeps an out-of-use slot out of use, and ends
// with its context.
func TestTidyWhileOutOfUse(t *testing.T) {
	useFakeLogon(t)
	dir, svc := testStateDir(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ss := openSlots("test", dir, svc, log)
	if err := ss.setRunners([][]byte{[]byte("Aa1!-one"), []byte("Bb2@-two")}); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, log)
	// A record left by a crash, read at the next start, keeps slot 1 out
	// of use until it is gone.
	if err := ss.slots.Records().Creating(1); err != nil {
		t.Fatal(err)
	}
	ss.Close()
	ss = openSlots("test", dir, svc, log)
	defer ss.Close()
	if st := ss.slots.Status()[0]; st.State != runslots.OutOfUse {
		t.Fatalf("slot 1 with a record: %v", st.State)
	}
	if err := ss.slots.Records().Clear(1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ss.tidyWhileOutOfUse(ctx, 20*time.Millisecond); close(done) }()
	for end := time.Now().Add(5 * time.Second); ss.slots.Status()[0].State != runslots.Free; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the tick did not free slot 1")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tick did not end with its context")
	}
}
