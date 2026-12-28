//go:build windows && runtest

package runslots

// The run slots' tests that use the run packages' test seams
// (runstart.PendingError, runfolders.SetKeyBeforeDelete), built only
// with the runtest tag; CI's run slots step runs them by name.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runfolders"
	"github.com/vettid/vettid-agent/internal/runstart"
)

// A refused start whose cleanup is pending (a *runstart.Error with
// Pending, as Start returns it, here wrapped): key/ goes at once, the
// other folders wait, the slot is out of use until its Finish succeeds.
func TestDonePendingRefusal(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Folders.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.Folders.KeyPath(), []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := false
	refusal := runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		if ok {
			return nil
		}
		return errors.New("the job is not confirmed ended")
	})
	res, err := l.Done(nil, fmt.Errorf("starting: %w", refusal))
	if err == nil {
		t.Fatal("Done with a pending cleanup freed the slot")
	}
	// Done's copy of Pending, read under the lock.
	if !res.RefusalPending {
		t.Error("Done did not say the cleanup is pending")
	}
	wantState(t, s, 1, OutOfUse)
	slot := filepath.Join(c.RunsDir, "1")
	if _, err := os.Lstat(filepath.Join(slot, runfolders.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("key is still there: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(slot, runfolders.Work)); err != nil {
		t.Errorf("work was removed while the cleanup is pending: %v", err)
	}
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	ok = true
	s.Tidy()
	wantState(t, s, 1, Free)
	if n := entries(t, slot); len(n) != 0 {
		t.Errorf("slot 1 holds %v after Tidy", n)
	}
}

// What a refused start's cleanup found about its held folder, once Tidy
// finishes it, is in Status (a copy) until the next Take.
func TestDoneRefusalLateLink(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	ok := false
	var refusal *runstart.Error
	refusal = runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		if !ok {
			return errors.New("the job is not confirmed ended")
		}
		refusal.LinkRead, refusal.BecameLink, refusal.Tag = true, true, windows.IO_REPARSE_TAG_MOUNT_POINT
		return nil
	})
	if _, err := l.Done(nil, refusal); err == nil {
		t.Fatal("Done with a pending cleanup freed the slot")
	}
	if st := wantState(t, s, 1, OutOfUse); st.LateRefusal != nil {
		t.Errorf("a late result before the cleanup: %+v", st.LateRefusal)
	}
	ok = true
	st := s.Tidy()[0]
	if st.State != Free {
		t.Fatalf("after Tidy: %v (%s)", st.State, st.Reason)
	}
	if r := st.LateRefusal; r == nil || !r.LinkRead || !r.BecameLink || r.Tag != windows.IO_REPARSE_TAG_MOUNT_POINT || r.LinkErr != nil {
		t.Fatalf("the late result: %+v", r)
	}
	st.LateRefusal.Tag = 0
	if got := s.Status()[0].LateRefusal; got == nil || got.Tag != windows.IO_REPARSE_TAG_MOUNT_POINT {
		t.Errorf("Status gave the slot's own late result: %+v", got)
	}
	if _, err := s.Take(false); err != nil {
		t.Fatal(err)
	}
	if got := s.Status()[0].LateRefusal; got != nil {
		t.Errorf("a late result after the next Take: %+v", got)
	}
}

// Done gives a refused start's count of processes and whether its job's
// end is confirmed as its cleanup found them, copied under the slots'
// lock: finished within Done, or left pending and finished by a later
// Tidy.
func TestDoneRefusalProcesses(t *testing.T) {
	for _, finishInDone := range []bool{true, false} {
		c := config(t)
		s := open(t, c)
		l, err := s.Take(false)
		if err != nil {
			t.Fatal(err)
		}
		ok := finishInDone
		var refusal *runstart.Error
		refusal = runstart.PendingError(runstart.StepSecretWrite, errors.New("a refusal"), func() error {
			if !ok {
				refusal.Processes = 2
				return errors.New("the job is not confirmed ended")
			}
			refusal.Processes, refusal.JobEnded = 2, true
			return nil
		})
		refusal.Processes = 3
		res, err := l.Done(nil, refusal)
		want := runstart.EndResult{Processes: 2, JobEnded: finishInDone}
		if res.Processes != want.Processes || res.JobEnded != want.JobEnded || (err == nil) != finishInDone {
			t.Fatalf("finished in Done %v: Done gave %d processes, confirmed %v, %v", finishInDone, res.Processes, res.JobEnded, err)
		}
		if res.RefusalPending == finishInDone {
			t.Fatalf("finished in Done %v: Done said pending %v", finishInDone, res.RefusalPending)
		}
		if !finishInDone {
			ok = true
			if st := s.Tidy()[0]; st.State != Free || st.LateRefusal == nil || !st.LateRefusal.JobEnded || st.LateRefusal.Processes != 2 {
				t.Fatalf("after Tidy: %v %+v", st.State, st.LateRefusal)
			}
		}
	}
}

// A key/ replaced before its DELETE open (ErrKeyChanged) marks the slot,
// through a restart, until Repaired.
func TestKeyChangedMarksSlot(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(true)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Folders.GrantRun(testLogon); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(c.RunsDir, "1", runfolders.Key)
	wantThere(t, key, true)
	aside := filepath.Join(t.TempDir(), "moved")
	runfolders.SetKeyBeforeDelete(func() {
		if err := os.Rename(key, aside); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(key, 0o700); err != nil {
			t.Error(err)
		}
	})
	defer runfolders.SetKeyBeforeDelete(nil)
	// The mark is written while the replacement is still there.
	kept := 0
	keyMarkKept = func() {
		kept++
		wantThere(t, key, true)
	}
	defer func() { keyMarkKept = nil }()
	if _, err := l.Done(nil, nil); !errors.Is(err, runfolders.ErrKeyChanged) {
		t.Fatalf("Done: %v, want ErrKeyChanged", err)
	}
	runfolders.SetKeyBeforeDelete(nil)
	keyMarkKept = nil
	if kept != 1 {
		t.Errorf("the mark was written %d times, want once", kept)
	}
	st := wantState(t, s, 1, OutOfUse)
	if !strings.Contains(st.Reason, "repaired") {
		t.Errorf("the reason: %s", st.Reason)
	}
	wantThere(t, key, false)
	wantThere(t, markFile(c, 1), true)
	s.Close()
	s = open(t, c)
	wantState(t, s, 1, OutOfUse)
	if err := s.Repaired(1); err != nil {
		t.Fatal(err)
	}
	wantState(t, s, 1, Free)
}

// While a refused start's cleanup keeps failing, Status shows what its
// held-folder read has found so far (a copy), and whether it has been
// made at all (LinkRead); once Tidy finishes the cleanup, that moves to
// LateRefusal.
func TestDoneRefusalPendingLink(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	var refusal *runstart.Error
	refusal = runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		calls++
		switch calls {
		case 1: // Done's: the job is not confirmed ended, so the folder is not read yet
			return errors.New("the job is not confirmed ended")
		case 2: // the first Tidy's: the folder is read, another step still fails
			refusal.LinkRead, refusal.BecameLink, refusal.Tag = true, true, windows.IO_REPARSE_TAG_MOUNT_POINT
			return errors.New("the station entry is not removed")
		}
		return nil
	})
	if _, err := l.Done(nil, refusal); err == nil {
		t.Fatal("Done with a pending cleanup freed the slot")
	}
	st := wantState(t, s, 1, OutOfUse)
	if r := st.PendingRefusal; r == nil || r.LinkRead || r.BecameLink {
		t.Fatalf("the pending result before the read: %+v", r)
	}
	st = s.Tidy()[0]
	if r := st.PendingRefusal; st.State != OutOfUse || r == nil || !r.LinkRead || !r.BecameLink || r.Tag != windows.IO_REPARSE_TAG_MOUNT_POINT {
		t.Fatalf("after the read, still pending: %v, %+v", st.State, r)
	}
	if st.LateRefusal != nil {
		t.Errorf("a late result while pending: %+v", st.LateRefusal)
	}
	st.PendingRefusal.Tag = 0
	if got := s.Status()[0].PendingRefusal; got == nil || got.Tag != windows.IO_REPARSE_TAG_MOUNT_POINT {
		t.Errorf("Status gave the refusal's own fields: %+v", got)
	}
	st = s.Tidy()[0]
	if st.State != Free || st.PendingRefusal != nil {
		t.Fatalf("after the cleanup: %v, pending %+v", st.State, st.PendingRefusal)
	}
	if r := st.LateRefusal; r == nil || !r.LinkRead || !r.BecameLink {
		t.Errorf("the late result: %+v", r)
	}
}

// A pending refusal's cleanup that a Tidy is finishing without the lock
// (and writing the link fields meanwhile): Status, read then, returns at
// once with the pending link result copied when the last Finish returned,
// not the fields being written; Unusable returns at once and the Tidy
// applies it; once the cleanup finishes, the late link result is the
// cleanup's and the slot is out of use for Unusable's reason.
func TestStatusDuringFinish(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	calls := 0
	var refusal *runstart.Error
	refusal = runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		calls++
		if calls == 1 {
			return errors.New("the job is not confirmed ended")
		}
		// The cleanup writes the link fields while it runs, without the
		// slots' lock: Status must not read them meanwhile.
		refusal.BecameLink, refusal.Tag, refusal.LinkRead = true, 99, true
		close(entered)
		<-release
		return nil
	})
	if _, err := l.Done(nil, fmt.Errorf("starting: %w", refusal)); err == nil {
		t.Fatal("Done with a pending cleanup freed the slot")
	}
	done := make(chan struct{})
	go func() { s.Tidy(); close(done) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the Tidy did not start the cleanup")
	}
	got := make(chan []Status, 1)
	go func() { got <- s.Status() }()
	select {
	case st := <-got:
		if st[0].State != OutOfUse || st[0].PendingRefusal == nil || st[0].PendingRefusal.Tag != 0 || st[0].PendingRefusal.BecameLink {
			t.Errorf("Status during the cleanup: %+v, want the copy taken before it (no link, tag 0)", st[0].PendingRefusal)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Status waited on the Tidy's cleanup")
	}
	// Unusable during the cleanup: it returns at once, and the Tidy
	// applies it.
	unusable := make(chan error, 1)
	go func() { unusable <- s.Unusable(1, errors.New("its runner refused the password")) }()
	select {
	case err := <-unusable:
		if err != nil {
			t.Errorf("Unusable during the cleanup: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Unusable waited on the Tidy's cleanup")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the Tidy did not end")
	}
	st := wantState(t, s, 1, OutOfUse)
	if st.Reason != "its runner refused the password" || st.PendingRefusal != nil || st.LateRefusal == nil || st.LateRefusal.Tag != 99 {
		t.Errorf("after the cleanup: reason %q, pending %+v, late %+v", st.Reason, st.PendingRefusal, st.LateRefusal)
	}
}

// Done of a refused start gives the held folder's read through its
// result: one already known while other cleanup is still pending, one
// that Done's own tidy finishes, and one a refusal with nothing pending
// read in Start; a refusal that has not read it says nothing.
func TestDoneGivesTheRefusalsLink(t *testing.T) {
	c := config(t)
	s := open(t, c)
	done := func(e *runstart.Error) runstart.EndResult {
		t.Helper()
		l, err := s.Take(false)
		if err != nil {
			t.Fatal(err)
		}
		res, _ := l.Done(nil, fmt.Errorf("starting: %w", e))
		return res
	}

	known := runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		return errors.New("the job is not confirmed ended")
	})
	known.BecameLink, known.Tag, known.LinkRead = true, 5, true
	if res := done(known); !res.LinkRead || !res.BecameLink || res.Tag != 5 {
		t.Errorf("a known read with cleanup pending: %+v", res)
	}

	var byDone *runstart.Error
	byDone = runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		byDone.BecameLink, byDone.Tag, byDone.LinkErr, byDone.LinkRead = false, 7, errors.New("a read error"), true
		return nil
	})
	if res := done(byDone); !res.LinkRead || res.Tag != 7 || res.LinkErr == nil {
		t.Errorf("a read Done finished: %+v", res)
	}

	plain := &runstart.Error{Step: runstart.StepLauncherResume, BecameLink: true, Tag: 9, LinkRead: true, Err: errors.New("a refusal")}
	if res := done(plain); !res.LinkRead || res.Tag != 9 {
		t.Errorf("a read made in Start: %+v", res)
	}
	unread := &runstart.Error{Step: runstart.StepLauncherResume, Err: errors.New("a refusal")}
	if res := done(unread); res.LinkRead || res.BecameLink {
		t.Errorf("no read made: %+v", res)
	}
}

// No Take finds a slot free while DoneUnusable retires it: a Take made
// while the retirement waits on a pending cleanup gets the other slot,
// once the retirement is done, never this one.
func TestDoneUnusableHoldsTheSlot(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	why := errors.New("its runner refused the password")
	// The cleanup runs under the slots' lock, inside DoneUnusable: the
	// slot already carries its reason by then, so no step of the
	// retirement finds it usable.
	reasonFirst := false
	refusal := runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		reasonFirst = s.slots[0].unusable == why && s.slots[0].state != Free
		close(entered)
		<-release
		return nil
	})
	retired := make(chan struct{})
	go func() {
		_, _ = l.DoneUnusable(nil, fmt.Errorf("starting: %w", refusal), why)
		close(retired)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the retirement did not reach its cleanup")
	}
	took := make(chan int, 1)
	go func() {
		l2, err := s.Take(false)
		if err != nil {
			took <- 0
			return
		}
		took <- l2.Slot()
	}()
	select {
	case n := <-took:
		t.Fatalf("a Take returned slot %d during the retirement", n)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-retired
	select {
	case n := <-took:
		if n != 2 {
			t.Errorf("the Take after the retirement got slot %d, want 2", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the Take did not return after the retirement")
	}
	if st := wantState(t, s, 1, OutOfUse); st.Reason != why.Error() {
		t.Errorf("slot 1 after the retirement: %q", st.Reason)
	}
	if !reasonFirst {
		t.Error("the retiring slot did not carry its unusable reason during the cleanup")
	}
}

// EndOne finishes a refused start's pending cleanup before the lease
// goes on; a cleanup that doesn't finish ends the lease as Done would,
// and Tidy frees the slot once it does.
func TestEndOneRefusal(t *testing.T) {
	c := config(t)
	s := open(t, c)
	l, err := s.Take(false)
	if err != nil {
		t.Fatal(err)
	}
	tries := 0
	ok := true
	refusal := runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		tries++
		if ok {
			return nil
		}
		return errors.New("the job is not confirmed ended")
	})
	if _, err := l.EndOne(nil, fmt.Errorf("starting: %w", refusal), nil); err != nil || tries != 1 {
		t.Fatalf("EndOne: %v, %d tries", err, tries)
	}
	wantState(t, s, 1, InUse)

	ok = false
	refusal = runstart.PendingError(runstart.StepLauncherResume, errors.New("a refusal"), func() error {
		if ok {
			return nil
		}
		return errors.New("the job is not confirmed ended")
	})
	if _, err := l.EndOne(nil, refusal, nil); !errors.Is(err, ErrEndNotConfirmed) {
		t.Fatalf("EndOne: %v", err)
	}
	wantState(t, s, 1, OutOfUse)
	s.Tidy()
	wantState(t, s, 1, OutOfUse)
	ok = true
	s.Tidy()
	wantState(t, s, 1, Free)
}
