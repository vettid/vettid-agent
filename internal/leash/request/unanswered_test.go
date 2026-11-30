package request

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// told records OnUnanswered's calls.
type told struct {
	mu   sync.Mutex
	sent []time.Time
}

func (u *told) note(sent time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.sent = append(u.sent, sent)
}

func (u *told) first() time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.sent[0]
}

// sentOnce waits (off the test goroutine, so without t) until e's
// connection has sent a request, and returns its inner id ("" after 5 s).
func sentOnce(e *env) string {
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if c := e.conn.copies(); len(c) > 0 {
			return c[0].id
		}
	}
	return ""
}

func (u *told) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.sent)
}

// silentEnv is newEnv with a vault that has sent nothing (LastContact
// zero) and never answers, and OnUnanswered recorded.
func silentEnv(t *testing.T, mod func(*Options)) (*env, *told) {
	t.Helper()
	u := &told{}
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, nil }, func(o *Options) {
		o.OnUnanswered = u.note
		if mod != nil {
			mod(o)
		}
	})
	e.conn.mu.Lock()
	e.conn.alive = false
	e.conn.mu.Unlock()
	return e, u
}

func inFlight(t *testing.T, what string, err error) string {
	t.Helper()
	var re *Error
	if !errors.As(err, &re) || re.Code != "vault_unreachable" || re.RequestID == "" || re.Text != ErrUnreachable.Text {
		t.Fatalf("%s: %#v, want vault_unreachable in flight", what, err)
	}
	return re.RequestID
}

// A vault that sends nothing at all: vault_unreachable in flight at the
// deadline, OnUnanswered told once with when the tool call began, and a
// late answer still collected.
func TestSilentVault(t *testing.T) {
	var mu sync.Mutex
	answer := false
	u := &told{}
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		if answer {
			return ok(`{"items":[]}`), nil
		}
		return nil, nil
	}, func(o *Options) { o.OnUnanswered = u.note; o.Attempt = 150 * time.Millisecond })
	e.conn.mu.Lock()
	e.conn.alive = false
	e.conn.mu.Unlock()
	before := time.Now()
	_, err := e.c.Catalog(context.Background())
	id := inFlight(t, "Catalog", err)
	eventually(t, "OnUnanswered", func() bool { return u.count() == 1 })
	if s := u.first(); s.Before(before) || s.After(time.Now()) {
		t.Errorf("told sent %v", s)
	}
	inFlight(t, "Status", func() error { _, err := e.c.Status(context.Background(), id); return err }())
	mu.Lock()
	answer = true
	mu.Unlock()
	var out *Outcome
	eventually(t, "the late answer", func() bool {
		out, err = e.c.Status(context.Background(), id)
		return err == nil && !out.Pending
	})
	if out.Result == nil || out.Result.Catalog == nil {
		t.Fatalf("late answer: %+v", out)
	}
	time.Sleep(300 * time.Millisecond)
	if n := u.count(); n != 1 {
		t.Errorf("told %d times", n)
	}
}

// approval.waiting arrives shortly before the deadline (here 300 ms of a
// 1 s wait) and then nothing more: the request
// stays pending and waiting, in the first answer and in Status after
// the deadline, and the session is never made suspect. The fake's
// LastContact is left at zero, so only the approval guard holds it.
func TestApprovalWaitingBeforeDeadline(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) {
		o.Wait, o.Attempt, o.Grace = time.Second, 5*time.Second, 5*time.Second
	})
	go func() {
		id := sentOnce(e)
		time.Sleep(300 * time.Millisecond)
		waiting(e, id, time.Now().Add(time.Minute))
	}()
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending || !out.Waiting {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	time.Sleep(300 * time.Millisecond) // past the deadline
	out, err = e.c.Status(context.Background(), out.RequestID)
	if err != nil || !out.Pending || !out.Waiting || out.Text != TextWaiting {
		t.Fatalf("Status: %+v, %v", out, err)
	}
	if n := u.count(); n != 0 {
		t.Errorf("OnUnanswered told %d times while the phone shows the approval", n)
	}
}

// A held vault answers (owner_check_required).
// It is not silent: the answer is the hold, and nothing is told.
func TestHeldVaultAnswers(t *testing.T) {
	u := &told{}
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return refused("owner_check_required"), nil },
		func(o *Options) { o.OnUnanswered = u.note })
	e.conn.mu.Lock()
	e.conn.alive = false
	e.conn.mu.Unlock()
	_, err := e.c.Catalog(context.Background())
	if !errors.Is(err, ErrOwnerCheck) {
		t.Fatalf("Catalog: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := u.count(); n != 0 {
		t.Errorf("OnUnanswered told %d times", n)
	}
}

// A vault that has sent something since the request (it is unlocked),
// but not this answer: the request is only slow. Pending, in the first
// answer and after the deadline, and nothing is told.
func TestContactSinceIsNotSilence(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) { o.Attempt = 5 * time.Second })
	go func() {
		sentOnce(e)
		e.conn.setContact(time.Now())
	}()
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending || out.Waiting || out.Text != TextInFlight {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	time.Sleep(300 * time.Millisecond)
	if out, err = e.c.Status(context.Background(), out.RequestID); err != nil || !out.Pending {
		t.Fatalf("Status: %+v, %v", out, err)
	}
	if n := u.count(); n != 0 {
		t.Errorf("OnUnanswered told %d times", n)
	}
}

// Contact from before the request counts for nothing: still silent.
func TestOldContactIsSilence(t *testing.T) {
	e, u := silentEnv(t, nil)
	e.conn.setContact(time.Now().Add(-time.Second))
	_, err := e.c.Catalog(context.Background())
	inFlight(t, "Catalog", err)
	eventually(t, "OnUnanswered", func() bool { return u.count() == 1 })
}

// The vault answers with a withheld copy shortly before the deadline,
// and the copy asked again is not answered in time: that answer was a
// sign from the vault, so the call is pending, not vault_unreachable,
// and so is Status after the deadline; nothing is told.
func TestAskedAgainNearDeadline(t *testing.T) {
	var e *env
	e, u := silentEnv(t, func(o *Options) {
		o.Wait, o.Attempt = 400*time.Millisecond, 5*time.Second
	})
	e.conn.mu.Lock()
	e.conn.answer = func(n int, _ string) (*vaultconn.Response, error) {
		if n == 1 {
			time.Sleep(300 * time.Millisecond)
			e.conn.setContact(time.Now()) // vaultconn's, as the answer arrives
			// Ahead of the next copy by more than a clock step (Windows'
			// is about 0.5 ms), so a judgement from the last send would
			// see silence.
			time.Sleep(5 * time.Millisecond)
			return ok(`{"withheld":true}`), nil
		}
		return nil, nil
	}
	e.conn.mu.Unlock()
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	if c := e.conn.copies(); len(c) != 2 {
		t.Fatalf("%d copies", len(c))
	}
	time.Sleep(200 * time.Millisecond) // past the deadline
	if out, err = e.c.Status(context.Background(), out.RequestID); err != nil || !out.Pending {
		t.Fatalf("Status: %+v, %v", out, err)
	}
	if n := u.count(); n != 0 {
		t.Errorf("OnUnanswered told %d times", n)
	}
}

// contactAccess is an access check that takes a while and hears from
// the vault (its vault.status answers), as a suspect session's does.
type contactAccess struct {
	*fakeAccess
	conn *fakeConn
}

func (a contactAccess) Ensure(context.Context) error {
	time.Sleep(300 * time.Millisecond)
	a.conn.setContact(time.Now())
	time.Sleep(5 * time.Millisecond) // more than a clock step before the send
	return nil
}

// The access check's answer, most of the wait in, is a sign from the
// vault: the request then has little time of its own, but the call is
// pending, not vault_unreachable.
func TestSlowAccessCheckIsContact(t *testing.T) {
	u := &told{}
	conn := &fakeConn{answer: func(int, string) (*vaultconn.Response, error) { return nil, nil }}
	c := New(conn, contactAccess{&fakeAccess{snap: session}, conn},
		Options{Wait: 400 * time.Millisecond, Attempt: 5 * time.Second, OnUnanswered: u.note})
	defer c.Close()
	out, err := c.Catalog(context.Background())
	if err != nil || !out.Pending {
		t.Fatalf("Catalog: %+v, %v", out, err)
	}
	if n := u.count(); n != 0 {
		t.Errorf("OnUnanswered told %d times", n)
	}
	// Without that contact the same call is vault_unreachable, and told.
	conn.setContact(time.Time{})
	d := New(conn, &fakeAccess{snap: session}, Options{Wait: 100 * time.Millisecond, Attempt: 5 * time.Second, OnUnanswered: u.note})
	defer d.Close()
	_, err = d.Catalog(context.Background())
	inFlight(t, "Catalog in silence", err)
	if n := u.count(); n != 1 {
		t.Errorf("OnUnanswered told %d times", n)
	}
}

// Contact during the call, then silence until the copies run out: the
// call is pending (the vault was heard from), but the final
// vault_unreachable, with nothing from the vault since the last copy
// was sent, tells OnUnanswered with that copy's time.
func TestSilenceAfterContactUntilCopiesRunOut(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) { o.Attempt = 150 * time.Millisecond })
	go func() {
		// Contact as soon as the first copy is out: well inside the
		// 100 ms wait, and long before the last copy is sent.
		sentOnce(e)
		e.conn.setContact(time.Now())
	}()
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	if n := u.count(); n != 0 {
		t.Fatalf("told %d times while the vault was heard from", n)
	}
	var re *Error
	eventually(t, "the final answer", func() bool {
		_, err = e.c.Status(context.Background(), out.RequestID)
		return errors.As(err, &re) && re.RequestID == ""
	})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("final: %v", err)
	}
	if n := u.count(); n != 1 {
		t.Fatalf("told %d times after the copies ran out", n)
	}
	c := e.conn.copies()
	if len(c) != 1+Retransmissions {
		t.Fatalf("%d copies", len(c))
	}
	if contact := e.conn.LastContact(); !contact.Before(u.first()) {
		t.Errorf("told %v, not after the last contact %v", u.first(), contact)
	}
}

// The copies run out but the vault was heard from after the last copy
// was sent: not silence, nothing told.
func TestCopiesRunOutAfterContact(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) { o.Attempt = 150 * time.Millisecond })
	e.conn.mu.Lock()
	e.conn.alive = true
	e.conn.mu.Unlock()
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	var re *Error
	eventually(t, "the final answer", func() bool {
		_, err = e.c.Status(context.Background(), out.RequestID)
		return errors.As(err, &re) && re.RequestID == ""
	})
	if n := u.count(); n != 0 {
		t.Errorf("told %d times", n)
	}
}

// Contact at the very moment the call began counts as contact (a tie on
// a coarse clock, such as Windows' ~0.5 ms steps, is not silence);
// contact a moment before it does not.
func TestContactAtStartIsContact(t *testing.T) {
	at := time.Now()
	conn := &fakeConn{contact: at}
	c := New(conn, &fakeAccess{}, Options{})
	defer c.Close()
	e := &entry{since: at}
	c.mu.Lock()
	tie := c.silentLocked(e)
	c.mu.Unlock()
	if tie {
		t.Error("contact equal to the call's start counted as silence")
	}
	conn.setContact(at.Add(-time.Nanosecond))
	c.mu.Lock()
	before := c.silentLocked(e)
	c.mu.Unlock()
	if !before {
		t.Error("contact before the call's start counted as contact")
	}
}

// Contact partway through the last copy's wait, then nothing: the copies
// run out, but the vault was heard from after the last one was sent, so
// the run-out tells nothing more. (The first answer, at the wait, was in
// silence and told once.)
func TestContactInLastCopysWait(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) { o.Attempt = 500 * time.Millisecond })
	lastOut := make(chan bool, 1)
	go func() {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if len(e.conn.copies()) == 1+Retransmissions {
				time.Sleep(20 * time.Millisecond) // well within the last copy's 500 ms
				e.conn.setContact(time.Now())
				lastOut <- true
				return
			}
		}
		lastOut <- false
	}()
	_, err := e.c.Get(context.Background(), itemID, nil)
	id := inFlight(t, "Get", err)
	var re *Error
	eventually(t, "the final answer", func() bool {
		_, err = e.c.Status(context.Background(), id)
		return errors.As(err, &re) && re.RequestID == ""
	})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("final: %v", err)
	}
	if !<-lastOut {
		t.Fatal("the last copy was never sent")
	}
	if n := len(e.conn.copies()); n != 1+Retransmissions {
		t.Fatalf("%d copies", n)
	}
	if n := u.count(); n != 1 {
		t.Errorf("told %d times, want once (at the wait only)", n)
	}
}

// silentSince, which both silentLocked and the run-out check use, counts
// contact at t as contact; a moment before it is silence.
func TestSilentSinceTie(t *testing.T) {
	at := time.Now()
	conn := &fakeConn{contact: at}
	c := New(conn, &fakeAccess{}, Options{})
	defer c.Close()
	if c.silentSince(at) {
		t.Error("contact equal to the send counted as silence")
	}
	conn.setContact(at.Add(-time.Nanosecond))
	if !c.silentSince(at) {
		t.Error("contact before the send counted as contact")
	}
}
