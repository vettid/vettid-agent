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
// deadline, OnUnanswered told once with when the request was sent, and
// a late answer still collected.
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
	}, func(o *Options) { o.OnUnanswered = u.note; o.Unanswered = 0; o.Attempt = 150 * time.Millisecond })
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

// Billie's first case: approval.waiting arrives just before the deadline
// (19 s of 20 s, here 300 of 400 ms) and then nothing more: the request
// stays pending and waiting, in the first answer and in Status after
// the deadline, and the session is never made suspect. The fake's
// LastContact is left at zero, so only the approval guard holds it.
func TestApprovalWaitingBeforeDeadline(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) {
		o.Wait, o.Unanswered, o.Attempt, o.Grace = 400*time.Millisecond, 0, 5*time.Second, 5*time.Second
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
	time.Sleep(500 * time.Millisecond) // past Unanswered
	out, err = e.c.Status(context.Background(), out.RequestID)
	if err != nil || !out.Pending || !out.Waiting || out.Text != TextWaiting {
		t.Fatalf("Status: %+v, %v", out, err)
	}
	if n := u.count(); n != 0 {
		t.Errorf("OnUnanswered told %d times while the phone shows the approval", n)
	}
}

// Billie's second case: a held vault answers (owner_check_required).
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

// Nothing is told once the Client is closed.
func TestUnansweredAfterClose(t *testing.T) {
	e, u := silentEnv(t, func(o *Options) { o.Unanswered = 300 * time.Millisecond })
	_, err := e.c.Catalog(context.Background())
	inFlight(t, "Catalog", err)
	e.c.Close()
	time.Sleep(450 * time.Millisecond)
	if n := u.count(); n != 0 {
		t.Errorf("told %d times after Close", n)
	}
}

// The deadline defaults to the tool's wait.
func TestUnansweredDefaultsToWait(t *testing.T) {
	c := New(&fakeConn{}, &fakeAccess{}, Options{Wait: 7 * time.Second})
	defer c.Close()
	if c.o.Unanswered != 7*time.Second {
		t.Fatalf("Unanswered %v", c.o.Unanswered)
	}
	d := New(&fakeConn{}, &fakeAccess{}, Options{})
	defer d.Close()
	if d.o.Unanswered != DefaultWait || DefaultWait != 20*time.Second {
		t.Fatalf("Unanswered %v, Wait %v", d.o.Unanswered, DefaultWait)
	}
}
