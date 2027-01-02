package request

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"

	"github.com/vettid/vettid-agent/internal/access"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

const (
	itemID = "01JB2Z6V9K3M4N5P6Q7R8S9XYZ"
	secret = "s3cr3t-Value-0123"
)

// sent is one copy of a request as the fake connection saw it.
type sent struct {
	id   string
	body string
}

// fakeConn hands each copy of a request to answer, which returns the
// response (nil: no answer, wait until the context ends) or an error.
type fakeConn struct {
	mu     sync.Mutex
	sent   []sent
	answer func(n int, id string) (*vaultconn.Response, error)
	bodies []json.RawMessage // response bodies handed out
	// contact is LastContact; alive makes it always now (a vault that
	// sends something, so no request of it is silent).
	contact time.Time
	alive   bool
	// clockStale is ClockSuspect.
	clockStale bool
}

func (f *fakeConn) ClockSuspect() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.clockStale
}

func (f *fakeConn) LastContact() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.alive {
		return time.Now()
	}
	return f.contact
}

func (f *fakeConn) setContact(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.contact = t
}

func (f *fakeConn) NewID() (string, error) { return envelope.NewULID(time.Now()) }

// errHeldWait, from a fakeConn answer, makes the copy end at its
// attempt's end with a relay's wait of an hour, marked deposited.
var errHeldWait = errors.New("held with a relay wait")

// errHeldWaitOver is errHeldWait with a relay's wait that is already over.
var errHeldWaitOver = errors.New("held with a relay wait that is over")

// errQueued, from a fakeConn answer, makes the copy wait unsent until
// its attempt ends, as one still in the connection's queue.
var errQueued = errors.New("test: queued")

func (f *fakeConn) RequestWithID(ctx context.Context, id, typ string, body json.RawMessage) (*vaultconn.Response, error) {
	if typ != "agent.request" {
		return nil, errors.New("unexpected type " + typ)
	}
	f.mu.Lock()
	f.sent = append(f.sent, sent{id: id, body: string(body)})
	n := len(f.sent)
	ans := f.answer
	f.mu.Unlock()
	r, err := ans(n, id)
	if err == errHeldWaitOver {
		// As errHeldWait, with the relay's wait already over.
		<-ctx.Done()
		rw := &vaultconn.RelayWait{Type: typ, Until: time.Now().Add(-time.Second), Code: "relay HTTP 429 rate_limited"}
		return nil, fmt.Errorf("%w (%w) (%w)", ctx.Err(), rw, vaultconn.ErrDeposited)
	}
	if err == errHeldWait {
		// Deposited, failed with a relay's long wait, and held for the
		// vault's answer when the attempt ended: the connection gives the
		// caller's error with the wait, marked.
		<-ctx.Done()
		rw := &vaultconn.RelayWait{Type: typ, Until: time.Now().Add(time.Hour), Wait: time.Hour, Code: "relay HTTP 429 rate_limited"}
		return nil, fmt.Errorf("%w (%w) (%w)", ctx.Err(), rw, vaultconn.ErrDeposited)
	}
	if err == errQueued {
		// Never deposited: it waited in the connection's queue until its
		// attempt ended.
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if r == nil {
		// Deposited, and no answer came: the connection marks it so.
		<-ctx.Done()
		return nil, fmt.Errorf("%w (%w)", ctx.Err(), vaultconn.ErrDeposited)
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, r.Body)
	f.mu.Unlock()
	return r, nil
}

func (f *fakeConn) copies() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.sent...)
}

// fakeAccess records Ensure calls and OnAnswer codes.
type fakeAccess struct {
	mu       sync.Mutex
	ensure   error
	ensures  int
	answers  []string
	sentWith []pairing.Access
	snap     pairing.Access
	held     bool
	verify   error
	verifies int
	// verifyDelay is how long Verify takes (a check with the vault after
	// a resume or a clock jump).
	verifyDelay time.Duration
}

func (a *fakeAccess) Ensure(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensures++
	return a.ensure
}
func (a *fakeAccess) Snapshot() pairing.Access {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.snap
}
func (a *fakeAccess) OnAnswer(code string, sentWith pairing.Access) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.answers = append(a.answers, code)
	a.sentWith = append(a.sentWith, sentWith)
}
func (a *fakeAccess) Verify(context.Context) error {
	a.mu.Lock()
	d := a.verifyDelay
	a.mu.Unlock()
	time.Sleep(d)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.verifies++
	return a.verify
}

func (a *fakeAccess) Held() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held
}
func (a *fakeAccess) set(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ensure = err
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var session = pairing.Access{State: pairing.AccessActive, SessionID: "s1"}

type env struct {
	conn *fakeConn
	acc  *fakeAccess
	c    *Client
	log  *syncBuf
}

// short timings: a tool call waits 100 ms; an attempt 300 ms. The vault
// is alive (it sends something, so no request is silent) unless a test
// says otherwise (silentEnv).
func newEnv(t *testing.T, answer func(n int, id string) (*vaultconn.Response, error), mod func(*Options)) *env {
	t.Helper()
	e := &env{conn: &fakeConn{answer: answer, alive: true}, acc: &fakeAccess{snap: session}, log: &syncBuf{}}
	o := Options{Log: slog.New(slog.NewTextHandler(e.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Wait: 100 * time.Millisecond, Attempt: 300 * time.Millisecond, Grace: 100 * time.Millisecond,
		Keep: time.Second, RetryPause: 10 * time.Millisecond}
	if mod != nil {
		mod(&o)
	}
	e.c = New(e.conn, e.acc, o)
	t.Cleanup(e.c.Close)
	return e
}

func ok(body string) *vaultconn.Response {
	return &vaultconn.Response{Type: "agent.request", OK: true, Body: json.RawMessage(body)}
}

func refused(code string) *vaultconn.Response {
	return &vaultconn.Response{Type: "agent.request", ErrorCode: code}
}

const itemBody = `{"item_id":"` + itemID + `","name":"Bank","category":"login","fields":[{"field_id":"pw","label":"Password","kind":"password","value":"` + secret + `"},{"field_id":"addr","label":"Address","kind":"address","value":{"city":"Paris"}}],"notes":"note ` + secret + `"}`

func waiting(e *env, id string, exp time.Time) {
	e.c.OnEvent(vaultconn.Event{ID: "ev", Type: "approval.waiting",
		Body: json.RawMessage(`{"approval_id":"ap1","request_id":"` + id + `","exp":"` + exp.UTC().Format(time.RFC3339Nano) + `"}`)})
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// status polls Status until the request is no longer pending.
func status(t *testing.T, e *env, id string) (*Outcome, error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, err := e.c.Status(context.Background(), id)
		var re *Error
		inFlight := errors.As(err, &re) && re.RequestID != ""
		if !(err == nil && out.Pending) && !inFlight {
			return out, err
		}
		if time.Now().After(deadline) {
			t.Fatal("still pending")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func noSecretIn(t *testing.T, what, s string) {
	t.Helper()
	if strings.Contains(s, secret) || strings.Contains(s, "Paris") || strings.Contains(s, "Bank") {
		t.Errorf("%s holds an item value or name: %q", what, s)
	}
}

// TestAllow: an allowed item.get is answered within the tool call's
// wait; the result holds the values; nothing is kept; the response body
// is zeroed; the log holds no value; Wipe zeroes the values.
func TestAllow(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(itemBody), nil }, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || out.Pending || out.Result == nil || out.Result.Item == nil {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	it := out.Result.Item
	if it.Name != "Bank" || len(it.Fields) != 2 || string(it.Fields[0].Value) != `"`+secret+`"` ||
		string(it.Fields[1].Value) != `{"city":"Paris"}` || string(it.Notes) != `"note `+secret+`"` {
		t.Fatalf("item: %+v", it)
	}
	c := e.conn.copies()
	if len(c) != 1 || c[0].body != `{"item_id":"`+itemID+`","op":"item.get"}` {
		t.Fatalf("sent: %+v", c)
	}
	for _, b := range e.conn.bodies {
		if len(bytes.Trim(b, "\x00")) != 0 {
			t.Error("the response body was not zeroed")
		}
	}
	e.c.mu.Lock()
	n := len(e.c.entries)
	e.c.mu.Unlock()
	if n != 0 {
		t.Errorf("%d entries kept after a direct answer", n)
	}
	if _, err := e.c.Status(context.Background(), c[0].id); !errors.Is(err, ErrExpired) {
		t.Errorf("Status of a returned request: %v", err)
	}
	noSecretIn(t, "the log", e.log.String())
	vals := [][]byte{it.Fields[0].Value, it.Fields[1].Value, it.Notes}
	out.Result.Wipe()
	for _, v := range vals {
		if len(bytes.Trim(v, "\x00")) != 0 {
			t.Error("Wipe left a value")
		}
	}
}

// TestCatalogAndUse: the other two ops, their bodies and answers.
func TestCatalogAndUse(t *testing.T) {
	cat := `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[{"field_id":"pw","label":"Password","kind":"password"}]}]}`
	use := `{"item_id":"` + itemID + `","field_id":"pw","action":"hmac-sha256","result":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`
	var next string
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(next), nil }, nil)
	next = cat
	out, err := e.c.Catalog(context.Background())
	if err != nil || len(out.Result.Catalog) != 1 || out.Result.Catalog[0].Labels[0].FieldID != "pw" {
		t.Fatalf("Catalog: %+v, %v", out, err)
	}
	next = `{"items":[]}`
	if out, err := e.c.Catalog(context.Background()); err != nil || out.Result.Catalog == nil || len(out.Result.Catalog) != 0 {
		t.Fatalf("empty Catalog: %+v, %v", out, err)
	}
	next = use
	out, err = e.c.Use(context.Background(), itemID, "pw", []byte("hello"))
	if err != nil || len(out.Result.Use.Result) != 32 || out.Result.Use.Result[31] != 31 {
		t.Fatalf("Use: %+v, %v", out, err)
	}
	c := e.conn.copies()
	if c[0].body != `{"op":"catalog"}` || c[2].body != `{"action":"hmac-sha256","data":"aGVsbG8=","field_id":"pw","item_id":"`+itemID+`","op":"item.use"}` {
		t.Errorf("bodies: %+v", c)
	}
	// An answer about another field, or a short HMAC, is not accepted.
	next = strings.Replace(use, `"pw"`, `"other"`, 1)
	if _, err := e.c.Use(context.Background(), itemID, "pw", []byte("x")); !errors.Is(err, ErrProtocol) {
		t.Errorf("another field: %v", err)
	}
	next = `{"item_id":"` + itemID + `","field_id":"pw","action":"hmac-sha256","result":"AAEC"}`
	if _, err := e.c.Use(context.Background(), itemID, "pw", []byte("x")); !errors.Is(err, ErrProtocol) {
		t.Errorf("short HMAC: %v", err)
	}
}

// TestGetChecksAnswer: an answer about another item, or with a field
// not asked for, is refused (and zeroed); notes sent with fields asked
// for are dropped.
func TestGetChecksAnswer(t *testing.T) {
	var next string
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(next), nil }, nil)
	next = strings.Replace(itemBody, itemID, "01JB2Z6V9K3M4N5P6Q7R8S9ABC", 1)
	if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, ErrProtocol) {
		t.Errorf("another item: %v", err)
	}
	next = itemBody
	if _, err := e.c.Get(context.Background(), itemID, []string{"pw"}); !errors.Is(err, ErrProtocol) {
		t.Errorf("a field not asked for: %v", err)
	}
	next = `{"item_id":"` + itemID + `","name":"Bank","category":"login","fields":[{"field_id":"pw","label":"P","kind":"password","value":"` + secret + `"}],"notes":"n"}`
	out, err := e.c.Get(context.Background(), itemID, []string{"pw"})
	if err != nil || out.Result.Item.Notes != nil || len(out.Result.Item.Fields) != 1 {
		t.Fatalf("fields: %+v, %v", out, err)
	}
	if string(e.conn.copies()[2].body) != `{"fields":["pw"],"item_id":"`+itemID+`","op":"item.get"}` {
		t.Errorf("body: %s", e.conn.copies()[2].body)
	}
	for _, b := range e.conn.bodies {
		if len(bytes.Trim(b, "\x00")) != 0 {
			t.Error("a response body was not zeroed")
		}
	}
}

// TestReferThenApprove: the vault holds the request (approval.waiting);
// the tool call returns pending with the waiting text; the attempt waits
// past Options.Attempt until the approval's exp; the approval's answer
// arrives; Status returns it once, then ErrExpired. One copy was sent.
func TestReferThenApprove(t *testing.T) {
	approve := make(chan struct{})
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(2*time.Second))
		<-approve
		return ok(itemBody), nil
	}, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending || !out.Waiting || out.Text != TextWaiting || out.RequestID == "" {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	time.Sleep(450 * time.Millisecond) // past Options.Attempt and Wait
	if o, err := e.c.Status(context.Background(), out.RequestID); err != nil || !o.Pending || !o.Waiting {
		t.Fatalf("Status while held: %+v, %v", o, err)
	}
	close(approve)
	res, err := status(t, e, out.RequestID)
	if err != nil || res.Result == nil || string(res.Result.Item.Fields[0].Value) != `"`+secret+`"` {
		t.Fatalf("Status: %+v, %v", res, err)
	}
	if _, err := e.c.Status(context.Background(), out.RequestID); !errors.Is(err, ErrExpired) {
		t.Errorf("second Status: %v", err)
	}
	if n := len(e.conn.copies()); n != 1 {
		t.Errorf("%d copies sent", n)
	}
	noSecretIn(t, "the log", e.log.String())
}

// TestReferThenDeny: held, then denied: final, Status keeps answering
// denied, nothing is sent again.
func TestReferThenDeny(t *testing.T) {
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(2*time.Second))
		time.Sleep(400 * time.Millisecond)
		return refused("denied"), nil
	}, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Waiting {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	for i := 0; i < 2; i++ {
		if _, err := status(t, e, out.RequestID); !errors.Is(err, ErrDenied) || err.Error() != TextDenied {
			t.Fatalf("Status %d: %v", i, err)
		}
	}
	time.Sleep(700 * time.Millisecond)
	if n := len(e.conn.copies()); n != 1 {
		t.Errorf("%d copies sent after a denial", n)
	}
}

// TestApprovalTimeout: held with a short exp, and the vault's answer is
// lost; after exp + Grace the request is sent again under the same
// inner id and the vault answers it from its dedupe with
// approval_timeout, which is final.
func TestApprovalTimeout(t *testing.T) {
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			waiting(e, id, time.Now().Add(500*time.Millisecond))
			return nil, nil // the answer never arrives
		}
		return refused("approval_timeout"), nil
	}, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Waiting {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	start := time.Now()
	if _, err := status(t, e, out.RequestID); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Status: %v", err)
	}
	if d := time.Since(start); d < 350*time.Millisecond {
		t.Errorf("sent again after %v, before exp + Grace", d)
	}
	time.Sleep(600 * time.Millisecond)
	c := e.conn.copies()
	if len(c) != 2 || c[0].id != c[1].id || c[0].body != c[1].body {
		t.Errorf("copies: %+v", c)
	}
	if _, err := e.c.Status(context.Background(), out.RequestID); !errors.Is(err, ErrTimeout) {
		t.Errorf("Status again: %v", err)
	}
}

// TestForbidden: forbidden is final and never sent again; with the
// agent suspended it is reported as the suspension, and while suspended
// nothing is sent.
func TestForbidden(t *testing.T) {
	susp := false
	relists := 0
	var mu sync.Mutex
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return refused("forbidden"), nil }, func(o *Options) {
		o.Suspended = func() bool { mu.Lock(); defer mu.Unlock(); return susp }
		o.OnForbidden = func() { mu.Lock(); relists++; mu.Unlock() }
	})
	if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, ErrForbidden) || err.Error() != TextForbidden {
		t.Fatalf("Get: %v", err)
	}
	time.Sleep(700 * time.Millisecond) // past Attempt: no retransmission
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("%d copies after forbidden", n)
	}
	mu.Lock()
	if relists != 1 {
		t.Errorf("forbidden asked for %d lists, want 1", relists)
	}
	mu.Unlock()
	// Answered forbidden in the background: Status keeps saying so.
	e2 := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		time.Sleep(400 * time.Millisecond)
		return refused("forbidden"), nil
	}, nil)
	out, err := e2.c.Catalog(context.Background())
	if err != nil || !out.Pending || out.Waiting || out.Text != TextInFlight {
		t.Fatalf("Catalog: %+v, %v", out, err)
	}
	if _, err := status(t, e2, out.RequestID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Status: %v", err)
	}
	time.Sleep(700 * time.Millisecond)
	if n := len(e2.conn.copies()); n != 1 {
		t.Errorf("%d copies after forbidden in the background", n)
	}
	// Suspended at the answer: reported as the suspension.
	e.conn.mu.Lock()
	e.conn.answer = func(int, string) (*vaultconn.Response, error) {
		mu.Lock()
		susp = true
		mu.Unlock()
		return refused("forbidden"), nil
	}
	e.conn.mu.Unlock()
	if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, ErrSuspended) || err.Error() != TextSuspended {
		t.Fatalf("Get while being suspended: %v", err)
	}
	if _, err := e.c.Catalog(context.Background()); !errors.Is(err, ErrSuspended) {
		t.Fatalf("Catalog while suspended: %v", err)
	}
	if n := len(e.conn.copies()); n != 2 {
		t.Errorf("%d copies: something was sent while suspended", n)
	}
}

// TestOwnerCheckRequired: the vault held (known to internal/access):
// nothing is sent and the §11 text is given; answered
// owner_check_required: the access manager is told, with the session
// the request was sent with, and the §11 text is given; not retried.
func TestOwnerCheckRequired(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return refused("owner_check_required"), nil }, nil)
	e.acc.set(access.ErrOwnerCheck)
	_, err := e.c.Get(context.Background(), itemID, nil)
	if !errors.Is(err, ErrOwnerCheck) || err.Error() != "Your vault is waiting for your daily check. Open VettID on your phone." {
		t.Fatalf("held: %v", err)
	}
	if n := len(e.conn.copies()); n != 0 {
		t.Fatalf("%d copies sent while held", n)
	}
	e.acc.set(nil)
	_, err = e.c.Use(context.Background(), itemID, "pw", []byte("x"))
	if !errors.Is(err, ErrOwnerCheck) || err.Error() != access.ErrOwnerCheck.Text {
		t.Fatalf("answered: %v", err)
	}
	time.Sleep(700 * time.Millisecond)
	e.acc.mu.Lock()
	defer e.acc.mu.Unlock()
	if len(e.acc.answers) != 1 || e.acc.answers[0] != "owner_check_required" || e.acc.sentWith[0] != session {
		t.Errorf("OnAnswer: %v %v", e.acc.answers, e.acc.sentWith)
	}
	if n := len(e.conn.copies()); n != 1 {
		t.Errorf("%d copies sent", n)
	}
}

// TestLockedVault: a locked vault keeps the request in its mailbox and
// sends nothing at all. At Options.Wait the tool call answers
// vault_unreachable with the §11 text and the request id, still in
// flight, and so does Status after it; the request is
// sent again under the same inner id at most twice; then the answer is
// vault_unreachable, final.
func TestLockedVault(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, nil }, nil)
	e.conn.alive = false
	_, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	if !errors.As(err, &re) || re.Code != "vault_unreachable" || re.RequestID == "" ||
		re.Text != "Your vault did not answer. It may be locked; unlock it on your phone." {
		t.Fatalf("Get: %#v", err)
	}
	reqID := re.RequestID
	time.Sleep(150 * time.Millisecond) // before the second copy
	_, err = e.c.Status(context.Background(), reqID)
	if !errors.As(err, &re) || re.Code != "vault_unreachable" || re.RequestID != reqID ||
		re.Text != "Your vault did not answer. It may be locked; unlock it on your phone." {
		t.Fatalf("Status in flight: %#v", err)
	}
	eventually(t, "the final answer", func() bool {
		_, err = e.c.Status(context.Background(), reqID)
		return errors.As(err, &re) && re.RequestID == ""
	})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("final: %v", err)
	}
	c := e.conn.copies()
	if len(c) != 1+Retransmissions {
		t.Fatalf("%d copies", len(c))
	}
	for _, s := range c {
		if s.id != reqID {
			t.Errorf("a copy under another id: %s", s.id)
		}
	}
	time.Sleep(600 * time.Millisecond)
	if n := len(e.conn.copies()); n != 1+Retransmissions {
		t.Errorf("%d copies after the final answer", n)
	}
}

// TestUnlockedLate: the vault unlocks while the second copy waits and
// answers it (from its dedupe if it had run the first): the result is
// delivered, no third copy is sent.
func TestUnlockedLate(t *testing.T) {
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			return nil, nil
		}
		return ok(itemBody), nil
	}, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	res, err := status(t, e, out.RequestID)
	if err != nil || res.Result.Item == nil {
		t.Fatalf("Status: %+v, %v", res, err)
	}
	time.Sleep(600 * time.Millisecond)
	if n := len(e.conn.copies()); n != 2 {
		t.Errorf("%d copies", n)
	}
}

// TestSendFailureRetried: a deposit that fails is sent again under the
// same id after a pause.
func TestSendFailureRetried(t *testing.T) {
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			return nil, errors.New("could not send agent.request to the vault: transport error")
		}
		return ok(itemBody), nil
	}, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || out.Result == nil {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	if c := e.conn.copies(); len(c) != 2 || c[0].id != c[1].id {
		t.Errorf("copies: %+v", c)
	}
	out.Result.Wipe()
}

// TestRefusedOrStopped: the relay refusing this agent, or the
// connection stopping, ends the request at once, without retries.
func TestRefusedOrStopped(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want *Error
	}{{vaultconn.ErrRefused, ErrRefused}, {vaultconn.ErrStopped, ErrStopped}} {
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, tc.err }, nil)
		if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, tc.want) {
			t.Errorf("%v: %v", tc.err, err)
		}
		if n := len(e.conn.copies()); n != 1 {
			t.Errorf("%v: %d copies", tc.err, n)
		}
	}
}

// TestRefusedAfterSendMayBeDone: refused after the request was sent (the
// relay took it, or its deposit got no answer): still "refused" with no
// request_id, but the text says it may already have been carried out. One
// never deposited gets the plain refusal.
func TestRefusedAfterSendMayBeDone(t *testing.T) {
	unanswered := fmt.Errorf("could not send agent.request to the vault: timeout: %w", vaultconn.ErrUnanswered)
	for _, tc := range []struct {
		name  string
		copy  func(int, string) (*vaultconn.Response, error)
		maybe bool
	}{
		{"sent, then refused", func(int, string) (*vaultconn.Response, error) { return nil, vaultconn.ErrRefusedAfterSend }, true},
		{"no answer, then refused", func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				return nil, unanswered
			}
			return nil, vaultconn.ErrRefused
		}, true},
		{"given, unanswered in its attempt, then refused", func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				return nil, nil // the fake waits until the attempt ends
			}
			return nil, vaultconn.ErrRefused
		}, true},
		{"never deposited", func(int, string) (*vaultconn.Response, error) { return nil, vaultconn.ErrRefused }, false},
		{"queued past its attempt, then refused", func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				return nil, errQueued
			}
			return nil, vaultconn.ErrRefused
		}, false},
	} {
		e := newEnv(t, tc.copy, func(o *Options) { o.Attempt = 50 * time.Millisecond })
		_, err := e.c.Get(context.Background(), itemID, nil)
		var re *Error
		if !errors.As(err, &re) || re.Code != "refused" || re.RequestID != "" {
			t.Fatalf("%s: %#v", tc.name, err)
		}
		want := vaultconn.TextRefused
		if tc.maybe {
			want += " " + TextMaybeDone
		}
		if re.Text != want {
			t.Errorf("%s: text %q, want %q", tc.name, re.Text, want)
		}
	}
}

// TestRoundOpenIsUnreachableWithoutID: while the vault client reads for a
// newer token after a refused one (VAULT-MESSAGING §8.6), the connection
// answers ErrRoundOpen and nothing is deposited: the agent gets
// vault_unreachable without a request_id, since nothing is in flight to
// check later, and not refused.
func TestRoundOpenIsUnreachableWithoutID(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, vaultconn.ErrRoundOpen }, nil)
	_, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	if !errors.As(err, &re) || re.Code != ErrUnreachable.Code || re.RequestID != "" || errors.Is(err, ErrRefused) {
		t.Fatalf("Get: %#v", err)
	}
	if re.Text != vaultconn.TextRenewing {
		t.Errorf("text %q, want %q", re.Text, vaultconn.TextRenewing)
	}
	// Ended at once: no other copy meets the round again, or goes out
	// after the agent was told.
	if n := len(e.conn.copies()); n != 1 {
		t.Errorf("%d copies, want 1", n)
	}
}

// TestRoundOpenAfterACopyMayBeTaken: the round is open, but an earlier
// copy may have been taken (the connection marks the error so, a copy was
// given and unanswered, or a deposit went unanswered): "refused" with the
// sentence that it may have been carried out, and no request_id.
func TestRoundOpenAfterACopyMayBeTaken(t *testing.T) {
	marked := fmt.Errorf("%w (%w)", vaultconn.ErrRoundOpen, vaultconn.ErrDeposited)
	unanswered := fmt.Errorf("could not send agent.request to the vault: timeout: %w", vaultconn.ErrUnanswered)
	for _, tc := range []struct {
		name string
		copy func(int, string) (*vaultconn.Response, error)
	}{
		{"marked by the connection", func(int, string) (*vaultconn.Response, error) { return nil, marked }},
		{"given, unanswered in its attempt, then round open", func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				return nil, nil
			}
			return nil, vaultconn.ErrRoundOpen
		}},
		{"no answer, then round open", func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				return nil, unanswered
			}
			return nil, vaultconn.ErrRoundOpen
		}},
	} {
		e := newEnv(t, tc.copy, func(o *Options) { o.Attempt = 50 * time.Millisecond })
		_, err := e.c.Get(context.Background(), itemID, nil)
		var re *Error
		if !errors.As(err, &re) || re.Code != "refused" || re.RequestID != "" ||
			re.Text != vaultconn.TextRefused+" "+TextMaybeDone {
			t.Errorf("%s: %#v", tc.name, err)
		}
	}
}

// TestQueuedAttemptsNotDeposited: every copy's attempt ran out while it
// waited in the connection's queue, so the vault was never given one: its
// silence says nothing, and OnUnanswered isn't called.
func TestQueuedAttemptsNotDeposited(t *testing.T) {
	for _, tc := range []struct {
		name      string
		deposited bool
	}{{"queued", false}, {"deposited (the check's control)", true}} {
		var told atomic.Int32
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
			if tc.deposited {
				return nil, nil // deposited, no answer: marked ErrDeposited
			}
			return nil, errQueued
		}, func(o *Options) {
			o.Attempt, o.Wait = 50*time.Millisecond, 5*time.Second
			o.OnUnanswered = func(time.Time) { told.Add(1) }
		})
		e.conn.alive = false // a silent vault: its silence would be judged
		_, err := e.c.Get(context.Background(), itemID, nil)
		var re *Error
		if !errors.As(err, &re) || re.Code != ErrUnreachable.Code {
			t.Fatalf("%s: Get: %#v", tc.name, err)
		}
		if n := told.Load(); (n != 0) != tc.deposited {
			t.Fatalf("%s: OnUnanswered called %d times", tc.name, n)
		}
	}
}

// TestSessionRequired: the session ended before the vault ran the
// request: the access manager is told (with the session the request
// was sent with) and asked for access in this tool call; its answer is
// the tool's.
func TestSessionRequired(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return refused("session_required"), nil }, nil)
	var calls int
	// First Ensure (before sending) passes; the second (at the answer)
	// asks for access.
	e.c.acc = &seqAccess{fakeAccess: e.acc, errs: []error{nil, access.ErrAccessRequested}, calls: &calls}
	_, err := e.c.Get(context.Background(), itemID, nil)
	if !errors.Is(err, &Error{Code: access.ErrAccessRequested.Code}) || err.Error() != access.ErrAccessRequested.Text {
		t.Fatalf("Get: %v", err)
	}
	if len(e.acc.answers) != 1 || e.acc.answers[0] != "session_required" || e.acc.sentWith[0] != session {
		t.Errorf("OnAnswer: %v", e.acc.answers)
	}
	// A session exists again: ErrSession.
	e.c.acc = &seqAccess{fakeAccess: e.acc, errs: []error{nil, nil}, calls: &calls}
	if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, ErrSession) {
		t.Fatalf("Get with a session again: %v", err)
	}
}

type seqAccess struct {
	*fakeAccess
	errs  []error
	calls *int
	i     int
}

func (s *seqAccess) Ensure(context.Context) error {
	*s.calls++
	err := s.errs[s.i]
	s.i++
	return err
}

// TestAccessFirst: without a session the access manager's answer is
// returned and nothing is sent.
func TestAccessFirst(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(itemBody), nil }, nil)
	until := time.Now().Add(time.Minute)
	e.acc.set(&access.Error{Code: "access_denied", Text: access.ErrAccessDenied.Text, Until: until})
	_, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	if !errors.As(err, &re) || re.Code != "access_denied" || !re.Until.Equal(until) {
		t.Fatalf("Get: %v", err)
	}
	if n := len(e.conn.copies()); n != 0 {
		t.Errorf("%d copies", n)
	}
}

// TestApprovalWaitingTolerated: approval.waiting repeated, in reverse
// order, after the answer, or for an unknown request changes nothing it
// should not: an older exp never shortens the wait.
func TestApprovalWaitingTolerated(t *testing.T) {
	answer := make(chan struct{})
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(2*time.Second))
		waiting(e, id, time.Now().Add(2*time.Second))
		waiting(e, id, time.Now().Add(10*time.Millisecond)) // older, reordered
		<-answer
		return ok(itemBody), nil
	}, nil)
	waiting(e, "01JB2Z6V9K3M4N5P6Q7R8S9DEF", time.Now().Add(time.Second))
	e.c.OnEvent(vaultconn.Event{Type: "approval.waiting", Body: json.RawMessage(`not json`)})
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Waiting {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	time.Sleep(600 * time.Millisecond) // past Attempt and the short exp + Grace
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("an older approval.waiting shortened the wait: %d copies", n)
	}
	close(answer)
	if res, err := status(t, e, out.RequestID); err != nil || res.Result == nil {
		t.Fatalf("Status: %+v %v", res, err)
	}
	waiting(e, out.RequestID, time.Now().Add(time.Second)) // after the answer
	if _, err := e.c.Status(context.Background(), out.RequestID); !errors.Is(err, ErrExpired) {
		t.Errorf("after a late approval.waiting: %v", err)
	}
}

// TestKeptTenMinutes: an uncollected result is zeroed and dropped
// Options.Keep after the answer; an error likewise.
func TestKeptTenMinutes(t *testing.T) {
	release := make(chan struct{})
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		<-release
		return ok(itemBody), nil
	}, func(o *Options) { o.Keep = 100 * time.Millisecond })
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Pending {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	close(release)
	var res *Result
	eventually(t, "the answer", func() bool {
		e.c.mu.Lock()
		defer e.c.mu.Unlock()
		if en := e.c.entries[out.RequestID]; en != nil && en.done {
			res = en.res
			return true
		}
		return false
	})
	val := res.Item.Fields[0].Value
	eventually(t, "the drop", func() bool {
		e.c.mu.Lock()
		defer e.c.mu.Unlock()
		return e.c.entries[out.RequestID] == nil
	})
	if len(bytes.Trim(val, "\x00")) != 0 {
		t.Error("a dropped result was not zeroed")
	}
	if _, err := e.c.Status(context.Background(), out.RequestID); !errors.Is(err, ErrExpired) {
		t.Errorf("Status after the drop: %v", err)
	}
}

// TestAbandoned: a tool call cancelled before it got the request id
// leaves nobody to collect the result: it is zeroed and dropped on
// arrival.
func TestAbandoned(t *testing.T) {
	release := make(chan struct{})
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		<-release
		return ok(itemBody), nil
	}, func(o *Options) { o.Wait = 5 * time.Second })
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Get: %v", err)
	}
	close(release)
	eventually(t, "the drop", func() bool {
		e.c.mu.Lock()
		defer e.c.mu.Unlock()
		return len(e.c.entries) == 0
	})
}

// TestClose: Close stops the waits and zeroes kept results; later
// requests are refused.
func TestClose(t *testing.T) {
	release := make(chan struct{})
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			<-release
			return ok(itemBody), nil
		}
		return nil, nil
	}, nil)
	a, _ := e.c.Get(context.Background(), itemID, nil)
	close(release)
	var res *Result
	eventually(t, "the answer", func() bool {
		e.c.mu.Lock()
		defer e.c.mu.Unlock()
		if en := e.c.entries[a.RequestID]; en != nil && en.done {
			res = en.res
			return true
		}
		return false
	})
	b, _ := e.c.Get(context.Background(), itemID, nil)
	if !b.Pending {
		t.Fatal("second request not pending")
	}
	e.c.Close()
	if len(bytes.Trim(res.Item.Fields[0].Value, "\x00")) != 0 {
		t.Error("Close left a value")
	}
	if _, err := e.c.Catalog(context.Background()); !errors.Is(err, ErrStopped) {
		t.Errorf("after Close: %v", err)
	}
}

// TestMaxPending: requests in flight or kept are bounded.
func TestMaxPending(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, nil }, func(o *Options) {
		o.MaxPending, o.Wait = 2, time.Millisecond
	})
	for i := 0; i < 2; i++ {
		if out, err := e.c.Catalog(context.Background()); err != nil || !out.Pending {
			t.Fatalf("%d: %+v %v", i, out, err)
		}
	}
	if _, err := e.c.Catalog(context.Background()); !errors.Is(err, ErrTooMany) {
		t.Errorf("third: %v", err)
	}
}

// TestBadInput: requests the vault would refuse as bad_request are not
// sent.
func TestBadInput(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(itemBody), nil }, nil)
	bad := &Error{Code: "bad_request"}
	for name, f := range map[string]func() error{
		"item id":     func() error { _, err := e.c.Get(context.Background(), "x", nil); return err },
		"no fields":   func() error { _, err := e.c.Get(context.Background(), itemID, []string{}); return err },
		"dup field":   func() error { _, err := e.c.Get(context.Background(), itemID, []string{"a", "a"}); return err },
		"field shape": func() error { _, err := e.c.Get(context.Background(), itemID, []string{"a b"}); return err },
		"use field":   func() error { _, err := e.c.Use(context.Background(), itemID, "", []byte("x")); return err },
		"no data":     func() error { _, err := e.c.Use(context.Background(), itemID, "pw", nil); return err },
		"big data": func() error {
			_, err := e.c.Use(context.Background(), itemID, "pw", make([]byte, MaxUseData+1))
			return err
		},
	} {
		if err := f(); !errors.Is(err, bad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(e.conn.copies()); n != 0 {
		t.Errorf("%d copies", n)
	}
}

// TestOtherCodes: the vault's other codes are final, with a plain text;
// an odd code is filtered.
func TestOtherCodes(t *testing.T) {
	var code string
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return refused(code), nil }, nil)
	for c, want := range map[string]*Error{"not_found": ErrNotFound, "limit": ErrLimit, "bad_request": {Code: "bad_request"},
		"x\n<y>": {Code: "xy"}} {
		code = c
		_, err := e.c.Get(context.Background(), itemID, nil)
		if !errors.Is(err, want) || strings.ContainsAny(err.Error(), "\n<>") {
			t.Errorf("%q: %v", c, err)
		}
	}
}

// TestRedacted: a result, item, field or use printed with any verb, or
// logged, shows no value, note or HMAC.
func TestRedacted(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(itemBody), nil }, nil)
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || out.Result == nil {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	defer out.Result.Wipe()
	res := out.Result
	mac := []byte("0123456789abcdef0123456789abcdef")
	use := &Use{ItemID: itemID, FieldID: "pw", Action: "hmac-sha256", Result: mac}
	var logged syncBuf
	l := slog.New(slog.NewTextHandler(&logged, nil))
	l.Info("r", "result", res, "item", res.Item, "field", res.Item.Fields[0], "use", use)
	l.Info("r", "result", *res, "item", *res.Item, "use", *use)
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("r", "result", res, "use", use)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		for _, v := range []any{res, *res, res.Item, *res.Item, res.Item.Fields, res.Item.Fields[0], use, *use, out} {
			s := fmt.Sprintf(verb, v)
			noSecretIn(t, verb, s)
			if strings.Contains(s, string(mac)) || strings.Contains(s, fmt.Sprintf("%x", mac)) {
				t.Errorf("%s shows the HMAC: %s", verb, s)
			}
		}
	}
	for _, v := range []any{res, *res, res.Item, *res.Item, res.Item.Fields, res.Item.Fields[0], use, *use, out} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		noSecretIn(t, "json.Marshal", string(b))
		if strings.Contains(string(b), base64.StdEncoding.EncodeToString(mac)) {
			t.Errorf("json.Marshal shows the HMAC: %s", b)
		}
	}
	noSecretIn(t, "log", logged.String())
	if strings.Contains(logged.String(), string(mac)) {
		t.Error("the log shows the HMAC")
	}
	if !strings.Contains(fmt.Sprint(res), "redacted") {
		t.Errorf("summary: %v", res)
	}
}

// TestNothingSentWhenEnded: a call whose context has ended, or one after
// Close, neither asks for access nor sends anything.
func TestNothingSentWhenEnded(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(itemBody), nil }, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.c.Get(ctx, itemID, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	e.c.Close()
	if _, err := e.c.Catalog(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("closed: %v", err)
	}
	e.acc.mu.Lock()
	n := e.acc.ensures
	e.acc.mu.Unlock()
	if n != 0 || len(e.conn.copies()) != 0 {
		t.Errorf("%d access checks, %d copies", n, len(e.conn.copies()))
	}
}

// slowAccess blocks Ensure until its context ends, as internal/access
// does while its request waits for the vault.
type slowAccess struct{ *fakeAccess }

func (s slowAccess) Ensure(ctx context.Context) error {
	<-ctx.Done()
	return access.ErrUnreachable
}

// TestAccessWithinBudget: the access check is bounded by the tool
// call's wait (AG9): the call returns vault_unreachable at the end of
// the budget, not after the access manager's own 90 s.
func TestAccessWithinBudget(t *testing.T) {
	conn := &fakeConn{answer: func(int, string) (*vaultconn.Response, error) { return ok(itemBody), nil }}
	c := New(conn, slowAccess{&fakeAccess{snap: session}}, Options{Wait: 100 * time.Millisecond})
	defer c.Close()
	start := time.Now()
	_, err := c.Get(context.Background(), itemID, nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("Get: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("returned after %v", d)
	}
	if len(conn.copies()) != 0 {
		t.Error("sent without access")
	}
}

// lateConn is a connection whose sender is still reading a copy's body
// (encrypting it) after the call was cancelled, as vaultconn's may be:
// the copy waits in its queue while RequestWithID returns.
type lateConn struct {
	fakeConn
	read chan string // what the sender read, once the request was cancelled
}

func (l *lateConn) RequestWithID(ctx context.Context, id, typ string, body json.RawMessage) (*vaultconn.Response, error) {
	go func() {
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond) // after Close has finished
		l.read <- string(body)
	}()
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestCloseWhileSending: Close ends a request whose copy the connection
// still reads after the cancellation; that copy is not zeroed under it
// (no data race, and the sender reads the body as sent), while the
// request's own body is zeroed.
func TestCloseWhileSending(t *testing.T) {
	l := &lateConn{fakeConn: fakeConn{alive: true}, read: make(chan string, 1)}
	c := New(l, &fakeAccess{snap: session}, Options{Wait: 50 * time.Millisecond, Attempt: time.Minute})
	data := []byte("data to sign")
	out, err := c.Use(context.Background(), itemID, "pw", data)
	if err != nil || !out.Pending {
		t.Fatalf("Use: %+v, %v", out, err)
	}
	c.mu.Lock()
	en := c.entries[out.RequestID]
	c.mu.Unlock()
	c.Close()
	got := <-l.read
	if !strings.Contains(got, base64.StdEncoding.EncodeToString(data)) || strings.ContainsRune(got, 0) {
		t.Errorf("the sender read %q", got)
	}
	if len(bytes.Trim(en.body, "\x00")) != 0 {
		t.Error("the request's body was not zeroed")
	}
}

// TestSuperseded: a copy that the connection reports superseded (another
// send under the same inner id took its place) ends the request: it is
// not taken for a failed send and sent again.
func TestSuperseded(t *testing.T) {
	e := newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		if n == 1 {
			return nil, vaultconn.ErrSuperseded
		}
		return ok(itemBody), nil
	}, nil)
	if _, err := e.c.Get(context.Background(), itemID, nil); !errors.Is(err, ErrSuperseded) || err.Error() != TextSuperseded {
		t.Fatalf("Get: %v", err)
	}
	time.Sleep(50 * time.Millisecond) // more than RetryPause
	if n := len(e.conn.copies()); n != 1 {
		t.Errorf("%d copies sent", n)
	}
}

// TestStatusAfterApprovalWindow: once a held request's exp has passed,
// Status no longer says it waits for the member's approval: it is still
// pending (the vault may still run it and answer under the same id),
// with its own text, and the vault's answer is still collected.
func TestStatusAfterApprovalWindow(t *testing.T) {
	answer := make(chan struct{})
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(150*time.Millisecond))
		<-answer
		return refused("approval_timeout"), nil
	}, func(o *Options) { o.Grace = time.Minute })
	out, err := e.c.Get(context.Background(), itemID, nil)
	if err != nil || !out.Waiting || out.Text != TextWaiting {
		t.Fatalf("Get: %+v, %v", out, err)
	}
	time.Sleep(200 * time.Millisecond) // past exp, within Grace
	o, err := e.c.Status(context.Background(), out.RequestID)
	if err != nil || !o.Pending || o.Waiting || o.Text != TextApprovalPassed || o.RequestID != out.RequestID {
		t.Fatalf("Status after exp: %+v, %v", o, err)
	}
	close(answer)
	if _, err := status(t, e, out.RequestID); !errors.Is(err, ErrTimeout) {
		t.Fatalf("final Status: %v", err)
	}
	if n := len(e.conn.copies()); n != 1 {
		t.Errorf("%d copies sent", n)
	}
}

// TestCatalogWays: the catalog's ways, programs and hosts (VAULT-MESSAGING
// §10.11, 0.42.0 and 0.85.3) are passed on; a way that is not a short
// lower-case name is left out, a program's env is never null, and a
// catalog without them (a vault before 0.42.0) has none.
func TestCatalogWays(t *testing.T) {
	var next string
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(next), nil }, nil)
	next = `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[],` +
		`"ways":["reveal","run","use","Bad way","","run"],"programs":[{"program":"git","path":"/usr/bin/git","sha256":"` + strings.Repeat("ab", 32) + `","env":["GIT_ASKPASS"]},{"program":"curl"}],` +
		`"hosts":["api.example.test"]}]}`
	out, err := e.c.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	it := out.Result.Catalog[0]
	if !slices.Equal(it.Ways, []string{"reveal", "run", "use"}) || len(it.Programs) != 2 || it.Programs[0].Path != "/usr/bin/git" ||
		!slices.Equal(it.Programs[0].Env, []string{"GIT_ASKPASS"}) || it.Programs[1].Env == nil || len(it.Programs[1].Env) != 0 ||
		!slices.Equal(it.Hosts, []string{"api.example.test"}) {
		t.Errorf("item: %+v", it)
	}
	if b, _ := json.Marshal(it); bytes.Contains(b, []byte("sha256")) || bytes.Contains(b, []byte("abab")) {
		t.Errorf("a program's pin is passed on: %s", b)
	}
	next = `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[]}]}`
	if out, err := e.c.Catalog(context.Background()); err != nil || out.Result.Catalog[0].Ways != nil || out.Result.Catalog[0].Programs != nil {
		t.Errorf("no ways: %+v, %v", out, err)
	} else if b, _ := json.Marshal(out.Result.Catalog[0]); bytes.Contains(b, []byte(`"ways"`)) {
		t.Errorf("no ways sent, ways shown: %s", b)
	}
	// At most 8 ways.
	next = `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[],"ways":["a","b","c","d","e","f","g","h","i"]}]}`
	if out, err := e.c.Catalog(context.Background()); err != nil || len(out.Result.Catalog[0].Ways) != 8 || out.Result.Catalog[0].Ways[7] != "h" {
		t.Errorf("nine ways: %+v, %v", out, err)
	}
	// Ways sent, none valid: an empty list, shown as one.
	next = `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[],"ways":["Bad way"]}]}`
	if out, err := e.c.Catalog(context.Background()); err != nil || out.Result.Catalog[0].Ways == nil || len(out.Result.Catalog[0].Ways) != 0 {
		t.Errorf("no valid way: %+v, %v", out, err)
	} else if b, _ := json.Marshal(out.Result.Catalog[0]); !bytes.Contains(b, []byte(`"ways":[]`)) {
		t.Errorf("no valid way: %s", b)
	}
}

// TestWayNotAllowed: way_not_allowed (VAULT-MESSAGING §10.11, 0.42.0)
// gives AGENT-PLAN §11's text with the ways its body names, and the ways;
// a way that is not a short lower-case name, or a repeated one, is left
// out; a body without ways gives "none".
func TestWayNotAllowed(t *testing.T) {
	var body string
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		r := refused("way_not_allowed")
		r.Body = json.RawMessage(body)
		return r, nil
	}, nil)
	for _, c := range []struct {
		body, list string
		ways       []string
	}{
		{`{"ways":["use","run"]}`, "use, run", []string{"use", "run"}},
		{`{"ways":["use","use","<b>","Run"]}`, "use", []string{"use"}},
		// The name's bounds: 32 characters pass, 33 and a leading _ do not.
		{`{"ways":["a` + strings.Repeat("b", 31) + `","a` + strings.Repeat("b", 32) + `","_use"]}`, "a" + strings.Repeat("b", 31), []string{"a" + strings.Repeat("b", 31)}},
		// At most 8, in order.
		{`{"ways":["a","b","c","d","e","f","g","h","i","j"]}`, "a, b, c, d, e, f, g, h", []string{"a", "b", "c", "d", "e", "f", "g", "h"}},
		{`{}`, "none", []string{}},
		{`not json`, "none", []string{}},
	} {
		body = c.body
		_, err := e.c.Get(context.Background(), itemID, nil)
		var re *Error
		if !errors.As(err, &re) || re.Code != "way_not_allowed" || re.Text != fmt.Sprintf(TextWayNotAllowed, c.list) || !slices.Equal(re.Ways, c.ways) {
			t.Errorf("%s: %#v", c.body, err)
		}
	}
	if !strings.HasPrefix(TextWayNotAllowed, "Your vault does not allow this agent to use that item this way. It allows: ") {
		t.Error("text")
	}
	// Another refusal's body is not read for ways.
	f := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		r := refused("forbidden")
		r.Body = json.RawMessage(`{"ways":["use","run"]}`)
		return r, nil
	}, nil)
	_, err := f.c.Get(context.Background(), itemID, nil)
	var re *Error
	if !errors.As(err, &re) || re.Code != "forbidden" || re.Ways != nil {
		t.Errorf("forbidden with a ways body: %#v", err)
	}
}

// TestLockedVaultClockWrong: TestLockedVault while the relay refuses this
// computer's timestamps. In flight the answer keeps the code
// vault_unreachable and the request id, with the clock text; the final
// answer is clock_wrong.
func TestLockedVaultClockWrong(t *testing.T) {
	const text = "Couldn't reach your vault: this computer's clock may be wrong. Check its date and time, then try again."
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, nil }, nil)
	e.conn.mu.Lock()
	e.conn.alive, e.conn.clockStale = false, true
	e.conn.mu.Unlock()
	_, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	if !errors.As(err, &re) || re.Code != "vault_unreachable" || re.RequestID == "" || re.Text != text {
		t.Fatalf("Get: %#v", err)
	}
	reqID := re.RequestID
	_, err = e.c.Status(context.Background(), reqID)
	if !errors.As(err, &re) || re.Code != "vault_unreachable" || re.RequestID != reqID || re.Text != text {
		t.Fatalf("Status in flight: %#v", err)
	}
	eventually(t, "the final answer", func() bool {
		_, err = e.c.Status(context.Background(), reqID)
		return errors.As(err, &re) && re.RequestID == ""
	})
	if !errors.Is(err, ErrClockWrong) || re.Code != "clock_wrong" || re.Text != text {
		t.Fatalf("final: %#v", err)
	}
}

// TestCatalogFolders: an item's folders (VAULT-MESSAGING 0.93.0) are
// passed on as given, write false when absent; a list that breaks the
// vault's own rules (a path not clean and absolute, a root, two equal
// without case, one inside another, a 17th) is not used at all: empty,
// FoldersRefused (AGENT-PLAN §4.9, step 2). An empty list stays one, and
// none stays none.
func TestCatalogFolders(t *testing.T) {
	var next string
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(next), nil }, nil)
	item := func(folders string) string {
		return `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[],"ways":["run"]` + folders + `}]}`
	}
	get := func() CatalogItem {
		t.Helper()
		out, err := e.c.Catalog(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return out.Result.Catalog[0]
	}
	next = item(`,"folders":[{"path":"C:\\m\\proj","write":true},{"path":"C:\\m\\docs"},{"path":"/m/x"}]`)
	if it := get(); it.FoldersRefused || !slices.Equal(it.Folders, []CatalogFolder{{`C:\m\proj`, true}, {`C:\m\docs`, false}, {"/m/x", false}}) {
		t.Errorf("folders %+v", it)
	}
	for _, bad := range []string{
		`{"path":"C:\\m\\proj"},{"path":"c:\\M\\PROJ","write":true}`,
		`{"path":"C:\\m\\proj"},{"path":"C:/m/proj"}`,
		`{"path":"C:\\m"},{"path":"C:\\m\\proj"}`,
		`{"path":"C:\\m\\Proj\\a"},{"path":"C:\\m\\proj"}`,
		`{"path":"/m"},{"path":"/m/a"}`,
		`{"path":"C:\\"}`, `{"path":"/"}`, `{"path":"C:\\m\\..\\x"}`, `{"path":"proj"}`, `{"path":"C:\\m\\x\\"}`,
		// §10.11's key: trailing dots and spaces dropped, Unicode forms
		// and the dotless i merged; and no element of only dots and spaces.
		`{"path":"C:\\m\\proj"},{"path":"C:\\m\\proj. "}`,
		`{"path":"C:\\m\\caf\u00e9"},{"path":"C:\\m\\cafe\u0301\\x"}`,
		`{"path":"C:\\m\\\u0131"},{"path":"C:\\m\\I"}`,
		`{"path":"C:\\m\\..."}`, `{"path":"/m/. ./x"}`,
		`{"path":"C:\\m\\p\u200e"}`,
	} {
		next = item(`,"folders":[{"path":"C:\\m\\docs","write":true},` + bad + `]`)
		if it := get(); !it.FoldersRefused || it.Folders == nil || len(it.Folders) != 0 {
			t.Errorf("%s: %+v", bad, it)
		}
	}
	var many []string
	for i := range 17 {
		many = append(many, fmt.Sprintf(`{"path":"/m/f%d"}`, i))
	}
	next = item(`,"folders":[` + strings.Join(many[:16], ",") + `]`)
	if it := get(); it.FoldersRefused || len(it.Folders) != MaxFolders {
		t.Errorf("16 folders: %+v", it)
	}
	next = item(`,"folders":[` + strings.Join(many, ",") + `]`)
	if it := get(); !it.FoldersRefused || len(it.Folders) != 0 {
		t.Errorf("17 folders: %+v", it)
	}
	// A list that can't be read refuses that item's folders only; a null
	// one is none (a vault before 0.93.0).
	next = `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[],"ways":["run"],"folders":[{"path":"C:\\m","write":"yes"}]},` +
		`{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9XYA","name":"Mail","category":"login","labels":[],"ways":["run"],"folders":[{"path":"C:\\n","write":true}]},` +
		`{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9XYB","name":"Wiki","category":"login","labels":[],"ways":["run"],"folders":null}]}`
	if out, err := e.c.Catalog(context.Background()); err != nil {
		t.Errorf("one bad item's folders: %v", err)
	} else if c := out.Result.Catalog; len(c) != 3 || !c[0].FoldersRefused || len(c[0].Folders) != 0 ||
		c[1].FoldersRefused || !slices.Equal(c[1].Folders, []CatalogFolder{{`C:\n`, true}}) || c[2].Folders != nil || c[2].FoldersRefused {
		t.Errorf("one bad item's folders: %+v", c)
	}
	// write as the vault reads it: exact name, absent false, null refused.
	next = `{"items":[{"item_id":"` + itemID + `","name":"Bank","category":"login","labels":[],"ways":["run"],"folders":[{"path":"C:\\m","write":null}]},` +
		`{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9XYA","name":"Mail","category":"login","labels":[],"ways":["run"],"folders":[{"path":"C:\\n","Write":true}]},` +
		`{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9XYB","name":"Wiki","category":"login","labels":[],"ways":["run"],"folders":[{"path":"C:\\o"}]}]}`
	if out, err := e.c.Catalog(context.Background()); err != nil {
		t.Errorf("write forms: %v", err)
	} else if c := out.Result.Catalog; len(c) != 3 || !c[0].FoldersRefused || len(c[0].Folders) != 0 ||
		c[1].FoldersRefused || !slices.Equal(c[1].Folders, []CatalogFolder{{`C:\n`, false}}) ||
		c[2].FoldersRefused || !slices.Equal(c[2].Folders, []CatalogFolder{{`C:\o`, false}}) {
		t.Errorf("write forms: %+v", c)
	}
	// Siblings with a common prefix are not nested.
	next = item(`,"folders":[{"path":"C:\\m\\proj"},{"path":"C:\\m\\project"}]`)
	if it := get(); it.FoldersRefused || len(it.Folders) != 2 {
		t.Errorf("siblings: %+v", it)
	}
	next = item(`,"folders":[]`)
	if it := get(); it.Folders == nil || len(it.Folders) != 0 {
		t.Errorf("an empty list: %+v", it.Folders)
	} else if b, _ := json.Marshal(it); !bytes.Contains(b, []byte(`"folders":[]`)) {
		t.Errorf("an empty list not shown: %s", b)
	}
	next = item(``)
	if it := get(); it.Folders != nil {
		t.Errorf("none: %+v", it.Folders)
	} else if b, _ := json.Marshal(it); bytes.Contains(b, []byte(`"folders"`)) {
		t.Errorf("none sent, some shown: %s", b)
	}
}

// A copy held by the connection with a relay's wait when its attempt ends
// (a failed deposit that may have been taken): no copy goes before that
// wait ends; past the request's deadline, it ends unreachable.
func TestHeldRelayWaitAtTheAttemptsEnd(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, errHeldWait }, func(o *Options) {
		o.Attempt, o.Wait = 50*time.Millisecond, 5*time.Second
	})
	_, err := e.c.Get(context.Background(), itemID, nil)
	var re *Error
	if !errors.As(err, &re) || re.Code != ErrUnreachable.Code {
		t.Fatalf("Get: %#v", err)
	}
	if n := len(e.conn.copies()); n != 1 {
		t.Fatalf("%d copies, want 1: one went before the relay's wait ended", n)
	}
}

// A copy held with a relay's wait that is already over when its attempt
// ends: the next copies go as after any attempt's timeout.
func TestHeldRelayWaitOverAtTheAttemptsEnd(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return nil, errHeldWaitOver }, func(o *Options) {
		o.Attempt, o.Wait = 50*time.Millisecond, 5*time.Second
	})
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_, _ = e.c.Get(ctx, itemID, nil)
	if n := len(e.conn.copies()); n < 3 {
		t.Fatalf("%d copies, want at least 3: a wait that is over held the next copy", n)
	}
}
