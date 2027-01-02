package vaultconn

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/invite"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/state"
)

// testProtector wraps under a fixed key and records its wipes in out.
type testProtector struct {
	key   [32]byte
	mu    sync.Mutex
	wipes int
	out   *syncBuf
}

func (p *testProtector) Name() string { return "test-key" }
func (p *testProtector) Wrap(k []byte) ([]byte, error) {
	a, _ := chacha20poly1305.NewX(p.key[:])
	n := make([]byte, a.NonceSize())
	return a.Seal(n, n, k, nil), nil
}
func (p *testProtector) Unwrap(w []byte) ([]byte, error) {
	a, _ := chacha20poly1305.NewX(p.key[:])
	if len(w) < a.NonceSize() {
		return nil, errors.New("short")
	}
	return a.Open(nil, w[:a.NonceSize()], w[a.NonceSize():], nil)
}
func (p *testProtector) Wipe() error {
	p.mu.Lock()
	p.wipes++
	p.mu.Unlock()
	if p.out != nil {
		p.out.Write([]byte("[protector wiped]\n"))
	}
	return nil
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

func (s *syncBuf) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestMain(m *testing.M) {
	retryBase, retryMax, statusRetryMax = 20*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	pollBackoff = scaledPollBackoff
	callHold = longWait / pollScale
	os.Exit(m.Run())
}

type env struct {
	log  *syncBuf
	t    *testing.T
	v    *pairtest.Vault
	dir  string
	prot *testProtector
	out  *syncBuf
	// skew moves the connector's clock (Options.Now) ahead of the real
	// one; jump adds to it.
	skew atomic.Int64
	// rt, if set, wraps the transport of the connector's HTTP client.
	rt func(http.RoundTripper) http.RoundTripper
}

// jump moves the connector's clock ahead by client.DrainAfter: to the
// vault client, opened before it, as much time has passed since its
// start (VAULT-MESSAGING §8.6 step 4). The relay and vault of pairtest
// don't check the clock.
func (e *env) jump() { e.skew.Add(int64(client.DrainAfter + time.Second)) }

// openOld is open for a connector that has been running for
// client.DrainAfter already: a short batch proves its mailbox read to its
// end at once.
func (e *env) openOld(wrap func(Store) Store) *opened {
	o := e.open(wrap)
	e.jump()
	return o
}

// newPaired pairs a connector with a pairtest vault through
// internal/pairing and returns the environment.
func newPaired(t *testing.T) *env {
	t.Helper()
	v, err := pairtest.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	e := &env{t: t, v: v, dir: filepath.Join(t.TempDir(), "state"), out: &syncBuf{}, log: &syncBuf{}}
	e.prot = &testProtector{key: [32]byte{9}, out: e.out}
	code, err := v.Code(invite.KindAgent, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	err = pairing.Pair(context.Background(), pairing.Options{
		Store:     s,
		Resolve:   e.resolve,
		Protector: func() (state.Protector, string, error) { return e.prot, "", nil },
		Code:      func() (string, error) { return code, nil },
		Name:      "test agent",
		Out:       &bytes.Buffer{},
		HTTP:      v.HTTPClient(),
		PollWait:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) resolve(string) state.Protector { return e.prot }

// opened is a Conn over the state directory, as `vettid-agent mcp`
// builds it.
type opened struct {
	store *state.Store
	conn  *Conn
	rec   *pairing.Record
	evs   chan Event
}

func (e *env) open(wrap func(Store) Store) *opened {
	e.t.Helper()
	s, err := state.Open(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, err := s.Load(e.resolve)
	if err != nil {
		s.Close()
		e.t.Fatal(err)
	}
	rec, err := pairing.DecodeRecord(raw)
	if err != nil {
		s.Close()
		e.t.Fatal(err)
	}
	var st Store = s
	if wrap != nil {
		st = wrap(s)
	}
	o := &opened{store: s, rec: rec, evs: make(chan Event, 100)}
	hc := e.v.HTTPClient()
	if e.rt != nil {
		cp := *hc
		base := cp.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		cp.Transport = e.rt(base)
		hc = &cp
	}
	o.conn, err = New(Options{Store: st, Resolve: e.resolve, Record: rec, Out: e.out, HTTP: hc,
		Now:      func() time.Time { return time.Now().Add(time.Duration(e.skew.Load())) },
		Log:      slog.New(slog.NewTextHandler(e.log, nil)),
		PollWait: 10 * time.Millisecond, OnEvent: func(ev Event) { o.evs <- ev }})
	if err != nil {
		s.Close()
		e.t.Fatal(err)
	}
	return o
}

// run starts Run; stop cancels it and returns its error; the store is
// closed (the lock released) as a process exit would.
func (o *opened) run() (stop func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	var once sync.Once
	var err error
	return func() error {
		once.Do(func() {
			cancel()
			err = <-done
			o.store.Close()
		})
		return err
	}
}

// runUntilEnd runs until Run returns by itself (within 10 s).
func (o *opened) runUntilEnd(t *testing.T) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := o.conn.Run(ctx)
	o.store.Close()
	if errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("Run did not end")
	}
	return err
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// saved returns the saved device state (nil if there is no state file).
func (e *env) saved() (*pairing.Record, *client.State) {
	e.t.Helper()
	s, err := state.Open(e.dir)
	if err != nil {
		e.t.Fatal(err)
	}
	defer s.Close()
	if ok, _ := s.Exists(); !ok {
		return nil, nil
	}
	raw, err := s.Load(e.resolve)
	if err != nil {
		e.t.Fatal(err)
	}
	rec, err := pairing.DecodeRecord(raw)
	if err != nil {
		e.t.Fatal(err)
	}
	var st client.State
	if err := json.Unmarshal(rec.Device, &st); err != nil {
		e.t.Fatal(err)
	}
	return rec, &st
}

// spyStore keeps a copy of the last record saved (the store's lock is
// held by the running Conn, so the file cannot be opened meanwhile).
type spyStore struct {
	Store
	mu   sync.Mutex
	last []byte
}

func (s *spyStore) Save(b []byte) error {
	err := s.Store.Save(b)
	if err == nil {
		s.mu.Lock()
		s.last = bytes.Clone(b)
		s.mu.Unlock()
	}
	return err
}

// state returns the device state of the last record saved, or nil.
func (s *spyStore) state(t *testing.T) *client.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return nil
	}
	rec, err := pairing.DecodeRecord(s.last)
	if err != nil {
		t.Fatal(err)
	}
	var st client.State
	if err := json.Unmarshal(rec.Device, &st); err != nil {
		t.Fatal(err)
	}
	return &st
}

func spy(sp *spyStore) func(Store) Store {
	return func(s Store) Store { sp.Store = s; return sp }
}

func count(xs []string, x string) int {
	n := 0
	for _, y := range xs {
		if y == x {
			n++
		}
	}
	return n
}

func nextEvent(t *testing.T, o *opened, typ string) Event {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case ev := <-o.evs:
			if ev.Type == typ {
				return ev
			}
		case <-timeout:
			t.Fatalf("no %s event", typ)
		}
	}
}

func noEvent(t *testing.T, o *opened, typ string) {
	t.Helper()
	for {
		select {
		case ev := <-o.evs:
			if ev.Type == typ {
				t.Fatalf("%s dispatched again", typ)
			}
		default:
			return
		}
	}
}

// TestRunStatusAndRequests: Run sends vault.status at start; Requests
// from several goroutines each get their own response (dispatch by
// `re`); every collected message is acknowledged after the save.
func TestRunStatusAndRequests(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`))
			if err == nil && (!r.OK || !strings.Contains(string(r.Body), pairtest.VaultID)) {
				err = errors.New("unexpected response")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, o, "test.ping")
	eventually(t, "the mailbox to drain", func() bool { return e.v.Pending() == 0 })
	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("Run: %v", err)
	}
	if _, err := o.conn.Request(context.Background(), "vault.status", nil); !errors.Is(err, ErrStopped) {
		t.Errorf("Request after Run: %v", err)
	}
}

// TestCrashAfterSaveBeforeAck: a batch (a rekey, its hs.fin, an event)
// is saved but never acknowledged, as if the process died between the
// save and the acks. The next process replays it without harm: the
// messages are recognised as handled (not dispatched again), the rekey
// is complete, a repeated hs.resp from the saved outbox is ignored by
// the vault, and the new epoch works.
func TestCrashAfterSaveBeforeAck(t *testing.T) {
	e := newPaired(t)
	e.v.SetFailAcks(true)
	if _, err := e.v.SendEvent("test.before", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := e.v.Rekey(); err != nil {
		t.Fatal(err)
	}
	sp := &spyStore{}
	o := e.open(spy(sp))
	stop := o.run()
	nextEvent(t, o, "test.before")
	eventually(t, "the rekey to complete at the vault", e.v.RekeyDone)
	eventually(t, "the device to save the new epoch", func() bool {
		st := sp.state(t)
		return st != nil && len(st.Awaiting) == 0 && e.v.Pending() >= 3
	})
	stop() // the crash: nothing was acknowledged
	if e.v.Pending() < 3 {
		t.Fatalf("%d messages pending; the test needs the unacknowledged batch", e.v.Pending())
	}

	e.v.SetFailAcks(false)
	o2 := e.open(nil)
	stop2 := o2.run()
	defer stop2()
	eventually(t, "the replayed batch to be acknowledged", func() bool { return e.v.Pending() == 0 })
	if _, err := e.v.SendEvent("test.after", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, o2, "test.after") // sealed in the new epoch
	noEvent(t, o2, "test.before")
	if n := e.v.RekeyResps(); n < 1 {
		t.Errorf("%d hs.resp", n)
	}
}

// failingStore fails every Save while fail is set.
type failingStore struct {
	Store
	mu    sync.Mutex
	fail  bool
	fails int
}

func (f *failingStore) Save(b []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		f.fails++
		return errors.New("disk full")
	}
	return f.Store.Save(b)
}

func (f *failingStore) failures() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fails
}

// TestCrashBeforeSaveKeepsRekey: the save of the batch carrying the
// vault's rekey fails and the process dies. Nothing of the batch was
// acknowledged and the hs.resp never left (it waits in the unsaved
// outbox), so the next process collects the rekey again, answers it,
// and the new epoch works.
func TestCrashBeforeSaveKeepsRekey(t *testing.T) {
	e := newPaired(t)
	if err := e.v.Rekey(); err != nil {
		t.Fatal(err)
	}
	fs := &failingStore{fail: true}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	stop := o.run()
	eventually(t, "a failed save", func() bool { return fs.failures() >= 1 })
	stop() // the crash
	if n := e.v.RekeyResps(); n != 0 {
		t.Fatalf("an hs.resp left before its batch was saved (%d)", n)
	}
	if e.v.Pending() == 0 {
		t.Fatal("the rekey was acknowledged without being saved")
	}
	if _, st := e.saved(); len(st.Awaiting) != 0 {
		t.Fatal("the failed save reached the file")
	}

	o2 := e.open(nil)
	stop2 := o2.run()
	defer stop2()
	eventually(t, "the rekey to complete", e.v.RekeyDone)
	if _, err := e.v.SendEvent("test.after", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	nextEvent(t, o2, "test.after")
	eventually(t, "the mailbox to drain", func() bool { return e.v.Pending() == 0 })
}

// TestSaveFailureBounded: while saves keep failing, the batch stays
// unacknowledged and is retried with a growing pause; no vault.status is
// sent beyond the one at start (each would add a response to the
// unacknowledged mailbox), and only the first failure and the recovery
// are logged. Once saving works the batch is acknowledged.
func TestSaveFailureBounded(t *testing.T) {
	e := newPaired(t)
	fs := &failingStore{}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") == 1 })
	eventually(t, "the status response to be saved", func() bool { return e.v.Pending() == 0 })
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "several failed saves", func() bool { return fs.failures() >= 4 })
	time.Sleep(300 * time.Millisecond)
	noEvent(t, o, "test.ping") // not handed over before it is saved
	if n := count(e.v.Received(), "vault.status"); n != 1 {
		t.Errorf("%d vault.status during the failure, want only the one at start", n)
	}
	if e.v.Pending() == 0 {
		t.Error("acknowledged without a save")
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	eventually(t, "the batch to be acknowledged", func() bool { return e.v.Pending() == 0 })
	nextEvent(t, o, "test.ping")
	noEvent(t, o, "test.ping") // delivered once although collected several times
	logs := e.log.String()
	if n := strings.Count(logs, "state not saved"); n != 1 {
		t.Errorf("failure logged %d times:\n%s", n, logs)
	}
	if n := strings.Count(logs, "state saved again"); n != 1 {
		t.Errorf("recovery logged %d times:\n%s", n, logs)
	}
	if b := backoff(time.Second, 30*time.Second, 1); b != time.Second {
		t.Errorf("backoff 1: %v", b)
	}
	if b := backoff(time.Second, 30*time.Second, 10); b != 30*time.Second {
		t.Errorf("backoff 10: %v", b)
	}
}

// TestStatusRetriedAtStart: a vault.status at start that cannot be sent
// is retried after a short pause, not after StatusEvery.
func TestStatusRetriedAtStart(t *testing.T) {
	e := newPaired(t)
	e.v.SetDepositError(&pairtest.RelayError{Status: 400, Code: "bad_request"})
	o := e.open(nil)
	stop := o.run()
	defer stop()
	time.Sleep(150 * time.Millisecond)
	if n := count(e.v.Received(), "vault.status"); n != 0 {
		t.Fatalf("%d vault.status got through", n)
	}
	e.v.SetDepositError(nil)
	eventually(t, "vault.status after the retry", func() bool { return count(e.v.Received(), "vault.status") == 1 })
}

// wipeFailStore fails Wipe while fail is set.
type wipeFailStore struct {
	Store
	fail bool
}

func (w *wipeFailStore) Wipe(r state.Resolver) error {
	if w.fail {
		return errors.New("read-only file system")
	}
	return w.Store.Wipe(r)
}

// TestUnlinkedWipeFails: the wipe fails: Run returns once with advice
// that is accurate for this build, the batch stays unacknowledged and
// the state file stays; the next process collects device.unlinked again
// and wipes.
func TestUnlinkedWipeFails(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o := e.open(func(s Store) Store { return &wipeFailStore{Store: s, fail: true} })
	err := o.runUntilEnd(t)
	var wf *wipeFailed
	if !errors.As(err, &wf) || errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(err.Error(), "Run `vettid-agent mcp` again to retry, or delete the state directory") {
		t.Errorf("advice: %v", err)
	}
	if strings.Contains(e.out.String(), TextUnlinked) {
		t.Error("said the keys were deleted")
	}
	if e.v.Pending() == 0 {
		t.Fatal("device.unlinked was acknowledged although the wipe failed")
	}
	if rec, _ := e.saved(); rec == nil {
		t.Fatal("the state file is gone although the wipe failed")
	}
	o2 := e.open(nil)
	if err := o2.runUntilEnd(t); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("second run: %v", err)
	}
	if rec, _ := e.saved(); rec != nil {
		t.Fatal("not wiped on the second run")
	}
}

// TestRoundOpenWhileSavesFail: refused token_revoked, and the saves keep
// failing, so the batch is never stored: as after a collect with no
// answer, a short batch proves nothing (§8.6), the round stays open and
// Run goes on, sending nothing; once a save works and DrainAfter has
// passed, it stops refused.
func TestRoundOpenWhileSavesFail(t *testing.T) {
	e := newPaired(t)
	e.v.RevokeTokens()
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	fs := &failingStore{fail: true}
	o := e.openOld(func(s Store) Store { fs.Store = s; return fs })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "three failed saves", func() bool { return fs.failures() >= 3 })
	select {
	case err := <-done:
		t.Fatalf("Run ended while the batch couldn't be stored: %v", err)
	default:
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	e.jump()
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) || !strings.Contains(e.out.String(), TextRefused) {
		t.Fatalf("Run: %v", err)
	}
}

// TestUnlinkedWipes: device.unlinked wipes the state file and the
// protector's key before the operator is told; Run ends with
// ErrUnlinked.
func TestUnlinkedWipes(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o := e.open(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v", err)
	}
	if rec, _ := e.saved(); rec != nil {
		t.Fatal("the state file is still there")
	}
	out := e.out.String()
	w, u := strings.Index(out, "[protector wiped]"), strings.Index(out, TextUnlinked)
	if w < 0 || u < 0 || w > u {
		t.Errorf("wipe and notice out of order:\n%s", out)
	}
	if e.v.Pending() != 0 {
		t.Error("device.unlinked was not acknowledged")
	}
}

// TestTokenRevokedStops: the relay answers the agent's deposits
// token_revoked and no device.unlinked comes: Run stops with the AG12
// text and nothing is wiped.
func TestTokenRevokedStops(t *testing.T) {
	e := newPaired(t)
	e.v.SetDepositError(&pairtest.RelayError{Status: 403, Code: "token_revoked"})
	o := e.openOld(nil)
	start := time.Now()
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	// The round settled, so the mailbox is proven read: no drain after it.
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("Run took %v to stop", took)
	}
	if !strings.Contains(e.out.String(), TextRefused) {
		t.Errorf("output:\n%s", e.out)
	}
	if strings.Contains(e.out.String(), "[protector wiped]") {
		t.Error("the protector was wiped")
	}
	rec, st := e.saved()
	if rec == nil || rec.Phase != pairing.PhasePaired || st.DeviceID != pairtest.DeviceID {
		t.Fatal("the state was changed")
	}
}

// TestTokenRevokedOnOutboxDeposit: the relay refuses token_revoked a
// deposit the client makes from its outbox inside Poll (the answer to
// relay.token.refresh), with no Send after it: Run stops with the AG12
// text and nothing is wiped.
func TestTokenRevokedOnOutboxDeposit(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "the status response to be saved", func() bool {
		return count(e.v.Received(), "vault.status") == 1 && e.v.Pending() == 0
	})
	e.v.SetDepositError(&pairtest.RelayError{Status: 403, Code: "token_revoked"})
	if _, err := e.v.SendEvent("relay.token.refresh", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(e.out.String(), TextRefused) {
		t.Errorf("output:\n%s", e.out)
	}
	if rec, st := e.saved(); rec == nil || rec.Phase != pairing.PhasePaired || st.DeviceID != pairtest.DeviceID {
		t.Fatal("the state was changed")
	}
}

// TestRefusedWithFailedSave: the client is refused in a Poll whose save
// fails (Poll returns the refusal joined to the save error, once): Run
// still stops with ErrRefused. The refusal is the
// client's own state, read after every Poll; here it is set directly.
func TestRefusedWithFailedSave(t *testing.T) {
	e := newPaired(t)
	var refused atomic.Bool
	old := deviceRefused
	deviceRefused = func(d *client.Device) error {
		if refused.Load() {
			return fmt.Errorf("%w: test", client.ErrRefused)
		}
		return old(d)
	}
	t.Cleanup(func() { deviceRefused = old })
	fs := &failingStore{}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "the status response to be saved", func() bool {
		return count(e.v.Received(), "vault.status") == 1 && e.v.Pending() == 0
	})
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a failed save", func() bool { return fs.failures() >= 1 })
	refused.Store(true)
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(e.out.String(), TextRefused) {
		t.Errorf("output:\n%s", e.out)
	}
}

// TestAccessReappliedAfterFailedSave: device.session.granted in a batch
// whose save fails is in every save tried, and in the record once a save
// succeeds; OnEvent gets it only then.
func TestAccessReappliedAfterFailedSave(t *testing.T) {
	e := newPaired(t)
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	if _, err := e.v.SendEvent("device.session.granted", granted("sess-2", exp)); err != nil {
		t.Fatal(err)
	}
	fs := &failingStore{fail: true}
	sp := &accessSpy{v: e.v}
	o := e.open(func(s Store) Store { fs.Store = s; sp.Store = fs; return sp })
	stop := o.run()
	eventually(t, "two failed saves", func() bool { return fs.failures() >= 2 })
	noEvent(t, o, "device.session.granted")
	sp.mu.Lock()
	tries := 0
	for _, s := range sp.saves {
		if strings.HasPrefix(s, "active/sess-2/") {
			tries++
		}
	}
	sp.mu.Unlock()
	if tries < 2 {
		t.Errorf("the grant was in %d of the failed saves, want each", tries)
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	nextEvent(t, o, "device.session.granted")
	stop()
	if rec, _ := e.saved(); rec.Access.State != pairing.AccessActive || rec.Access.SessionID != "sess-2" || !rec.Access.ExpiresAt.Equal(exp) {
		t.Errorf("file: %+v", rec.Access)
	}
}

// TestTokenRevokedThenUnlinked: refused, but device.unlinked waits in
// the mailbox: the connector keeps collecting, finds it and wipes.
func TestTokenRevokedThenUnlinked(t *testing.T) {
	e := newPaired(t)
	e.v.SetDepositError(&pairtest.RelayError{Status: 403, Code: "token_revoked"})
	if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o := e.open(nil) // also in the first DrainAfter: device.unlinked ends the round
	if err := o.runUntilEnd(t); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v", err)
	}
	if rec, _ := e.saved(); rec != nil {
		t.Fatal("not wiped")
	}
}

// TestRequestRefused: a Request whose deposit is refused token_revoked,
// with no newer token waiting, gets ErrRefused once the round settles.
func TestRequestRefused(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetDepositError(&pairtest.RelayError{Status: 403, Code: "token_revoked"})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Errorf("got %v", err)
	}
}

// TestIdentityRotationSaved: identity.rotate is followed and the vault's
// new ik is saved with the batch.
func TestIdentityRotationSaved(t *testing.T) {
	e := newPaired(t)
	nik, err := e.v.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	sp := &spyStore{}
	o := e.open(spy(sp))
	stop := o.run()
	defer stop()
	eventually(t, "the new ik to be saved", func() bool {
		st := sp.state(t)
		return st != nil && ed25519.PublicKey(st.Vault.IK).Equal(nik)
	})
}

// TestTokenRefreshAnswered: the vault's relay.token.refresh request is
// answered with a new standing token, deposited from the saved outbox
// after the batch was saved.
func TestTokenRefreshAnswered(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("relay.token.refresh", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	sp := &spyStore{}
	o := e.open(spy(sp))
	stop := o.run()
	defer stop()
	eventually(t, "the refresh answer", func() bool { return count(e.v.Received(), "relay.token.refresh") == 1 })
	st := sp.state(t)
	if st.IssuedExp.Before(time.Now().Add(29 * 24 * time.Hour)) {
		t.Errorf("issued token expiry %v not saved", st.IssuedExp)
	}
}

func TestNewRefusesUnpaired(t *testing.T) {
	for _, rec := range []*pairing.Record{nil,
		{Phase: pairing.PhaseWaiting, Deadline: time.Now(), Device: json.RawMessage(`{}`)},
		{Phase: pairing.PhasePaired, Device: json.RawMessage(`{"role":"agent"}`)}} {
		if _, err := New(Options{Record: rec}); !errors.Is(err, ErrNotPaired) {
			t.Errorf("%v: got %v", rec, err)
		}
	}
}

func TestErrCode(t *testing.T) {
	if got := sanitizeCode("tok\x1b[2J\nen_revoked"); got != "tok2Jen_revoked" {
		t.Errorf("got %q", got)
	}
	if got := errCode(errors.New("Get https://relay/v1/claim/secret: EOF")); got != "transport error" {
		t.Errorf("got %q", got)
	}
	// A send held back by an open round is no transport error.
	if got := errCode(client.ErrRoundOpen); got != "round open" {
		t.Errorf("got %q", got)
	}
}

// accessSpy notes the access saved with each record and how many
// messages were still unacknowledged at that moment.
type accessSpy struct {
	Store
	v     *pairtest.Vault
	mu    sync.Mutex
	saves []string
}

func (a *accessSpy) Save(b []byte) error {
	if r, err := pairing.DecodeRecord(b); err == nil {
		a.mu.Lock()
		a.saves = append(a.saves, fmt.Sprintf("%s/%s/%d", r.Access.State, r.Access.SessionID, a.v.Pending()))
		a.mu.Unlock()
	}
	return a.Store.Save(b)
}

func (a *accessSpy) has(prefix string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.saves {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func (a *accessSpy) first(prefix string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.saves {
		if strings.HasPrefix(s, prefix) {
			return s
		}
	}
	return ""
}

func granted(id string, exp time.Time) []byte {
	return []byte(`{"session_id":"` + id + `","expires_at":"` + exp.UTC().Format(time.RFC3339) + `"}`)
}

// TestAccessSavedWithBatch: device.session.granted is applied to the
// access session and saved in the save of its batch, while it is still
// unacknowledged; device.session.ended makes it none the same way.
func TestAccessSavedWithBatch(t *testing.T) {
	e := newPaired(t)
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	if _, err := e.v.SendEvent("device.session.granted", granted("sess-1", exp)); err != nil {
		t.Fatal(err)
	}
	sp := &accessSpy{v: e.v}
	o := e.open(func(s Store) Store { sp.Store = s; return sp })
	if a := o.conn.Access(); a.State != pairing.AccessUnknown {
		t.Fatalf("after pairing without a first session time: %+v", a)
	}
	stop := o.run()
	nextEvent(t, o, "device.session.granted")
	eventually(t, "the grant saved", func() bool { return sp.has("active/sess-1/") })
	if first := sp.first("active/sess-1/"); strings.HasSuffix(first, "/0") {
		t.Errorf("the grant was first saved with nothing unacknowledged (%s)", first)
	}
	if a := o.conn.Access(); a.SessionID != "sess-1" || !a.ExpiresAt.Equal(exp) {
		t.Errorf("access %+v", a)
	}
	if _, err := e.v.SendEvent("device.session.ended", []byte(`{"reason":"ended"}`)); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the end saved", func() bool { return sp.has("none//") })
	stop()
	if rec, _ := e.saved(); rec.Access.State != pairing.AccessNone {
		t.Errorf("file: %+v", rec.Access)
	}
}

// TestAccessReplayAfterCrash: the grant's batch is saved but never
// acknowledged (a crash before the acks); the next process starts with
// the saved session, and the replayed batch changes nothing.
func TestAccessReplayAfterCrash(t *testing.T) {
	e := newPaired(t)
	exp := time.Now().Add(time.Hour).Truncate(time.Second)
	e.v.SetFailAcks(true)
	if _, err := e.v.SendEvent("device.session.granted", granted("sess-2", exp)); err != nil {
		t.Fatal(err)
	}
	sp := &accessSpy{v: e.v}
	o := e.open(func(s Store) Store { sp.Store = s; return sp })
	stop := o.run()
	eventually(t, "the grant saved", func() bool { return sp.has("active/sess-2/") })
	stop()
	e.v.SetFailAcks(false)
	o2 := e.open(nil)
	if a := o2.conn.Access(); a.SessionID != "sess-2" || !a.ExpiresAt.Equal(exp) {
		t.Fatalf("restart: %+v", a)
	}
	stop2 := o2.run()
	defer stop2()
	eventually(t, "the replay acknowledged", func() bool { return e.v.Pending() == 0 })
	if a := o2.conn.Access(); a.SessionID != "sess-2" {
		t.Errorf("after replay: %+v", a)
	}
}

// TestAccessCrashBeforeSave: the grant's save fails and the process
// dies: the next process collects the grant again and saves it.
func TestAccessCrashBeforeSave(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("device.session.granted", granted("sess-3", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	fs := &failingStore{fail: true}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	stop := o.run()
	eventually(t, "a failed save", func() bool { return fs.failures() >= 1 })
	stop()
	if rec, _ := e.saved(); rec.Access.State != pairing.AccessUnknown {
		t.Fatal("the failed save reached the file")
	}
	sp := &accessSpy{v: e.v}
	o2 := e.open(func(s Store) Store { sp.Store = s; return sp })
	stop2 := o2.run()
	defer stop2()
	eventually(t, "the grant saved on the second run", func() bool { return sp.has("active/sess-3/") })
}

// TestCompareAndSetAccessSaved: what internal/access learns from a
// probe is saved with the next batch.
func TestCompareAndSetAccessSaved(t *testing.T) {
	e := newPaired(t)
	sp := &accessSpy{v: e.v}
	o := e.open(func(s Store) Store { sp.Store = s; return sp })
	cur := o.conn.Access() // unknown: paired without a first session time
	probed := pairing.Access{State: pairing.AccessActive}
	if o.conn.CompareAndSetAccess(pairing.Access{State: pairing.AccessActive, SessionID: "x"}, probed) {
		t.Fatal("set although the session was not the one compared")
	}
	if o.conn.CompareAndSetAccess(cur, pairing.Access{State: "bogus"}) {
		t.Fatal("set an invalid value")
	}
	if !o.conn.CompareAndSetAccess(cur, probed) {
		t.Fatal("not set")
	}
	stop := o.run()
	defer stop()
	eventually(t, "saved", func() bool { return sp.has("active//") })
}

func TestParseGranted(t *testing.T) {
	if a, ok := ParseGranted(granted("x", time.Unix(1790856600, 0))); !ok || a.SessionID != "x" || a.ExpiresAt.Unix() != 1790856600 {
		t.Errorf("%+v %v", a, ok)
	}
	for _, b := range []string{`{}`, `{"session_id":"x"}`, `{"session_id":"","expires_at":"2026-10-01T12:00:00Z"}`, `{"session_id":"x","expires_at":"soon"}`, `[]`} {
		if _, ok := ParseGranted(json.RawMessage(b)); ok {
			t.Errorf("%s accepted", b)
		}
	}
}

// TestOnStatus: each vault.status's owner check reaches OnStatus, with
// the number NumberStatus gave it before it was sent: the number counts
// the vault.status the vault had received when it was taken, so one
// taken after the send would count its own.
func TestOnStatus(t *testing.T) {
	e := newPaired(t)
	got := make(chan string, 4)
	gotN := make(chan uint64, 4)
	s, err := state.Open(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.Load(e.resolve)
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := pairing.DecodeRecord(raw)
	c, err := New(Options{Store: s, Resolve: e.resolve, Record: rec, HTTP: e.v.HTTPClient(), PollWait: 10 * time.Millisecond,
		NumberStatus: func() uint64 { return 41 + uint64(slices.Index(e.v.Received(), "vault.status")+1) },
		OnStatus:     func(n uint64, oc string) { gotN <- n; got <- oc }})
	if err != nil {
		t.Fatal(err)
	}
	o := &opened{store: s, conn: c, rec: rec}
	stop := o.run()
	defer stop()
	select {
	case oc := <-got:
		if oc != "ok" {
			t.Errorf("owner check %q", oc)
		}
		if n := <-gotN; n != 41 {
			t.Errorf("numbered %d, want NumberStatus's 41", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no OnStatus")
	}
}

// TestGrantedThenEndedOneBatch: a grant and the end of that session in
// one batch save none, and the grant is never saved on its own.
func TestGrantedThenEndedOneBatch(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("device.session.granted", granted("sess-4", time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := e.v.SendEvent("device.session.ended", []byte(`{"reason":"ended"}`)); err != nil {
		t.Fatal(err)
	}
	sp := &accessSpy{v: e.v}
	o := e.open(func(s Store) Store { sp.Store = s; return sp })
	stop := o.run()
	nextEvent(t, o, "device.session.ended")
	eventually(t, "the batch acknowledged", func() bool { return e.v.Pending() == 0 })
	stop()
	if sp.has("active/sess-4/") {
		t.Errorf("the grant was saved on its own: %v", sp.saves)
	}
	if rec, _ := e.saved(); rec.Access.State != pairing.AccessNone {
		t.Errorf("saved %+v", rec.Access)
	}
}

// TestRequestWithID: a retransmission goes out under the caller's
// inner id; a call still waiting under that id ends with ErrSuperseded
// and the latest one takes the response. An id that is not a ULID is
// refused before anything is sent.
func TestRequestWithID(t *testing.T) {
	e := newPaired(t)
	var mu sync.Mutex
	var ids []string
	e.v.SetOnRequest(func(id, typ string, body []byte) {
		if typ == "test.req" {
			mu.Lock()
			ids = append(ids, id)
			mu.Unlock()
		}
	})
	o := e.open(nil)
	stop := o.run()
	defer stop()
	if _, err := o.conn.RequestWithID(context.Background(), "not-a-ulid", "test.req", json.RawMessage(`{}`)); err == nil {
		t.Fatal("a malformed id was accepted")
	}
	id, err := o.conn.NewID()
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := o.conn.RequestWithID(context.Background(), id, "test.req", json.RawMessage(`{}`))
		first <- err
	}()
	sent := func(n int) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return len(ids) == n }
	}
	eventually(t, "the first copy", sent(1))
	second := make(chan *Response, 1)
	go func() {
		r, err := o.conn.RequestWithID(context.Background(), id, "test.req", json.RawMessage(`{}`))
		if err != nil {
			t.Error(err)
		}
		second <- r
	}()
	select {
	case err := <-first:
		if !errors.Is(err, ErrSuperseded) {
			t.Fatalf("first: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the first call was not superseded")
	}
	eventually(t, "the second copy", sent(2))
	mu.Lock()
	if ids[0] != id || ids[1] != id {
		t.Errorf("ids: %v, want %s", ids, id)
	}
	mu.Unlock()
	if _, err := e.v.SendResponse(id, "test.req", []byte(`{"x":1}`), ""); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-second:
		if r == nil || !r.OK || string(r.Body) != `{"x":1}` {
			t.Fatalf("second: %+v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no response")
	}
}

// TestUnmatchedResponseZeroed: a response nobody waits for (its caller
// gave up, or no request of this connection has its id) may carry a
// secret value; dispatch zeroes its body instead of leaving it to the
// garbage collector.
func TestUnmatchedResponseZeroed(t *testing.T) {
	e := newPaired(t)
	var mu sync.Mutex
	var dropped [][]byte
	old := dropResponse
	dropResponse = func(b []byte) {
		old(b) // zeroed before the test can see it
		mu.Lock()
		dropped = append(dropped, b)
		mu.Unlock()
	}
	t.Cleanup(func() { dropResponse = old })
	o := e.open(nil)
	stop := o.run()
	defer stop()
	id, err := o.conn.NewID()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	gone := make(chan error, 1)
	go func() {
		_, err := o.conn.RequestWithID(ctx, id, "test.req", json.RawMessage(`{}`))
		gone <- err
	}()
	eventually(t, "the request", func() bool { return count(e.v.Received(), "test.req") == 1 })
	cancel()
	if err := <-gone; !errors.Is(err, context.Canceled) {
		t.Fatalf("RequestWithID: %v", err)
	}
	const value = `{"value":"s3cr3t-Unmatched-42"}`
	if _, err := e.v.SendResponse(id, "test.req", []byte(value), ""); err != nil {
		t.Fatal(err)
	}
	other, _ := o.conn.NewID()
	if _, err := e.v.SendResponse(other, "test.req", []byte(value), ""); err != nil {
		t.Fatal(err)
	}
	// The vault.status responses are zeroed through dropResponse too;
	// the two test responses are the ones of the value's size.
	ours := func() (n int) {
		for _, b := range dropped {
			if len(b) == len(value) {
				n++
			}
		}
		return n
	}
	eventually(t, "both responses dropped", func() bool { mu.Lock(); defer mu.Unlock(); return ours() == 2 })
	mu.Lock()
	defer mu.Unlock()
	for _, b := range dropped {
		if len(bytes.Trim(b, "\x00")) != 0 {
			t.Errorf("a dropped body was not zeroed (%d bytes)", len(b))
		}
	}
	if strings.Contains(e.out.String(), "s3cr3t") || strings.Contains(e.log.String(), "s3cr3t") {
		t.Error("the value reached the output or the log")
	}
}

// TestCallGivenUp: the race between a caller giving up and its response
// arriving. A response that reached the call before the caller gave up
// is zeroed by giveUp; one that arrives after is refused by deliver, and
// the dispatcher drops (zeroes) it.
func TestCallGivenUp(t *testing.T) {
	value := func() *Response { return &Response{OK: true, Body: json.RawMessage(`{"value":"s3cr3t"}`)} }
	zero := func(b []byte) bool { return len(b) > 0 && len(bytes.Trim(b, "\x00")) == 0 }

	before := &call{done: make(chan result, 1)}
	r := value()
	if !before.deliver(r) {
		t.Fatal("deliver to a waiting caller refused")
	}
	before.giveUp()
	if !zero(r.Body) {
		t.Errorf("a response that reached a caller who gave up was not zeroed: %q", r.Body)
	}

	after := &call{done: make(chan result, 1)}
	after.giveUp()
	r = value()
	if after.deliver(r) {
		t.Fatal("delivered to a caller who gave up")
	}
	if len(after.done) != 0 {
		t.Error("a response was queued for a caller who gave up")
	}
}

// TestRequestGivesUp: a caller whose context ends after its call was
// taken marks the call gone, so a response arriving afterwards is not
// queued for it but dropped by the dispatcher.
func TestRequestGivesUp(t *testing.T) {
	c := &Conn{calls: make(chan *call), stopped: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := c.request(ctx, "", "test.req", json.RawMessage(`{}`))
		errc <- err
	}()
	cl := <-c.calls
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("request: %v", err)
	}
	if cl.deliver(&Response{OK: true, Body: json.RawMessage(`{"value":"s3cr3t"}`)}) {
		t.Fatal("delivered to a caller who gave up")
	}
}

// TestHandResponse: every response is handed over or zeroed. The body
// checked is the decrypted inner's own, not a copy.
func TestHandResponse(t *testing.T) {
	var logs syncBuf
	c := &Conn{log: slog.New(slog.NewTextHandler(&logs, nil)), pending: map[string]*call{}}
	zero := func(b []byte) bool { return len(b) > 0 && len(bytes.Trim(b, "\x00")) == 0 }
	inner := func(re string) *envelope.Inner {
		return &envelope.Inner{ID: "r-" + re, Type: "test.req", Re: re, Status: envelope.StatusOK, Body: json.RawMessage(`{"value":"s3cr3t"}`)}
	}

	waiting := &call{done: make(chan result, 1)}
	c.pending["w"] = waiting
	in := inner("w")
	c.handResponse(in)
	if zero(in.Body) || len(waiting.done) != 1 {
		t.Error("a response for a waiting caller was not handed over intact")
	}

	gone := &call{done: make(chan result, 1)}
	gone.giveUp()
	c.pending["g"] = gone
	in = inner("g")
	c.handResponse(in)
	if !zero(in.Body) || len(gone.done) != 0 {
		t.Errorf("a response for a caller who gave up was not zeroed: %q", in.Body)
	}

	in = inner("unknown")
	c.handResponse(in)
	if !zero(in.Body) {
		t.Errorf("a response nobody asked for was not zeroed: %q", in.Body)
	}

	c.statusID = "s"
	in = inner("s")
	in.Body = json.RawMessage(`{"owner_check":{"state":"held"}}`)
	c.handResponse(in)
	if c.ownerCheck != "held" || !zero(in.Body) || c.statusID != "" {
		t.Errorf("status response: owner check %q, body %q", c.ownerCheck, in.Body)
	}
	if strings.Contains(logs.String(), "s3cr3t") {
		t.Error("the value reached the log")
	}
}

// collects counts the collects the fake relay has served.
func collects(v *pairtest.Vault) int {
	n := 0
	for _, r := range v.Requests() {
		if r == "GET /v1/mailbox" {
			n++
		}
	}
	return n
}

// TestClockSuspect: a relay that refuses this computer's timestamps
// (401 timestamp_stale, RELAY-PROTOCOL §4.1) makes ClockSuspect true; a
// failure of another kind leaves it so; the first collect or send that
// succeeds clears it.
func TestClockSuspect(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	if o.conn.ClockSuspect() {
		t.Fatal("suspect before any refusal")
	}
	// Only timestamp_stale sets it: a 503 and a 401 of another code
	// don't.
	for _, re := range []*pairtest.RelayError{{Status: 503, Code: "unavailable"}, {Status: 401, Code: "signature_invalid"}} {
		e.v.SetCollectError(re)
		e.v.SetDepositError(re)
		line := fmt.Sprintf("relay HTTP %d %s", re.Status, re.Code)
		n := collects(e.v)
		eventually(t, line+": two more collects", func() bool { return collects(e.v) >= n+2 })
		if o.conn.ClockSuspect() {
			t.Fatalf("%s set the suspicion", line)
		}
	}
	stale := &pairtest.RelayError{Status: 401, Code: "timestamp_stale"}
	e.v.SetCollectError(stale)
	e.v.SetDepositError(stale)
	eventually(t, "the clock suspected", o.conn.ClockSuspect)

	other := &pairtest.RelayError{Status: 503, Code: "unavailable"}
	e.v.SetCollectError(other)
	e.v.SetDepositError(other)
	n := collects(e.v)
	eventually(t, "two collects refused 503", func() bool { return collects(e.v) >= n+2 })
	if !o.conn.ClockSuspect() {
		t.Fatal("a 503 cleared the suspicion")
	}

	e.v.SetCollectError(nil)
	e.v.SetDepositError(nil)
	eventually(t, "the suspicion cleared", func() bool { return !o.conn.ClockSuspect() })
}

// TestClockSuspectSends: with every collect failing 503 (which neither
// sets nor clears ClockSuspect), a send refused timestamp_stale sets it
// and a send the relay accepts clears it.
func TestClockSuspectSends(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable"})
	e.v.SetDepositError(&pairtest.RelayError{Status: 401, Code: "timestamp_stale"})
	// A request waits for its answer, which no collect brings, so it runs
	// in the background, long enough for Run to take and send it.
	request := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		t.Cleanup(cancel)
		go func() { _, _ = o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)) }()
	}
	request()
	eventually(t, "the clock suspected", o.conn.ClockSuspect)
	e.v.SetDepositError(nil)
	request()
	eventually(t, "the suspicion cleared", func() bool { return !o.conn.ClockSuspect() })
}

// TestClockSuspectStatusClears: with every collect failing 503, the
// vault.status the connector sends on its own sets ClockSuspect when the
// relay refuses it timestamp_stale, and clears it once one is accepted.
func TestClockSuspectStatusClears(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	o.conn.o.StatusEvery = 50 * time.Millisecond // a vault.status every 50 ms
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable"})
	e.v.SetDepositError(&pairtest.RelayError{Status: 401, Code: "timestamp_stale"})
	eventually(t, "the clock suspected", o.conn.ClockSuspect)
	e.v.SetDepositError(nil)
	eventually(t, "the suspicion cleared", func() bool { return !o.conn.ClockSuspect() })
}

// TestCollectLogBounded: while every collect is refused timestamp_stale,
// one warning carries the code and the reason clock_wrong; a reminder
// comes at most every collectLogEvery, with the count; a collect that
// works again says after how many failures.
func TestCollectLogBounded(t *testing.T) {
	old := collectLogEvery
	collectLogEvery = 300 * time.Millisecond
	t.Cleanup(func() { collectLogEvery = old })
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "a first contact", func() bool { return !o.conn.LastContact().IsZero() })
	start := time.Now()
	n := collects(e.v)
	e.v.SetCollectError(&pairtest.RelayError{Status: 401, Code: "timestamp_stale"})
	eventually(t, "20 collects refused", func() bool { return collects(e.v) >= n+20 })
	elapsed := time.Since(start)
	logs := e.log.String()
	first := strings.Count(logs, "collect failed")
	reminders := strings.Count(logs, "collect still failing")
	if first != 1 || !strings.Contains(logs, `msg="collect failed" err="relay HTTP 401 timestamp_stale" reason=clock_wrong`) {
		t.Errorf("%d first warnings; log:\n%s", first, logs)
	}
	if max := int(elapsed/collectLogEvery) + 1; reminders > max {
		t.Errorf("%d reminders in %v, at most %d", reminders, elapsed, max)
	}
	eventually(t, "a reminder with the count", func() bool {
		return strings.Contains(e.log.String(), `msg="collect still failing" err="relay HTTP 401 timestamp_stale" failures=`)
	})
	e.v.SetCollectError(nil)
	eventually(t, "the recovery logged", func() bool { return strings.Contains(e.log.String(), `msg="collect works again" after_failures=`) })
}

// TestSendFailedSessionEnding: a send cut short by the end of Run's
// context is not warned about; a relay's refusal is, with its code and
// the clock reason.
func TestSendFailedSessionEnding(t *testing.T) {
	var logs syncBuf
	c := &Conn{log: slog.New(slog.NewTextHandler(&logs, nil)), pending: map[string]*call{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.sendFailed(ctx, fmt.Errorf("deposit: %w", context.Canceled))
	if strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("a send cut short by the session's end was warned about:\n%s", logs.String())
	}
	c.sendFailed(context.Background(), &relayclient.Error{Status: 401, Code: "timestamp_stale"})
	if !strings.Contains(logs.String(), `level=WARN msg="send failed" err="relay HTTP 401 timestamp_stale" reason=clock_wrong`) {
		t.Errorf("a refused send:\n%s", logs.String())
	}
	// A cancelled send while the session goes on is still a failure.
	c.sendFailed(context.Background(), context.Canceled)
	if strings.Count(logs.String(), "level=WARN") != 2 {
		t.Errorf("a cancelled send with the session running:\n%s", logs.String())
	}
}

// TestCollectLogAlternatingCodes: collects failing with codes that
// alternate are each warned about once, then reminded at most every
// collectLogEvery.
func TestCollectLogAlternatingCodes(t *testing.T) {
	var logs syncBuf
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	c := &Conn{log: slog.New(slog.NewTextHandler(&logs, nil)), pending: map[string]*call{}, o: Options{Now: func() time.Time { return now }}}
	errs := []error{&relayclient.Error{Status: 401, Code: "timestamp_stale"}, errors.New("dial: refused")}
	for i := 0; i < 120; i++ { // two minutes, a collect a second
		c.collectFailed(errs[i%2])
		now = now.Add(time.Second)
	}
	// Each code once, and one reminder at 60 s.
	if n, first := strings.Count(logs.String(), "level=WARN"), strings.Count(logs.String(), `msg="collect failed"`); n != 3 || first != 2 {
		t.Errorf("%d warnings (%d first) for 120 failures over two minutes, want 3 (2 first):\n%s", n, first, logs.String())
	}
}

// TestCollectLogEpisodes: a recovery ends the episode, so the next
// failure warns again; only timestamp_stale carries reason=clock_wrong.
func TestCollectLogEpisodes(t *testing.T) {
	var logs syncBuf
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	c := &Conn{log: slog.New(slog.NewTextHandler(&logs, nil)), pending: map[string]*call{}, o: Options{Now: func() time.Time { return now }}}
	transport := errors.New("dial: refused")
	c.collectFailed(transport)
	c.collectFailed(transport)
	c.collectOK()
	c.collectOK()
	c.collectFailed(transport)
	out := logs.String()
	if n := strings.Count(out, `msg="collect failed"`); n != 2 {
		t.Errorf("%d first warnings over two episodes, want 2:\n%s", n, out)
	}
	if n := strings.Count(out, `msg="collect works again" after_failures=2`); n != 1 || strings.Count(out, "works again") != 1 {
		t.Errorf("recoveries logged:\n%s", out)
	}
	if strings.Contains(out, "reason=") {
		t.Errorf("a transport error carries a reason:\n%s", out)
	}
}

// TestRoundInTheFirstDrainAfter: refused token_revoked right after a start,
// with no newer token: the round stays open (§8.6 step 4), Run goes on
// without the refused text, and a request fails at once as not
// reachable, not refused, with nothing deposited; after DrainAfter Run
// stops refused.
func TestRoundInTheFirstDrainAfter(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.RevokeTokens()
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRoundOpen) || errors.Is(err, ErrRefused) {
		t.Fatalf("Request: %v, want ErrRoundOpen", err)
	}
	refused := e.v.DepositsRefused()
	t0 := time.Now()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRoundOpen) {
		t.Fatalf("second Request: %v, want ErrRoundOpen", err)
	}
	// It arrived while the round was open: failed at once, not after the
	// next Poll (which pauses about a second in a round).
	if took := time.Since(t0); took > 700*time.Millisecond {
		t.Errorf("the second Request took %v", took)
	}
	if n := e.v.DepositsRefused(); n != refused {
		t.Errorf("%d deposits tried while the round was open", n-refused)
	}
	time.Sleep(500 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Run ended in the first DrainAfter: %v", err)
	default:
	}
	if strings.Contains(e.out.String(), TextRefused) {
		t.Error("refused text in the first DrainAfter")
	}
	e.jump()
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) || !strings.Contains(e.out.String(), TextRefused) {
		t.Fatalf("Run: %v", err)
	}
}

// TestRoundNewerTokenRequestGoesOnceMore: the vault's cap revoked the held
// token and a newer one waits in the mailbox: a request's refused deposit
// goes once more after the next Poll, under the newer token, and is
// answered; Run goes on, not refused.
func TestRoundNewerTokenRequestGoesOnceMore(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	// The newer token reaches the mailbox as the request's deposit is
	// refused, so the request meets the refusal first.
	var issued sync.Once
	e.v.SetOnRevoked(func() {
		issued.Do(func() {
			if err := e.v.IssueToken(); err != nil {
				t.Error(err)
			}
		})
	})
	e.v.RevokeTokens()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before := count(e.v.Received(), "vault.status")
	if _, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Request: %v", err)
	}
	if e.v.DepositsRefused() < 1 || count(e.v.Received(), "vault.status") != before+1 {
		t.Fatalf("refused %d, received %d status requests (before %d)", e.v.DepositsRefused(), count(e.v.Received(), "vault.status"), before)
	}
	if strings.Contains(e.out.String(), TextRefused) {
		t.Error("refused text")
	}
}

// refusedRecord runs a connector until it is refused (the round settles),
// so that the refusal is in its saved state.
func refusedRecord(t *testing.T, e *env) {
	t.Helper()
	e.v.RevokeTokens()
	o := e.openOld(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("first run: %v", err)
	}
	e.out.Reset()
}

// TestStartedRefusedDrainsThenStops: started with a refusal kept from an
// earlier run, the connector sends nothing (a request is refused at
// once) and collects for DrainAfter from its start, then stops with the
// refused text.
func TestStartedRefusedDrainsThenStops(t *testing.T) {
	e := newPaired(t)
	refusedRecord(t, e)
	o := e.open(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	refused := e.v.DepositsRefused()
	rctx, rcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer rcancel()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request: %v, want ErrRefused", err)
	}
	c0 := collects(e.v)
	eventually(t, "collects in the drain", func() bool { return collects(e.v) > c0+2 })
	select {
	case err := <-done:
		t.Fatalf("Run ended before DrainAfter: %v", err)
	default:
	}
	if n := e.v.DepositsRefused(); n != refused {
		t.Errorf("%d deposits tried by a refused connector", n-refused)
	}
	e.jump()
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) || !strings.Contains(e.out.String(), TextRefused) {
		t.Fatalf("Run: %v", err)
	}
}

// TestStartedRefusedClearedByALaterToken: started refused, a later token
// from the vault clears the refusal: Run goes on and reads the vault's
// state again (vault.status), without the refused text.
func TestStartedRefusedClearedByALaterToken(t *testing.T) {
	e := newPaired(t)
	refusedRecord(t, e)
	if err := e.v.IssueToken(); err != nil {
		t.Fatal(err)
	}
	before := count(e.v.Received(), "vault.status")
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status after the refusal cleared", func() bool { return count(e.v.Received(), "vault.status") > before })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := o.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Request: %v", err)
	}
	if strings.Contains(e.out.String(), TextRefused) {
		t.Error("refused text")
	}
}

// TestStartedRefusedThenUnlinked: started refused, device.unlinked in the
// mailbox ends the pairing: wiped, ErrUnlinked.
func TestStartedRefusedThenUnlinked(t *testing.T) {
	e := newPaired(t)
	refusedRecord(t, e)
	if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o := e.open(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v", err)
	}
	if rec, _ := e.saved(); rec != nil {
		t.Fatal("not wiped")
	}
}

// TestRoundOneMoreTryRefused: the newer token waiting in the mailbox is
// refused too: the request's once more is refused at once (§8.6), the
// request gets ErrRefused, and Run stops refused at once, though still in
// its first DrainAfter.
func TestRoundOneMoreTryRefused(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	var issued sync.Once
	e.v.SetOnRevoked(func() {
		issued.Do(func() {
			if err := e.v.IssueToken(); err != nil {
				t.Error(err)
			}
			e.v.RevokeTokens()
		})
	})
	e.v.RevokeTokens()
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request: %v, want ErrRefused", err)
	}
	if n := e.v.DepositsRefused(); n != 2 {
		t.Errorf("%d deposits refused, want 2 (the request and its once more)", n)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrRefused) || !strings.Contains(e.out.String(), TextRefused) {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on after the once more was refused")
	}
	o.store.Close()
}

// TestRefusedWhileWaiting: a request the relay took and that waits for
// the vault's answer when the round settles ends at once as
// ErrRefusedAfterSend (it may have been carried out); one whose deposit
// was refused gets the plain ErrRefused.
func TestRefusedWhileWaiting(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLocked(true) // deposits are taken, not answered
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
		first <- err
	}()
	eventually(t, "the first request deposited", func() bool { return strings.Contains(e.log.String(), "msg=sent type=test.req") })
	e.v.RevokeTokens()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRefused) || errors.Is(err, ErrRefusedAfterSend) {
		t.Fatalf("the refused request: %v, want the plain ErrRefused", err)
	}
	if err := <-first; !errors.Is(err, ErrRefusedAfterSend) {
		t.Fatalf("the waiting request: %v, want ErrRefusedAfterSend", err)
	}
}

// TestDepositUnanswered: a deposit whose connection breaks without an
// answer fails as ErrUnanswered (the relay may have taken it).
func TestDepositUnanswered(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetDropDeposits(true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`)); !errors.Is(err, ErrUnanswered) {
		t.Fatalf("Request: %v, want ErrUnanswered", err)
	}
}
