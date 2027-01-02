package pairing

import (
	"context"
	"errors"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/paircode"
)

// The derivations are shared across tests (pairtest.Tag and X): Argon2id
// at full cost is slow under the race detector. TestShortCodeFreesMemory
// runs the real ones.
func TestMain(m *testing.M) {
	codeTag, codeX = pairtest.Tag, pairtest.X
	os.Exit(m.Run())
}

// With the real derivations: after a tag the 256 MiB block is given
// back before the memory is read again for the redeem, and the vector
// redeems.
func TestShortCodeFreesMemory(t *testing.T) {
	oldTag, oldX := codeTag, codeX
	codeTag, codeX = paircode.Tag, paircode.X
	t.Cleanup(func() { codeTag, codeX = oldTag, oldX })
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	r := vectorRedeemer(t, v, f)
	var reads atomic.Int32
	var heap atomic.Uint64
	r.freeMemory = func() (uint64, bool) {
		if reads.Add(1) == 2 {
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			heap.Store(ms.HeapAlloc)
		}
		return 1 << 34, true
	}
	if _, err := r.redeem(context.Background(), vectorCode(t, v.Code)); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if reads.Load() != 2 {
		t.Fatalf("%d memory reads", reads.Load())
	}
	if h := heap.Load(); h >= 64<<20 {
		t.Errorf("%d MiB in use before the redeem", h>>20)
	}
	// And x's block, after the redeem.
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if ms.HeapAlloc >= 64<<20 {
		t.Errorf("%d MiB in use after the redeem", ms.HeapAlloc>>20)
	}
}

// A SAS that does not format is "didn't work" after a short code (the
// run's short flag set by the redeem), and its own error after a link.
func TestPairSASUnformattedShort(t *testing.T) {
	old := formatSAS
	formatSAS = func(string) (string, error) { return "", errors.New("the SAS does not format") }
	t.Cleanup(func() { formatSAS = old })
	e := newEnv(t)
	if err := e.pair(context.Background(), e.shortCode(""), shortOpts(e, "example.com")); !errors.Is(err, ErrCodeDidntWork) {
		t.Errorf("short code: %v", err)
	}
	if r, _ := e.record(); r != nil {
		t.Errorf("short code: a record was left (phase %s)", r.Phase)
	}
	e = newEnv(t)
	if err := e.pair(context.Background(), e.code(invite.KindAgent, time.Minute), nil); err == nil || errors.Is(err, ErrCodeDidntWork) || !strings.Contains(err.Error(), "does not format") {
		t.Errorf("link: %v", err)
	}
}

// The memory asked for is the block and room beside it: free memory of
// the block's size and a little more is not enough, and nothing is
// redeemed.
func TestShortCodeMemoryRoom(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	r := vectorRedeemer(t, v, f)
	r.freeMemory = func() (uint64, bool) { return codeMemory + 32<<20, true }
	_, err := r.redeem(context.Background(), vectorCode(t, v.Code))
	checkOutcome(t, err, ErrCodeMemory)
	if f.redeems.Load() != 0 {
		t.Errorf("%d redeems", f.redeems.Load())
	}
}

// A redeem answer past maxRedeemAnswer is "didn't work", though it is a
// valid claim followed by white space, and is not read to its end.
func TestShortCodeRedeemOversized(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	pad := strings.Repeat(" ", 1<<20)
	whole := make(chan bool, 1)
	f.redeem = func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		// The claim, then white space: any prefix past the claim reads.
		_, err := w.Write([]byte(`{"claim_id":"` + v.ClaimID + `","salt":"` + v.SCB64 + `","blob":"` + v.BlobB64 + `"}`))
		for i := 0; i < 64 && err == nil; i++ {
			_, err = w.Write([]byte(pad))
		}
		whole <- err == nil
	}
	_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
	checkOutcome(t, err, ErrCodeDidntWork)
	if f.redeems.Load() != 1 {
		t.Fatalf("%d redeems", f.redeems.Load())
	}
	select {
	case w := <-whole:
		if w {
			t.Error("the whole 64 MiB answer was read")
		}
	case <-time.After(time.Minute):
		t.Fatal("the relay's answer never ended")
	}
}

// A connection closed before the salts answer's headers is the relay
// text, and nothing is redeemed.
func TestShortCodeSaltsNetworkError(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	f.salts = func(w http.ResponseWriter) {
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			c.Close()
		}
	}
	_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
	checkOutcome(t, err, ErrCodeRelay)
	if f.redeems.Load() != 0 {
		t.Errorf("%d redeems", f.redeems.Load())
	}
}

// The wait's last case, an error the client gives other than a
// rejection or the end of the wait (here ErrClosed: the envelope refuses
// a device.paired body that does not read, so the fake vault cannot send
// one), is "didn't work" after a short code, and the link's text
// otherwise.
func TestWaitOtherErrorShort(t *testing.T) {
	e := newEnv(t)
	s := e.open()
	defer s.Close()
	o := e.options(s, "")
	o.Now = time.Now
	for _, short := range []bool{true, false} {
		r := &run{o: o, short: short}
		d, err := client.New(context.Background(), r.clientConfig(client.Config{Role: "agent", RelayURL: e.v.URL()}))
		if err != nil {
			t.Fatal(err)
		}
		d.Close()
		err = r.wait(context.Background(), d, &Record{Phase: PhaseWaiting, Deadline: time.Now().Add(time.Minute)})
		if got := errors.Is(err, ErrCodeDidntWork); got != short || err == nil {
			t.Errorf("short %v: %v", short, err)
		}
	}
}

// After a redeem, a failure to save the state keeps its own text, not
// "didn't work".
func TestPairShortCodeSaveFails(t *testing.T) {
	e := newEnv(t)
	withFailingStore(t, &failingStore{failAt: 1, failErr: errors.New("disk full")})
	err := e.pair(context.Background(), e.shortCode(""), shortOpts(e, "example.com"))
	if err == nil || errors.Is(err, ErrCodeDidntWork) || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Pair: %v", err)
	}
	if n := e.v.Redeems(); n != 1 {
		t.Errorf("%d redeems", n)
	}
}

// After a redeem, the wait's outcomes and a failed save keep the texts
// they have for a link (AGENT-PLAN §4.3 as amended): a rejection, the
// time running out, an approval whose state can't be saved, and a failed
// save of the waiting state.
func TestPairShortCodeKeepsLinkTexts(t *testing.T) {
	t.Run("rejected", func(t *testing.T) {
		e := newEnv(t)
		e.v.SetDecide(func(string) pairtest.Decision { return pairtest.Reject })
		err := e.pair(context.Background(), e.shortCode(""), shortOpts(e, "example.com"))
		if !errors.Is(err, ErrRejected) || err.Error() != TextRejected {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("timed out", func(t *testing.T) {
		e := newEnv(t)
		Window = 3 * time.Second // newEnv restores it
		e.v.SetDecide(func(string) pairtest.Decision { return pairtest.Hold })
		err := e.pair(context.Background(), e.shortCode(""), shortOpts(e, "example.com"))
		if !errors.Is(err, ErrExpired) || err.Error() != TextExpired {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("approved, not saved", func(t *testing.T) {
		e := newEnv(t)
		// Writes: 1 started, 2 the hs.resp batch, 3 waiting, 4 and 5 the
		// device.paired batch (both fail).
		withFailingStore(t, &failingStore{failAt: 4, failErr: errors.New("disk full")})
		err := e.pair(context.Background(), e.shortCode(""), shortOpts(e, "example.com"))
		if err == nil || errors.Is(err, ErrCodeDidntWork) || !strings.Contains(err.Error(), "Unlink the agent on your phone") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("waiting not saved", func(t *testing.T) {
		e := newEnv(t)
		// Write 3 is the waiting state's save (write 2, the hs.resp batch,
		// is retried by the client until the window ends).
		withFailingStore(t, &failingStore{failAt: 3, times: 1, failErr: errors.New("disk full")})
		err := e.pair(context.Background(), e.shortCode(""), shortOpts(e, "example.com"))
		if err == nil || errors.Is(err, ErrCodeDidntWork) || !strings.Contains(err.Error(), "the pairing state could not be saved: disk full") {
			t.Fatalf("got %v", err)
		}
	})
}
