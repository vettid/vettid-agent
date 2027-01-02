package vaultconn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/client"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
)

// TestRoundLostAnswerMarked: the relay takes a deposit and its answer is
// lost; the relay client sends it again, and by then the token is revoked
// with no newer one. The call ends as an open round marked ErrDeposited
// (VaultMayHave), not as a request never sent, and the vault got it once.
func TestRoundLostAnswerMarked(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, "test.req", e.v.RevokeTokens)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRoundOpen) || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrRoundOpen marked ErrDeposited", err)
	}
	if n := count(e.v.Received(), "test.req"); n != 1 {
		t.Fatalf("the vault got %d copies, want 1", n)
	}
}

// TestRoundLostAnswerThenSettled: as TestRoundLostAnswerMarked, but the
// connector has run for DrainAfter already, so the Poll after the refusal
// settles the round: the call held for its once more ends refused after
// send ("may have been carried out"), not plainly refused.
func TestRoundLostAnswerThenSettled(t *testing.T) {
	e := newPaired(t)
	o := e.openOld(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, "test.req", e.v.RevokeTokens)
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	_, err := o.conn.Request(rctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRefusedAfterSend) {
		t.Fatalf("Request: %v, want ErrRefusedAfterSend", err)
	}
	if err := <-done; !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	o.store.Close()
}

// TestHeldCallAnsweredByTheFirstCopy: the first deposit is taken and its
// answer lost, the relay client's next attempt is refused, and the vault
// answers the copy it has. The call, held for its once more, takes that
// answer from the next Poll and ends once, answered: it isn't sent again
// (with a newer token) or ended as "may have been carried out" (with
// none), and no second inner id is made.
func TestHeldCallAnsweredByTheFirstCopy(t *testing.T) {
	for _, newer := range []bool{true, false} {
		t.Run(fmt.Sprintf("newer token %v", newer), func(t *testing.T) {
			e := newPaired(t)
			e.v.SetOnRequest(func(id, typ string, _ []byte) {
				if typ == "test.req" {
					if _, err := e.v.SendResponse(id, typ, []byte(`{"ok":1}`), ""); err != nil {
						t.Error(err)
					}
				}
			})
			o := e.open(nil)
			stop := o.run()
			defer stop()
			eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
			e.v.SetLoseAnswers(1, "test.req", func() {
				e.v.RevokeTokens()
				if newer {
					if err := e.v.IssueToken(); err != nil {
						t.Error(err)
					}
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
			if err != nil || !r.OK {
				t.Fatalf("Request: %+v, %v; want the vault's answer", r, err)
			}
			time.Sleep(300 * time.Millisecond) // a once more would have gone by now
			if n := count(e.v.Received(), "test.req"); n != 1 {
				t.Fatalf("the vault got %d copies, want 1", n)
			}
			if strings.Contains(e.log.String(), "not sent: the round is still open") {
				t.Fatal("the answered call was ended again as not sent")
			}
		})
	}
}

// shortFailedHold sets failedHold to d for the test.
func shortFailedHold(t *testing.T, d time.Duration) {
	old := failedHold
	failedHold = d
	t.Cleanup(func() { failedHold = old })
}

// TestFailedSendTakesTheVaultsAnswer: the first attempt of a deposit is
// taken and its answer lost; the relay client's next attempts fail (a
// 503, a long 429, a plain 403), so the deposit fails. The call waits
// for the vault's answer to the copy it has: with one, it takes that
// answer and the vault got one copy; with none, it is still waiting
// before failedHold and then ends with the failed send's error, marked
// ErrDeposited: a RelayWait for the 429 (what is left of its wait),
// ErrUnanswered otherwise.
func TestFailedSendTakesTheVaultsAnswer(t *testing.T) {
	shortFailedHold(t, time.Second)
	for _, tc := range []struct {
		name string
		re   pairtest.RelayError
	}{
		{"503", pairtest.RelayError{Status: http.StatusServiceUnavailable, Code: "unavailable"}},
		{"long 429", pairtest.RelayError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 3600}},
		{"403", pairtest.RelayError{Status: http.StatusForbidden, Code: "forbidden"}},
	} {
		for _, answers := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, vault answers %v", tc.name, answers), func(t *testing.T) {
				e := newPaired(t)
				if answers {
					e.v.SetOnRequest(func(id, typ string, _ []byte) {
						if typ == "test.req" {
							if _, err := e.v.SendResponse(id, typ, []byte(`{"ok":1}`), ""); err != nil {
								t.Error(err)
							}
						}
					})
				}
				o := e.open(nil)
				stop := o.run()
				defer stop()
				eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
				re := tc.re
				e.v.SetLoseAnswers(1, "test.req", func() { e.v.SetDepositError(&re) })
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				start := time.Now()
				r, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
				took := time.Since(start)
				if n := count(e.v.Received(), "test.req"); n != 1 {
					t.Fatalf("the vault got %d copies, want 1", n)
				}
				if answers {
					if err != nil || !r.OK {
						t.Fatalf("Request: %+v, %v; want the vault's answer", r, err)
					}
					return
				}
				if err == nil || !VaultMayHave(err) || errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("Request: %v, want the failed send's error, marked", err)
				}
				if took < failedHold || took > 5*time.Second {
					t.Fatalf("ended after %v: want after failedHold (%v), well before the deadline", took, failedHold)
				}
				var rw *RelayWait
				if tc.re.RetryAfter > 0 {
					if !errors.As(err, &rw) || rw.Wait > time.Hour-failedHold+time.Second || rw.Wait < time.Hour-5*time.Second {
						t.Fatalf("Request: %v, want a RelayWait with what is left of the hour", err)
					}
				} else if !errors.Is(err, ErrUnanswered) {
					t.Fatalf("Request: %v, want ErrUnanswered", err)
				}
			})
		}
	}
}

// answerAfter makes e's vault answer each test.req after d (0: at once),
// with approval.waiting first if approval is set.
func answerAfter(t *testing.T, e *env, d time.Duration, approval bool) {
	e.v.SetOnRequest(func(id, typ string, _ []byte) {
		if typ != "test.req" {
			return
		}
		if approval {
			exp := time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano)
			if _, err := e.v.SendEvent("approval.waiting", []byte(`{"approval_id":"01JB2Z6V9K3M4N5P6Q7R8S9APP","request_id":"`+id+`","exp":"`+exp+`"}`)); err != nil {
				t.Error(err)
			}
		}
		go func() {
			time.Sleep(d)
			if _, err := e.v.SendResponse(id, typ, []byte(`{"ok":1}`), ""); err != nil {
				t.Error(err)
			}
		}()
	})
}

// TestHeldCallWaitsForTheVault: a deposit taken with its answer lost and
// then failed is held for the vault's answer past failedHold (500 ms)
// when:
//   - the vault has shown it has the request (approval.waiting), and
//     answers after 2 s;
//   - collects fail (a 400 each Poll) or saves fail for 3 s;
//   - the vault answers later than one Poll (300 ms);
//   - a Poll after the failure went through, collects then fail past
//     failedHold, and the answer comes with the first good one: only a
//     Poll that went through itself ends the hold;
//   - the client's own back-off after failed collects, or the pause after
//     failed saves (1 s here), is longer than failedHold but not than
//     callHold.
//
// Each time the call gets the answer, and the vault got one copy. callHold
// is 5 s here, as in use (30 s), not the tests' 30 ms.
func TestHeldCallWaitsForTheVault(t *testing.T) {
	shortFailedHold(t, 500*time.Millisecond)
	oldCallHold := callHold
	callHold = 5 * time.Second
	t.Cleanup(func() { callHold = oldCallHold })
	for _, tc := range []string{"approval.waiting", "collects fail", "saves fail", "slow vault", "clean Poll, then collects fail", "long back-off", "long save pause"} {
		t.Run(tc, func(t *testing.T) {
			if tc == "long back-off" {
				old := pollBackoff
				pollBackoff = func(int, error) time.Duration { return time.Second }
				t.Cleanup(func() { pollBackoff = old })
			}
			if tc == "long save pause" {
				oldBase, oldMax := retryBase, retryMax
				retryBase, retryMax = time.Second, time.Second
				t.Cleanup(func() { retryBase, retryMax = oldBase, oldMax })
			}
			e := newPaired(t)
			fs := &failingStore{}
			o := e.open(func(s Store) Store { fs.Store = s; return fs })
			stop := o.run()
			defer stop()
			eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
			var mu sync.Mutex
			var reqID string
			switch tc {
			case "approval.waiting":
				answerAfter(t, e, 2*time.Second, true)
			case "slow vault":
				answerAfter(t, e, 300*time.Millisecond, false)
			case "clean Poll, then collects fail", "long back-off":
				// Answered when collects work again, below.
				e.v.SetOnRequest(func(id, typ string, _ []byte) {
					if typ == "test.req" {
						mu.Lock()
						reqID = id
						mu.Unlock()
					}
				})
			default:
				answerAfter(t, e, 0, false)
			}
			unavailable := &pairtest.RelayError{Status: http.StatusServiceUnavailable, Code: "unavailable"}
			badRequest := &pairtest.RelayError{Status: http.StatusBadRequest, Code: "bad_request"}
			e.v.SetLoseAnswers(1, "test.req", func() {
				switch tc {
				case "clean Poll, then collects fail":
					// Refused at once (not retried), so the failure comes
					// now and clean Polls follow before the outage.
					e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusForbidden, Code: "forbidden"})
					go func() {
						time.Sleep(300 * time.Millisecond)
						e.v.SetCollectError(badRequest)
						time.Sleep(1500 * time.Millisecond)
						e.v.SetCollectError(nil)
						mu.Lock()
						id := reqID
						mu.Unlock()
						if _, err := e.v.SendResponse(id, "test.req", []byte(`{"ok":1}`), ""); err != nil {
							t.Error(err)
						}
					}()
					return
				case "long back-off":
					e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusForbidden, Code: "forbidden"})
					e.v.SetCollectError(badRequest)
					go func() {
						time.Sleep(2500 * time.Millisecond)
						e.v.SetCollectError(nil)
						mu.Lock()
						id := reqID
						mu.Unlock()
						if _, err := e.v.SendResponse(id, "test.req", []byte(`{"ok":1}`), ""); err != nil {
							t.Error(err)
						}
					}()
					return
				}
				e.v.SetDepositError(unavailable)
				switch tc {
				case "collects fail":
					// Not retried by the relay client, so each Poll fails.
					e.v.SetCollectError(badRequest)
				case "saves fail", "long save pause":
					fs.mu.Lock()
					fs.fail = true
					fs.mu.Unlock()
					// A batch to save, so that a save fails.
					if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
						t.Error(err)
					}
				}
				go func() {
					// Well past failedHold after the failure (the relay client's
					// own retries of the deposit take about a second of it),
					// then the relay and the disk work again.
					time.Sleep(3 * time.Second)
					e.v.SetCollectError(nil)
					fs.mu.Lock()
					fs.fail = false
					fs.mu.Unlock()
				}()
			})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			r, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
			if err != nil || !r.OK {
				t.Fatalf("Request: %+v, %v; want the vault's answer", r, err)
			}
			if n := count(e.v.Received(), "test.req"); n != 1 {
				t.Fatalf("the vault got %d copies, want 1", n)
			}
		})
	}
}

// TestHeldCallEndsBeforeALongWait: a call held after a failed deposit
// ends with its error at once, not after the wait, when a wait longer
// than callHold lies ahead: a relay's retry_after on collects, or a
// pause after a failed save (longer than callHold here only, since the
// tests shorten callHold; in use a save pause never is).
func TestHeldCallEndsBeforeALongWait(t *testing.T) {
	shortFailedHold(t, 500*time.Millisecond)
	for _, tc := range []string{"collect retry_after", "save pause"} {
		t.Run(tc, func(t *testing.T) {
			if tc == "save pause" {
				oldBase, oldMax := retryBase, retryMax
				retryBase, retryMax = 5*time.Second, 5*time.Second
				t.Cleanup(func() { retryBase, retryMax = oldBase, oldMax })
			}
			e := newPaired(t)
			fs := &failingStore{}
			o := e.open(func(s Store) Store { fs.Store = s; return fs })
			stop := o.run()
			defer stop()
			eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
			e.v.SetLoseAnswers(1, "test.req", func() {
				e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusServiceUnavailable, Code: "unavailable"})
				if tc == "save pause" {
					fs.mu.Lock()
					fs.fail = true
					fs.mu.Unlock()
					// A batch to save, so that a save fails.
					if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
						t.Error(err)
					}
				} else {
					e.v.SetCollectError(&pairtest.RelayError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 3600})
				}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			start := time.Now()
			_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
			if !errors.Is(err, ErrUnanswered) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Request: %v, want the failed send's error", err)
			}
			if took := time.Since(start); took > 4*time.Second {
				t.Fatalf("ended after %v: after the wait", took)
			}
		})
	}
}

// TestHeldCallRelayWaitOnTheCallersEnd: the failed deposit's last answer
// was a long 429, and the caller's deadline comes while the call is held:
// the caller's error carries the relay's wait, what is left of it, so
// that no copy goes before it ends.
func TestHeldCallRelayWaitOnTheCallersEnd(t *testing.T) {
	shortFailedHold(t, 5*time.Second)
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, "test.req", func() {
		e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 3600})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	var rw *RelayWait
	if !errors.Is(err, context.DeadlineExceeded) || !errors.As(err, &rw) || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want the deadline with the relay's wait, marked", err)
	}
	if rw.Wait >= time.Hour || rw.Wait < time.Hour-10*time.Second {
		t.Fatalf("wait %v: want what is left of the hour", rw.Wait)
	}
}

// TestNeverTakenEndsAtOnce: a deposit whose attempts were all refused
// (403) isn't held: it ends at once, unmarked.
func TestNeverTakenEndsAtOnce(t *testing.T) {
	shortFailedHold(t, 5*time.Second)
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusForbidden, Code: "forbidden"})
	start := time.Now()
	_, err := o.conn.Request(context.Background(), "test.req", json.RawMessage(`{}`))
	if err == nil || VaultMayHave(err) {
		t.Fatalf("Request: %v, want an unmarked error", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("ended after %v: held", took)
	}
}

// TestHTTPTimeoutOverTheLongPoll: the connector's limit on one exchange
// with the relay leaves room for the longest long poll the relay allows
// (25 s, RELAY-PROTOCOL §6.3) and for the client's default PollWait.
func TestHTTPTimeoutOverTheLongPoll(t *testing.T) {
	if httpTimeout < 25*time.Second+10*time.Second {
		t.Fatalf("httpTimeout %v: no room for a 25 s long poll", httpTimeout)
	}
}

// TestHeldCallAnsweredAfterItsOnceMore: as above with a newer token, but
// the vault's answer comes only after the once more went (same inner id):
// the call takes the first answer, and the second is dropped, not handed
// to it again.
func TestHeldCallAnsweredAfterItsOnceMore(t *testing.T) {
	e := newPaired(t)
	var mu sync.Mutex
	var ids []string
	e.v.SetOnRequest(func(id, typ string, _ []byte) {
		if typ != "test.req" {
			return
		}
		mu.Lock()
		ids = append(ids, id)
		both := len(ids) == 2
		mu.Unlock()
		if both {
			for range 2 {
				if _, err := e.v.SendResponse(id, typ, []byte(`{"ok":1}`), ""); err != nil {
					t.Error(err)
				}
			}
		}
	})
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, "test.req", func() {
		e.v.RevokeTokens()
		if err := e.v.IssueToken(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if err != nil || !r.OK {
		t.Fatalf("Request: %+v, %v; want the vault's answer", r, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ids) != 2 || ids[0] != ids[1] {
		t.Fatalf("inner ids %q: want the same id twice", ids)
	}
}

// TestRoundOnceMoreSameInnerID: a request made without an id, whose first
// deposit was taken with its answer lost and whose next was refused,
// goes once more under a newer token with the same inner id as the copy
// the vault has (§8.2), so that the vault can tell the two apart from a
// new request.
func TestRoundOnceMoreSameInnerID(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, "test.req", func() {
		e.v.RevokeTokens()
		if err := e.v.IssueToken(); err != nil {
			t.Error(err)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = o.conn.Request(ctx, "test.req", json.RawMessage(`{}`)) }()
	eventually(t, "the copy sent once more", func() bool { return count(e.v.Received(), "test.req") >= 2 })
	var ids []string
	for i, typ := range e.v.Received() {
		if typ == "test.req" {
			ids = append(ids, e.v.ReceivedIDs()[i])
		}
	}
	if len(ids) != 2 || ids[0] == "" || ids[0] != ids[1] {
		t.Fatalf("inner ids %q: want the same id twice", ids)
	}
}

// TestRefusedStopsBeforeTheRelaysWait: the round settles in this run (its
// one more try is refused too), and the next collect is refused 429 with a
// long retry_after: Run stops refused at once, not after the relay's wait
// (3.6 s here, scaled).
func TestRefusedStopsBeforeTheRelaysWait(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	var mu sync.Mutex
	n := 0
	e.v.SetOnRevoked(func() {
		mu.Lock()
		defer mu.Unlock()
		n++
		switch n {
		case 1:
			if err := e.v.IssueToken(); err != nil {
				t.Error(err)
			}
			e.v.RevokeTokens()
		case 2:
			// The one more try is refused: the collect after it waits.
			e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
		}
	})
	e.v.RevokeTokens()
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request: %v, want ErrRefused", err)
	}
	t0 := time.Now()
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(t0); took > 1500*time.Millisecond {
		t.Fatalf("Run stopped %v after the refusal: it waited out the relay", took)
	}
}

// TestRefusedInASendShortPoll: the round's one more try is refused, so
// the device is refused inside a send; the collect after it hangs. Run
// stops refused after refusedPoll, not after the Poll's whole wait, and
// the refusal is saved: a connector opened next refuses at once.
func TestRefusedInASendShortPoll(t *testing.T) {
	old := refusedPoll
	refusedPoll = 300 * time.Millisecond
	defer func() { refusedPoll = old }()
	e := newPaired(t)
	var hang atomic.Bool
	e.rt = func(base http.RoundTripper) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			if hang.Load() && r.Method == http.MethodGet {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return base.RoundTrip(r)
		})
	}
	o := e.open(nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.conn.Run(ctx) }()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	var mu sync.Mutex
	n := 0
	e.v.SetOnRevoked(func() {
		mu.Lock()
		defer mu.Unlock()
		n++
		switch n {
		case 1:
			if err := e.v.IssueToken(); err != nil {
				t.Error(err)
			}
			e.v.RevokeTokens()
		case 2:
			hang.Store(true) // the one more try is refused: collects hang from now
		}
	})
	e.v.RevokeTokens()
	rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer rcancel()
	if _, err := o.conn.Request(rctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request: %v, want ErrRefused", err)
	}
	t0 := time.Now()
	err := <-done
	o.store.Close()
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Fatalf("Run stopped %v after the refusal", took)
	}
	o2 := e.open(nil)
	defer o2.store.Close()
	qctx, qcancel := context.WithTimeout(context.Background(), time.Second)
	defer qcancel()
	if _, err := o2.conn.Request(qctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request after the refused run: %v, want the saved refusal", err)
	}
}

// TestStartedRefusedTwoWaits: started refused, two waits after failed
// collects in a row: the second would reach the drain's end, counted from
// the start with the first wait in it, so the drain ends at about 1 s,
// not after it.
func TestStartedRefusedTwoWaits(t *testing.T) {
	oldAfter := drainAfter
	drainAfter = 1800 * time.Millisecond
	t.Cleanup(func() { drainAfter = oldAfter })
	old := deviceRefused
	deviceRefused = func(*client.Device) error { return fmt.Errorf("%w: test", client.ErrRefused) }
	t.Cleanup(func() { deviceRefused = old })
	e := newPaired(t)
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable", RetryAfter: 1000})
	o := e.open(nil)
	start := time.Now()
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("the drain took %v: a wait reaching the end of drainAfter (%v) did not end it", took, drainAfter)
	}
}

// TestClearedRefusalBeforeTheWait: started with a stored refusal, a Poll
// brings a later token (the client's refusal clears) but its collect
// fails, so a long wait follows. The refusal is lifted for requests at
// once, not only after that wait.
func TestClearedRefusalBeforeTheWait(t *testing.T) {
	oldAfter := drainAfter
	drainAfter = 10 * time.Second
	t.Cleanup(func() { drainAfter = oldAfter })
	oldBackoff := pollBackoff
	pollBackoff = func(int, error) time.Duration { return 3 * time.Second }
	t.Cleanup(func() { pollBackoff = oldBackoff })
	var refused atomic.Bool
	refused.Store(true)
	old := deviceRefused
	deviceRefused = func(*client.Device) error {
		if refused.Load() {
			return fmt.Errorf("%w: test", client.ErrRefused)
		}
		return nil
	}
	t.Cleanup(func() { deviceRefused = old })
	e := newPaired(t)
	e.v.SetCollectError(&pairtest.RelayError{Status: 503, Code: "unavailable"})
	var collected atomic.Int64 // when the first collect was made (ns)
	e.rt = func(base http.RoundTripper) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && collected.CompareAndSwap(0, time.Now().UnixNano()) {
				refused.Store(false) // this Poll brings the later token
			}
			return base.RoundTrip(r)
		})
	}
	o := e.open(nil)
	if !o.conn.refusedNow.Load() {
		t.Fatal("not refused at the start")
	}
	stop := o.run()
	defer stop()
	eventually(t, "the refusal lifted", func() bool { return !o.conn.refusedNow.Load() })
	if took := time.Since(time.Unix(0, collected.Load())); took > 2*time.Second {
		t.Fatalf("the refusal was lifted %v after the Poll: after the wait", took)
	}
}

// TestStartedRefusedSavePauseBounded: started refused, the saves fail:
// the pause after a failed save is bounded by what is left of the drain,
// so Run stops at the drain's end, not after the pause.
func TestStartedRefusedSavePauseBounded(t *testing.T) {
	oldAfter, oldBase, oldMax := drainAfter, retryBase, retryMax
	drainAfter, retryBase, retryMax = 300*time.Millisecond, 5*time.Second, 5*time.Second
	t.Cleanup(func() { drainAfter, retryBase, retryMax = oldAfter, oldBase, oldMax })
	old := deviceRefused
	deviceRefused = func(*client.Device) error { return fmt.Errorf("%w: test", client.ErrRefused) }
	t.Cleanup(func() { deviceRefused = old })
	e := newPaired(t)
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	fs := &failingStore{fail: true}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	start := time.Now()
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if fs.failures() == 0 {
		t.Fatal("no failed save")
	}
	if took := time.Since(start); took > 1500*time.Millisecond {
		t.Fatalf("Run took %v: the save pause ran past the drain", took)
	}
}

// TestRequestNotHeldByADeposit: while a deposit holds the vault client
// (here one the relay answers slowly), a Request whose caller gives up
// returns when its context ends, and as never sent.
func TestRequestNotHeldByADeposit(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	e.v.SetOnRevoked(func() { <-release })
	refused := e.v.DepositsRefused()
	e.v.RevokeTokens()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	}()
	eventually(t, "the deposit at the relay", func() bool { return e.v.DepositsRefused() > refused })
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	took := time.Since(t0)
	once.Do(func() { close(release) })
	if !errors.Is(err, context.DeadlineExceeded) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want its deadline, not deposited", err)
	}
	if took > time.Second {
		t.Fatalf("Request took %v: it waited for the other deposit", took)
	}
}

// TestRequestAfterARefusedRun: after Run ended refused, a Request is
// refused, not merely stopped; and a connector started with a refusal
// stored refuses a Request at once, before Run.
func TestRequestAfterARefusedRun(t *testing.T) {
	e := newPaired(t)
	e.v.RevokeTokens()
	o := e.openOld(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if _, err := o.conn.Request(context.Background(), "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request after the refused run: %v", err)
	}
	o2 := e.open(nil)
	defer o2.store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := o2.conn.Request(ctx, "vault.status", json.RawMessage(`{}`)); !errors.Is(err, ErrRefused) {
		t.Fatalf("Request with a stored refusal, before Run: %v", err)
	}
}

// TestRoundHeldCallEndsBeforeTheRelaysWait: a call held for its once more
// (§8.6 step 3), and the Poll after it finds the round still open with a
// long wait to follow (a collect refused 429): the call ends as an open
// round at once, not after the wait (3.6 s here, scaled).
func TestRoundHeldCallEndsBeforeTheRelaysWait(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	// The client's own deposits at start go first: device.features after
	// the pairing and again after its hs.confirm, once the vault's first
	// message came. test.req is then the deposit the revoked token
	// refuses first; otherwise the hook's 429 could come before it, and it
	// would meet the relay's wait instead of the open round.
	eventually(t, "vault.status and both device.features at start", func() bool {
		r := e.v.Received()
		return count(r, "vault.status") >= 1 && count(r, "device.features") >= 2
	})
	var once sync.Once
	e.v.SetOnRevoked(func() {
		once.Do(func() {
			e.v.SetCollectError(&pairtest.RelayError{Status: 429, Code: "rate_limited", RetryAfter: 3600})
		})
	})
	e.v.RevokeTokens()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t0 := time.Now()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRoundOpen) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrRoundOpen, not deposited", err)
	}
	if took := time.Since(t0); took > 1500*time.Millisecond {
		t.Fatalf("Request took %v: it waited out the relay", took)
	}
}

// TestNoSendBeforeTheTokenIsSaved: a batch carrying a new token is not
// saved (the save fails): nothing is deposited until a save works, so
// nothing goes out under a token the state file doesn't have.
func TestNoSendBeforeTheTokenIsSaved(t *testing.T) {
	e := newPaired(t)
	fs := &failingStore{}
	o := e.open(func(s Store) Store { fs.Store = s; return fs })
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	fs.mu.Lock()
	fs.fail = true
	fs.mu.Unlock()
	if err := e.v.IssueToken(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a failed save", func() bool { return fs.failures() >= 1 })
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Request while saves fail: %v", err)
	}
	if n := count(e.v.Received(), "test.req"); n != 0 {
		t.Fatalf("%d deposits while the new token wasn't saved", n)
	}
	fs.mu.Lock()
	fs.fail = false
	fs.mu.Unlock()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() { _, _ = o.conn.Request(ctx2, "test.req", json.RawMessage(`{}`)) }()
	eventually(t, "the request once a save worked", func() bool { return count(e.v.Received(), "test.req") == 1 })
}

// TestUnlinkedBatchNotDispatched: device.unlinked in a batch ends it for
// the application: an event in the same batch doesn't reach OnEvent.
func TestUnlinkedBatchNotDispatched(t *testing.T) {
	e := newPaired(t)
	if _, err := e.v.SendEvent("test.ping", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.v.SendEvent("device.unlinked", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	o := e.open(nil)
	if err := o.runUntilEnd(t); !errors.Is(err, ErrUnlinked) {
		t.Fatalf("Run: %v", err)
	}
	select {
	case ev := <-o.evs:
		t.Fatalf("event %s handed on from the unlinked batch", ev.Type)
	default:
	}
}

// TestStoppedWhileWaitingMarked: Run ends (its context) while a request
// it deposited waits for its answer: the request ends stopped, marked
// ErrDeposited, since the vault may have it.
func TestStoppedWhileWaitingMarked(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	errc := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(context.Background(), "test.req", json.RawMessage(`{}`))
		errc <- err
	}()
	eventually(t, "the request deposited", func() bool { return count(e.v.Received(), "test.req") == 1 })
	_ = stop()
	if err := <-errc; !errors.Is(err, ErrStopped) || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrStopped marked ErrDeposited", err)
	}
}

// TestStoppedDuringADeposit: Run ends while a deposit hangs with nothing
// written: the caller gets ErrStopped, not a failed send, and not marked.
func TestStoppedDuringADeposit(t *testing.T) {
	e := newPaired(t)
	var hang, inPost atomic.Bool
	e.rt = func(base http.RoundTripper) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			if hang.Load() && r.Method == http.MethodPost {
				inPost.Store(true)
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return base.RoundTrip(r)
		})
	}
	o := e.open(nil)
	stop := o.run()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	hang.Store(true)
	errc := make(chan error, 1)
	go func() {
		_, err := o.conn.Request(context.Background(), "test.req", json.RawMessage(`{}`))
		errc <- err
	}()
	eventually(t, "the deposit under way", inPost.Load)
	_ = stop()
	if err := <-errc; !errors.Is(err, ErrStopped) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrStopped, not marked", err)
	}
}

// TestCallEndsOnce: a call waiting both for an earlier copy's answer
// (pending) and for its once more (held) may be ended from both lists, as
// Run's end does; only the first end counts, and a second doesn't block
// Run when the caller has left and nobody reads the first.
func TestCallEndsOnce(t *testing.T) {
	cl := &call{done: make(chan result, 1)}
	done := make(chan struct{})
	go func() {
		cl.fail(ErrStopped)
		cl.fail(ErrStopped)
		if cl.deliver(&Response{OK: true}) {
			t.Error("delivered to an ended call")
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a second end blocked")
	}
	if r := <-cl.done; !errors.Is(r.err, ErrStopped) {
		t.Fatalf("result %+v", r)
	}
}

// TestGivenUpMarked: a caller that stops waiting gets its context's error
// once a deposit under way has ended, marked ErrDeposited only if an
// attempt of it may have been taken: not while the call waited in the
// queue, nor when no attempt was written.
func TestGivenUpMarked(t *testing.T) {
	c := &Conn{calls: make(chan *call), stopped: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.request(ctx, "", "t", nil); !errors.Is(err, context.DeadlineExceeded) || VaultMayHave(err) {
		t.Fatalf("queued: %v", err)
	}
	for _, tc := range []struct {
		name   string
		unsure bool
	}{{"nothing written", false}, {"an attempt written", true}} {
		ended := make(chan struct{})
		go func() {
			cl := <-c.calls
			cl.startSend()
			cl.noteAttempt(tc.unsure)
			<-cl.ctx.Done()
			time.Sleep(20 * time.Millisecond) // the deposit ends a little later
			cl.endSend()
			close(ended)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		_, err := c.request(ctx, "", "t", nil)
		cancel()
		select {
		case <-ended:
		default:
			t.Fatalf("%s: answered before the deposit ended", tc.name)
		}
		if !errors.Is(err, context.DeadlineExceeded) || VaultMayHave(err) != tc.unsure {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

// TestRelayRefusalsNotTaken: each attempt of a deposit is judged by its
// own answer. Three 429s, or a 429 and then token_revoked, leave a call
// the vault never got unmarked, although several POSTs were written.
func TestRelayRefusalsNotTaken(t *testing.T) {
	for _, thenRevoked := range []bool{false, true} {
		t.Run(fmt.Sprintf("then revoked %v", thenRevoked), func(t *testing.T) {
			e := newPaired(t)
			o := e.open(nil)
			stop := o.run()
			defer stop()
			eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
			e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusTooManyRequests, Code: "rate_limited", RetryAfter: 1})
			if thenRevoked {
				go func() {
					for e.v.DepositsRefused() == 0 {
						time.Sleep(5 * time.Millisecond)
					}
					e.v.RevokeTokens()
					e.v.SetDepositError(nil)
				}()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
			if err == nil || VaultMayHave(err) {
				t.Fatalf("Request: %v, want an error not marked ErrDeposited", err)
			}
			if thenRevoked && !errors.Is(err, ErrRoundOpen) {
				t.Fatalf("Request: %v, want ErrRoundOpen", err)
			}
			if n := count(e.v.Received(), "test.req"); n != 0 {
				t.Fatalf("the vault got %d copies", n)
			}
		})
	}
}

// TestMarkKeptThroughTheOnceMore: the first deposit is taken with its
// answer lost, the next refused; the once more under a newer token fails
// at the relay (400). The call's error stays marked ErrDeposited: the
// vault has the first copy.
func TestMarkKeptThroughTheOnceMore(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetLoseAnswers(1, "test.req", func() {
		e.v.RevokeTokens()
		if err := e.v.IssueToken(); err != nil {
			t.Error(err)
		}
		e.v.SetDepositError(&pairtest.RelayError{Status: http.StatusBadRequest, Code: "bad_request"})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if err == nil || !VaultMayHave(err) {
		t.Fatalf("Request: %v, want an error marked ErrDeposited", err)
	}
	if e.v.DepositsRefused() == 0 {
		t.Fatal("the once more didn't go")
	}
}

// TestRoundNotTakenUnmarked: a deposit refused outright (no newer token
// comes) is held for its once more, meets the round again after the next
// Poll and ends as ErrRoundOpen, not marked: the vault never had it.
func TestRoundNotTakenUnmarked(t *testing.T) {
	e := newPaired(t)
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.RevokeTokens()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, ErrRoundOpen) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want ErrRoundOpen, not marked", err)
	}
	if !strings.Contains(e.log.String(), "not sent: the round is still open") {
		t.Fatal("not ended as a call held for its once more")
	}
}

// TestRoundSeenRightAfterTheSend: a deposit that opens a round makes the
// next request fail at once (ErrRoundOpen), before the Poll after it has
// ended (here its collect hangs).
func TestRoundSeenRightAfterTheSend(t *testing.T) {
	e := newPaired(t)
	var hang atomic.Bool
	e.rt = func(base http.RoundTripper) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			if hang.Load() && r.Method == http.MethodGet {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return base.RoundTrip(r)
		})
	}
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	e.v.SetOnRevoked(func() { hang.Store(true) })
	e.v.RevokeTokens()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = o.conn.Request(ctx, "test.req", json.RawMessage(`{}`)) }()
	eventually(t, "the deposit refused", func() bool { return hang.Load() })
	eventually(t, "the round seen", func() bool { return o.conn.roundOpen.Load() })
	qctx, qcancel := context.WithTimeout(context.Background(), time.Second)
	defer qcancel()
	if _, err := o.conn.Request(qctx, "test.req", json.RawMessage(`{}`)); !errors.Is(err, ErrRoundOpen) {
		t.Fatalf("Request: %v, want ErrRoundOpen at once", err)
	}
}

// refusalFailStore fails every save that would store a settled refusal.
type refusalFailStore struct {
	Store
	fails atomic.Int32
}

func (f *refusalFailStore) Save(b []byte) error {
	if bytes.Contains(b, []byte("refused_jti")) {
		f.fails.Add(1)
		return errors.New("disk full")
	}
	return f.Store.Save(b)
}

// TestRefusalNotSavedLogged: the round settles, and the save of the
// settled refusal fails: Run stops refused and says that the refusal
// wasn't saved, so the next start reads again.
func TestRefusalNotSavedLogged(t *testing.T) {
	e := newPaired(t)
	fs := &refusalFailStore{}
	e.v.RevokeTokens()
	o := e.openOld(func(s Store) Store { fs.Store = s; return fs })
	err := o.runUntilEnd(t)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("Run: %v", err)
	}
	if fs.fails.Load() == 0 {
		t.Fatal("no save of the refusal failed")
	}
	if !strings.Contains(e.log.String(), "the refusal could not be saved") {
		t.Fatal("not logged")
	}
}

// rtFunc is an http.RoundTripper made of a function.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestHungDialNotDeposited: a deposit whose connection never opens (the
// dial hangs until the caller's time is up) wrote nothing: the caller's
// error isn't marked ErrDeposited.
func TestHungDialNotDeposited(t *testing.T) {
	e := newPaired(t)
	var hang atomic.Bool
	e.rt = func(base http.RoundTripper) http.RoundTripper {
		return rtFunc(func(r *http.Request) (*http.Response, error) {
			if hang.Load() && r.Method == http.MethodPost {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return base.RoundTrip(r)
		})
	}
	o := e.open(nil)
	stop := o.run()
	defer stop()
	eventually(t, "vault.status at start", func() bool { return count(e.v.Received(), "vault.status") >= 1 })
	hang.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := o.conn.Request(ctx, "test.req", json.RawMessage(`{}`))
	if !errors.Is(err, context.DeadlineExceeded) || VaultMayHave(err) {
		t.Fatalf("Request: %v, want the deadline, not marked ErrDeposited", err)
	}
}

// TestTallyHeadersWritten: an attempt whose headers were written but not
// yet its whole request (HTTP/2 reports WroteRequest only after the body)
// and that then ends cancelled may have been taken; one with nothing
// written wasn't. The base transport here only calls the trace hooks.
func TestTallyHeadersWritten(t *testing.T) {
	for _, headers := range []bool{true, false} {
		cl := &call{}
		tt := &tallyTransport{base: rtFunc(func(r *http.Request) (*http.Response, error) {
			if tr := httptrace.ContextClientTrace(r.Context()); headers && tr != nil && tr.WroteHeaders != nil {
				tr.WroteHeaders()
			}
			return nil, context.Canceled
		})}
		req, err := http.NewRequestWithContext(context.WithValue(context.Background(), tallyKey{}, cl), http.MethodPost, "https://relay.invalid/v1/mailbox/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = tt.RoundTrip(req)
		if cl.vaultMayHave() != headers {
			t.Errorf("headers written %v: may have %v", headers, cl.vaultMayHave())
		}
	}
}

// TestTalliedLimit: without Options.HTTP the client for the relay is
// limited to httpTimeout, never unlimited; a caller's own client keeps
// its limit and transport (wrapped), and isn't changed itself.
func TestTalliedLimit(t *testing.T) {
	c := tallied(nil)
	if c.Timeout != httpTimeout || httpTimeout <= 0 {
		t.Fatalf("no Options.HTTP: timeout %v, want %v", c.Timeout, httpTimeout)
	}
	if tt, ok := c.Transport.(*tallyTransport); !ok || tt.base != http.DefaultTransport {
		t.Fatalf("no Options.HTTP: transport %T", c.Transport)
	}
	base := rtFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unused") })
	own := &http.Client{Timeout: 7 * time.Second, Transport: base}
	c = tallied(own)
	if c.Timeout != 7*time.Second || c == own {
		t.Fatalf("own client: timeout %v, same %v", c.Timeout, c == own)
	}
	if tt, ok := c.Transport.(*tallyTransport); !ok || fmt.Sprintf("%p", tt.base) != fmt.Sprintf("%p", base) {
		t.Fatalf("own client: transport %T", c.Transport)
	}
	if _, ok := own.Transport.(*tallyTransport); ok {
		t.Fatal("the caller's client was changed")
	}
}

// TestAttemptUnsure: each attempt of a deposit is judged by its own
// answer: nothing written was not taken, a 4xx refused it, and anything
// else after a write may have been taken.
func TestAttemptUnsure(t *testing.T) {
	status := func(n int) *http.Response { return &http.Response{StatusCode: n} }
	for _, tc := range []struct {
		name  string
		wrote bool
		resp  *http.Response
		err   error
		want  bool
	}{
		{"nothing written (a dial that failed)", false, nil, errors.New("dial"), false},
		{"nothing written, then the caller's end", false, nil, context.Canceled, false},
		{"written, no answer", true, nil, errors.New("EOF"), true},
		{"written, the caller's end while waiting", true, nil, context.Canceled, true},
		{"written, 201", true, status(201), nil, true},
		{"written, 403 token_revoked", true, status(403), nil, false},
		{"written, 429", true, status(429), nil, false},
		{"written, 503", true, status(503), nil, true},
		{"written, 302", true, status(302), nil, true},
	} {
		if got := attemptUnsure(tc.wrote, tc.resp, tc.err); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
