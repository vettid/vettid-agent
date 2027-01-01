package access

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
)

// relayWaits makes device.session.request end with a vaultconn.RelayWait
// of d.
func relayWaits(f *fakeConn, c *clock, d time.Duration) {
	f.answer("device.session.request", func() (*vaultconn.Response, error) {
		return nil, &vaultconn.RelayWait{Type: "device.session.request", Until: c.now().Add(d), Wait: d, Code: "relay HTTP 429 rate_limited"}
	})
}

// TestARelayWaitSpendsNoRequestSlot: a device.session.request the relay
// asked to wait for (a RelayWait: not sent) is not counted against the
// six an hour, and none is sent before the relay's wait ends; the
// answers meanwhile are vault_unreachable with that time.
func TestARelayWaitSpendsNoRequestSlot(t *testing.T) {
	f, c, m := setup(none)
	relayWaits(f, c, 5*time.Minute)
	err := ensure(t, m)
	var e *Error
	if !errors.As(err, &e) || e.Code != ErrUnreachable.Code || !e.Until.Equal(t0.Add(5*time.Minute)) {
		t.Fatalf("Ensure during a relay wait: %#v", err)
	}
	for range 5 {
		c.add(30 * time.Second)
		if err := ensure(t, m); !errors.As(err, &e) || e.Code != ErrUnreachable.Code || !e.Until.Equal(t0.Add(5*time.Minute)) {
			t.Fatalf("Ensure before the wait's end: %#v", err)
		}
	}
	if n := f.count("device.session.request"); n != 1 {
		t.Fatalf("%d requests during the relay's wait, want 1", n)
	}
	if len(m.sent) != 0 {
		t.Fatalf("the request the relay refused still counts: %v", m.sent)
	}
	// Seven such refusals in the hour, each after the last wait: then a
	// real request still goes.
	for range 6 {
		c.add(5 * time.Minute)
		relayWaits(f, c, time.Minute)
		_ = ensure(t, m)
	}
	c.add(time.Minute)
	f.answer("device.session.request", ok(`{"request_id":"r1","exp":"`+c.now().Add(10*time.Minute).Format(time.RFC3339)+`"}`))
	if err := ensure(t, m); !errors.Is(err, ErrAccessRequested) {
		t.Fatalf("after the relay's waits: %v, want the request sent", err)
	}
	if n := f.count("device.session.request"); n != 8 {
		t.Fatalf("%d requests, want 8", n)
	}
}

// TestAnOpenRoundSpendsNoRequestSlot: a device.session.request not sent
// because the vault client is reading for a newer token after a refused
// one (vaultconn.ErrRoundOpen, VAULT-MESSAGING §8.6) isn't counted against
// the six an hour; the answer is vault_unreachable.
func TestAnOpenRoundSpendsNoRequestSlot(t *testing.T) {
	f, _, m := setup(none)
	f.answer("device.session.request", func() (*vaultconn.Response, error) { return nil, vaultconn.ErrRoundOpen })
	var e *Error
	if err := ensure(t, m); !errors.As(err, &e) || e.Code != ErrUnreachable.Code || e.Text != vaultconn.TextRenewing {
		t.Fatalf("Ensure in an open round: %#v", err)
	}
	if len(m.sent) != 0 {
		t.Fatalf("the request not sent still counts: %v", m.sent)
	}
}

// TestMaybeTakenRequestCounts: a device.session.request that ends as an
// open round or a relay's wait, but an earlier deposit of which may have
// been taken (vaultconn.VaultMayHave), counts against the six an hour: it
// may have reached the phone. The relay's wait is kept all the same.
func TestMaybeTakenRequestCounts(t *testing.T) {
	f, c, m := setup(none)
	f.answer("device.session.request", func() (*vaultconn.Response, error) {
		return nil, fmt.Errorf("%w (%w)", vaultconn.ErrRoundOpen, vaultconn.ErrDeposited)
	})
	var e *Error
	if err := ensure(t, m); !errors.As(err, &e) || e.Code != ErrUnreachable.Code || e.Text != ErrUnreachable.Text {
		t.Fatalf("Ensure: %#v", err)
	}
	if len(m.sent) != 1 {
		t.Fatalf("the request that may have been taken counts %d times, want 1", len(m.sent))
	}
	c.add(time.Minute)
	f.answer("device.session.request", func() (*vaultconn.Response, error) {
		rw := &vaultconn.RelayWait{Type: "device.session.request", Until: c.now().Add(5 * time.Minute), Wait: 5 * time.Minute, Code: "relay HTTP 429 rate_limited"}
		return nil, fmt.Errorf("%w (%w)", rw, vaultconn.ErrDeposited)
	})
	if err := ensure(t, m); !errors.As(err, &e) || e.Code != ErrUnreachable.Code || !e.Until.Equal(c.now().Add(5*time.Minute)) {
		t.Fatalf("Ensure after a relay's wait: %#v", err)
	}
	if len(m.sent) != 2 {
		t.Fatalf("%d counted, want 2", len(m.sent))
	}
}

// TestSessionChecksInAnOpenRound: vault.status (Verify) and the grant-list
// probe (Start) kept back by an open round say so (TextRenewing), as a
// request does; one the vault may have gets the plain unreachable text.
func TestSessionChecksInAnOpenRound(t *testing.T) {
	live := pairing.Access{State: pairing.AccessActive, SessionID: "s", ExpiresAt: t0.Add(time.Hour)}
	for _, tc := range []struct {
		name string
		err  error
		text string
	}{
		{"not sent", vaultconn.ErrRoundOpen, vaultconn.TextRenewing},
		{"may have been taken", fmt.Errorf("%w (%w)", vaultconn.ErrRoundOpen, vaultconn.ErrDeposited), ErrUnreachable.Text},
	} {
		round := func() (*vaultconn.Response, error) { return nil, tc.err }
		f, _, m := setup(live)
		f.answer("vault.status", round)
		m.Suspect()
		var e *Error
		if err := m.Verify(context.Background()); !errors.As(err, &e) || e.Code != ErrUnreachable.Code || e.Text != tc.text {
			t.Errorf("%s: Verify: %#v", tc.name, err)
		}
		f, _, m = setup(live)
		f.answer("leash.grant.list", round)
		if err := m.Start(context.Background()); !errors.As(err, &e) || e.Code != ErrUnreachable.Code || e.Text != tc.text {
			t.Errorf("%s: Start: %#v", tc.name, err)
		}
	}
}
