package pairing

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/invite"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-agent/internal/state"
)

// shortOpts makes Pair reach the test relay as pairtest.ShortCodeRelay,
// with --relay as the phone shows it and room for the derivations.
func shortOpts(e *env, relay string) func(*Options) {
	return func(o *Options) {
		o.HTTP = e.v.HostClient()
		o.Relay = relay
		o.freeMemory = func() (uint64, bool) { return 1 << 34, true }
	}
}

func (e *env) shortCode(vaultURL string) string {
	e.t.Helper()
	c, err := e.v.ShortCode(10*time.Minute, vaultURL)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// A short code pairs (AGENT-PLAN §4.3 step 2): one redeem, then the
// handshake from the opened bundle, the SAS and the approval, as for a
// link. The code is never shown.
func TestPairShortCode(t *testing.T) {
	for _, tc := range []struct{ name, vaultURL, relay string }{
		{"as the phone shows it", "", "example.com"},
		{"the vault's URL as provisioned", "https://Example.com:443/", "https://example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			code := e.shortCode(tc.vaultURL)
			if err := e.pair(context.Background(), code, shortOpts(e, tc.relay)); err != nil {
				t.Fatalf("Pair: %v\n%s", err, e.out)
			}
			out := e.out.String()
			shown, _ := FormatSAS(e.v.SAS())
			at := 0
			for _, w := range []string{textContacting, "Check that your phone shows the same code: " + shown + ".", TextWaiting, TextPaired} {
				i := strings.Index(out[at:], w)
				if i < 0 {
					t.Fatalf("output lacks %q in order:\n%s", w, out)
				}
				at += i + len(w)
			}
			e.checkNoSecrets(code)
			plain := strings.ReplaceAll(code, "-", "")
			if strings.Contains(out, plain) || strings.Contains(out, code[:4]) || strings.Contains(out, code[5:]) {
				t.Error("the output holds the code or a half of it")
			}
			if n := e.v.Redeems(); n != 1 {
				t.Errorf("%d redeems, want 1", n)
			}
			r, st := e.record()
			if r == nil || r.Phase != PhasePaired || st.DeviceID != pairtest.DeviceID || st.Vault == nil ||
				!sameRelay(st.Vault.RelayURL, pairtest.ShortCodeRelay) {
				t.Fatalf("record: %v", r != nil)
			}
		})
	}
}

// Refusals before or at the redeem: a code with a symbol outside the
// alphabet and a --relay with no canonical form contact nothing; too
// little memory reads the salts but redeems nothing; an unknown code is
// redeemed once and ends with "didn't work". Nothing is saved.
func TestPairShortCodeRefused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		code    func(e *env) string
		adjust  func(e *env) func(*Options)
		want    error
		redeems int
		contact bool
	}{
		{"symbol", func(*env) string { return "ABCD-EFG0" }, func(e *env) func(*Options) { return shortOpts(e, "example.com") }, ErrCodeSymbols, 0, false},
		{"relay flag", func(e *env) string { return e.shortCode("") }, func(e *env) func(*Options) { return shortOpts(e, "http://example.com") }, ErrRelayFlag, 0, false},
		{"memory", func(e *env) string { return e.shortCode("") }, func(e *env) func(*Options) {
			return func(o *Options) {
				shortOpts(e, "example.com")(o)
				o.freeMemory = func() (uint64, bool) { return 64 << 20, true }
			}
		}, ErrCodeMemory, 0, true},
		{"unknown", func(e *env) string { e.shortCode(""); return "ABCD-EFGH" }, func(e *env) func(*Options) { return shortOpts(e, "example.com") }, ErrCodeDidntWork, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			code := tc.code(e)
			err := e.pair(context.Background(), code, tc.adjust(e))
			if !errors.Is(err, tc.want) {
				t.Fatalf("Pair: %v, want %v", err, tc.want)
			}
			if n := e.v.Redeems(); n != tc.redeems {
				t.Errorf("%d redeems, want %d", n, tc.redeems)
			}
			if !tc.contact && len(e.v.Requests()) != 0 {
				t.Errorf("the relay was contacted: %v", e.v.Requests())
			}
			if r, _ := e.record(); r != nil {
				t.Errorf("a record was saved (phase %s)", r.Phase)
			}
			e.checkNoSecrets(code)
		})
	}
}

// After the redeem: a handshake the relay refuses ends with "didn't
// work", and the state written for it is wiped; the code was redeemed
// once.
func TestPairShortCodeAfterRedeem(t *testing.T) {
	e := newEnv(t)
	code := e.shortCode("")
	e.v.SetInitError(&pairtest.RelayError{Status: 400, Code: "bad_request"})
	err := e.pair(context.Background(), code, shortOpts(e, "example.com"))
	if !errors.Is(err, ErrCodeDidntWork) {
		t.Fatalf("Pair: %v", err)
	}
	if r, _ := e.record(); r != nil {
		t.Errorf("a record was left (phase %s)", r.Phase)
	}
	if n := e.v.Redeems(); n != 1 {
		t.Errorf("%d redeems, want 1", n)
	}
	e.checkNoSecrets(code)
}

// An interruption before the redeem sends nothing to redeem; one during
// it ends the pairing with the usual text. Nothing is saved either way.
func TestPairShortCodeInterrupted(t *testing.T) {
	for _, during := range []bool{false, true} {
		e := newEnv(t)
		code := e.shortCode("")
		ctx, cancel := context.WithCancel(context.Background())
		adjust := func(o *Options) {
			shortOpts(e, "example.com")(o)
			if !during {
				prot := o.Protector
				o.Protector = func() (p state.Protector, n string, err error) {
					cancel()
					return prot()
				}
			}
		}
		if during {
			e.v.SetOnRedeem(cancel)
		}
		err := e.pair(ctx, code, adjust)
		cancel()
		if !errors.Is(err, ErrInterrupted) {
			t.Fatalf("during %v: %v", during, err)
		}
		want := 0
		if during {
			want = 1
		}
		if n := e.v.Redeems(); n != want {
			t.Errorf("during %v: %d redeems, want %d", during, n, want)
		}
		if r, _ := e.record(); r != nil {
			t.Errorf("during %v: a record was saved (phase %s)", during, r.Phase)
		}
	}
}

// A link pairs as before when --relay is given: --relay is for a short
// code only.
func TestPairLinkIgnoresRelay(t *testing.T) {
	e := newEnv(t)
	code := e.code(invite.KindAgent, 10*time.Minute)
	if err := e.pair(context.Background(), code, shortOpts(e, "relay.example.org")); err != nil {
		t.Fatalf("Pair: %v\n%s", err, e.out)
	}
	if r, _ := e.record(); r == nil || r.Phase != PhasePaired {
		t.Fatalf("record: %v", r != nil)
	}
	if n := e.v.Redeems(); n != 0 {
		t.Errorf("%d redeems", n)
	}
}
