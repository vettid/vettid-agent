package pairing

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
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

// stateHolds reports whether any file of the state directory holds b.
func (e *env) stateHolds(b []byte) bool {
	e.t.Helper()
	found := false
	_ = filepath.WalkDir(e.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if raw, err := os.ReadFile(p); err == nil && bytes.Contains(raw, b) {
			found = true
		}
		return nil
	})
	return found
}

// A short code pairs (AGENT-PLAN §4.3 step 2): one redeem, then the
// handshake from the opened bundle, the SAS and the approval, as for a
// link. The code is never shown or saved.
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
			if e.stateHolds([]byte(plain)) {
				t.Error("the state directory holds the code")
			}
			if n := e.v.Redeems(); n != 1 {
				t.Errorf("%d redeems, want 1", n)
			}
			r, st := e.record()
			if r == nil || r.Phase != PhasePaired || st.DeviceID != pairtest.DeviceID || st.Vault == nil ||
				!sameRelay(st.Vault.RelayURL, pairtest.ShortCodeRelay) {
				t.Fatalf("record %+v", r)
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
				t.Errorf("a record was saved: %+v", r)
			}
			e.checkNoSecrets(code)
		})
	}
}
