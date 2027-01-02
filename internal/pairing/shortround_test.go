package pairing

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vettid/vettid-agent/internal/state"
)

// The approved texts (Ground Control 17983), copied here: a reworded
// constant fails.
func TestShortCodeTextsApproved(t *testing.T) {
	for got, want := range map[string]string{
		TextStartCode:     "Type the pairing code from Devices & agents on your phone, or paste its link. The code expires 10 minutes after the phone showed it.",
		TextCodeSymbols:   "codes never contain 0, 1, I, L or O",
		TextCodeDidntWork: "That code didn't work. Check it, or choose Show a link instead on your phone and paste the link here.",
		TextCodeClock:     "Couldn't check the code: this computer's clock may be wrong. Check it, or choose Show a link instead on your phone and paste the link here.",
		TextCodeRelay:     "Couldn't reach the relay. Try again, or get a new code on your phone.",
		TextCodeMemory:    "This computer doesn't have enough free memory to check the code (about 350 MB). Close something and try again.",
	} {
		if got != want {
			t.Errorf("text %q, approved %q", got, want)
		}
	}
}

// The memory is read again after the tags and before the redeem, since
// x needs the same room once the code is spent: without it, nothing is
// redeemed.
func TestShortCodeMemoryBeforeRedeem(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	r := vectorRedeemer(t, v, f)
	var reads atomic.Int32
	r.freeMemory = func() (uint64, bool) {
		if reads.Add(1) == 1 {
			return 1 << 34, true
		}
		return codeRoom - 1, true
	}
	_, err := r.redeem(context.Background(), vectorCode(t, v.Code))
	checkOutcome(t, err, ErrCodeMemory)
	if reads.Load() != 2 || f.redeems.Load() != 0 {
		t.Errorf("%d memory reads, %d redeems", reads.Load(), f.redeems.Load())
	}
}

// The salts answer counts only as a 200 that reads: a redirect, another
// 2xx, a whole answer too long, trailing data or one that does not read
// is "didn't work"; a body cut off by the network is the relay text.
// Nothing is redeemed.
func TestShortCodeSaltsAnswers(t *testing.T) {
	v := loadPairCode(t)
	good := `{"salts":[{"salt_id":"` + v.SaltID + `","epoch":` + strconv.FormatInt(v.Epoch, 10) + `,"nonce":"` + v.NonceB64 + `"}]}`
	for _, c := range []struct {
		name string
		do   func(w http.ResponseWriter)
		want error
	}{
		{"redirect", func(w http.ResponseWriter) {
			w.Header().Set("Location", "/v1/pair-code/salts")
			w.WriteHeader(http.StatusFound)
		}, ErrCodeDidntWork},
		{"204", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }, ErrCodeDidntWork},
		{"201", func(w http.ResponseWriter) { w.WriteHeader(http.StatusCreated); _, _ = w.Write([]byte(good)) }, ErrCodeDidntWork},
		{"too long", func(w http.ResponseWriter) {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(good + strings.Repeat(" ", maxSaltsAnswer)))
		}, ErrCodeDidntWork},
		{"trailing", func(w http.ResponseWriter) { w.WriteHeader(200); _, _ = w.Write([]byte(good + "{}")) }, ErrCodeDidntWork},
		{"unreadable", func(w http.ResponseWriter) { w.WriteHeader(200); _, _ = w.Write([]byte(`{"salts":`)) }, ErrCodeDidntWork},
		{"cut", func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(good[:20]))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				c.Close()
			}
		}, ErrCodeRelay},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := vectorRelay(t, v)
			f.salts = c.do
			_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
			checkOutcome(t, err, c.want)
			if f.redeems.Load() != 0 {
				t.Errorf("%d redeems", f.redeems.Load())
			}
		})
	}
	// The control: the same answer, whole, reads.
	f := vectorRelay(t, v)
	f.salts = func(w http.ResponseWriter) { w.WriteHeader(200); _, _ = w.Write([]byte(good)) }
	if _, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code)); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// The redeem's answer: a 2xx other than 200, and a 200 with trailing
// data, are "didn't work", after the one redeem.
func TestShortCodeRedeemAnswers(t *testing.T) {
	v := loadPairCode(t)
	for _, c := range []struct {
		name string
		do   func(w http.ResponseWriter, inner func(http.ResponseWriter, []byte), body []byte)
	}{
		{"201", func(w http.ResponseWriter, _ func(http.ResponseWriter, []byte), _ []byte) {
			serveJSON(w, http.StatusCreated, map[string]any{"claim_id": v.ClaimID, "salt": v.SCB64, "blob": v.BlobB64})
		}},
		{"trailing", func(w http.ResponseWriter, _ func(http.ResponseWriter, []byte), _ []byte) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"claim_id":"` + v.ClaimID + `","salt":"` + v.SCB64 + `","blob":"` + v.BlobB64 + `"}{}`))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := vectorRelay(t, v)
			inner := f.redeem
			f.redeem = func(w http.ResponseWriter, body []byte) { c.do(w, inner, body) }
			_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
			checkOutcome(t, err, ErrCodeDidntWork)
			if f.redeems.Load() != 1 {
				t.Errorf("%d redeems", f.redeems.Load())
			}
		})
	}
}

// Through Pair: a bundle naming another relay as the vault's is "didn't
// work" after the one redeem, and nothing is saved.
func TestPairShortCodeAnotherRelay(t *testing.T) {
	e := newEnv(t)
	code := e.shortCode("https://relay.example.org")
	err := e.pair(context.Background(), code, shortOpts(e, "example.com"))
	if !errors.Is(err, ErrCodeDidntWork) {
		t.Fatalf("Pair: %v", err)
	}
	if n := e.v.Redeems(); n != 1 {
		t.Errorf("%d redeems", n)
	}
	if r, _ := e.record(); r != nil {
		t.Errorf("a record was left (phase %s)", r.Phase)
	}
}

// The state is saved (started) before PairBundle sends hs.init: when the
// vault sees hs.init, the state file is there.
func TestPairShortCodeSavedBeforeInit(t *testing.T) {
	e := newEnv(t)
	code := e.shortCode("")
	var seen atomic.Value
	e.v.SetOnInit(func() { seen.Store(stateFileExists(e.dir)) })
	if err := e.pair(context.Background(), code, shortOpts(e, "example.com")); err != nil {
		t.Fatalf("Pair: %v", err)
	}
	if b, _ := seen.Load().(bool); !b {
		t.Fatalf("the state file was not there at hs.init (seen %v)", seen.Load())
	}
}

// stateFileExists reports whether the state directory dir holds the
// state file.
func stateFileExists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, state.StateFileName))
	return err == nil
}
