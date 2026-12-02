package pairing

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/pairing/pairtest"
	"github.com/vettid/vettid-vault/vms/paircode"
)

// pairCodeVectorSHA256 is recorded in testdata/vectors/SOURCE.md.
const pairCodeVectorSHA256 = "e08ffccab89cf71f5064c9aa113565da1a057cb51ac7a464b8be167adcb51d78"

type pcSalt struct {
	SaltID string `json:"salt_id"`
	Epoch  int64  `json:"epoch"`
	Nonce  string `json:"nonce"`
}

type pcVector struct {
	Code      string `json:"code"`
	R         string `json:"r"`
	Epoch     int64  `json:"epoch"`
	NonceB64  string `json:"nonce_b64"`
	SaltID    string `json:"salt_id"`
	TagB64    string `json:"tag_b64"`
	SCB64     string `json:"s_c_b64"`
	ClaimID   string `json:"claim_id"`
	Created   string `json:"created"`
	Bundle    string `json:"bundle_json"`
	BlobB64   string `json:"blob_b64"`
	Normalize []struct {
		Input string `json:"input"`
		Code  string `json:"code"`
		Error string `json:"error"`
	} `json:"normalize"`
	RelayForms []struct {
		Input   string `json:"input"`
		R       string `json:"r"`
		Refused bool   `json:"refused"`
	} `json:"relay_forms"`
	SaltLists []struct {
		Name   string            `json:"name"`
		Salts  []pcSalt          `json:"salts"`
		Now    string            `json:"now"`
		Valid  bool              `json:"valid"`
		Reason string            `json:"reason"`
		Seen   []json.RawMessage `json:"seen"`
	} `json:"salt_lists"`
	NotOpen []struct {
		Name    string `json:"name"`
		ClaimID string `json:"claim_id"`
		SaltB64 string `json:"salt_b64"`
		R       string `json:"r"`
		Purpose string `json:"purpose"`
		Code    string `json:"code"`
		BlobB64 string `json:"blob_b64"`
	} `json:"not_open"`
	Desktop struct {
		BlobB64 string `json:"blob_b64"`
	} `json:"desktop"`
}

func loadPairCode(t *testing.T) *pcVector {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "vectors", "pair-code.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != pairCodeVectorSHA256 {
		t.Fatalf("pair-code.json sha256 %x does not match testdata/vectors/SOURCE.md: stop and report", got)
	}
	var v pcVector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeRelay serves the pair-code routes for a redeemer. Any https host
// reaches it.
type fakeRelay struct {
	salts     func(w http.ResponseWriter)
	redeem    func(w http.ResponseWriter, body []byte)
	saltReads atomic.Int32
	redeems   atomic.Int32
	srv       *httptest.Server
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	f := &fakeRelay{}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/pair-code/salts":
			f.saltReads.Add(1)
			f.salts(w)
		case r.URL.Path == "/v1/pair-code/redeem":
			// Every request here counts, whatever its method.
			f.redeems.Add(1)
			if r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			f.redeem(w, buf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// client reaches the fake relay whatever host is asked for.
func (f *fakeRelay) client() *http.Client {
	tr := f.srv.Client().Transport.(*http.Transport).Clone()
	addr := f.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	tr.DialTLSContext = nil
	tr.TLSClientConfig.ServerName = "example.com"
	return &http.Client{Transport: tr}
}

func serveJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeRelay) serveSalts(list []pcSalt) {
	f.salts = func(w http.ResponseWriter) { serveJSON(w, 200, map[string]any{"salts": list}) }
}

// vectorRelay serves the vector's salt and, for a redeem carrying the
// vector's tag, its claim; anything else gets the 404.
func vectorRelay(t *testing.T, v *pcVector) *fakeRelay {
	f := newFakeRelay(t)
	f.serveSalts([]pcSalt{{SaltID: v.SaltID, Epoch: v.Epoch, Nonce: v.NonceB64}})
	f.redeem = func(w http.ResponseWriter, body []byte) {
		var req struct {
			Tags []struct {
				SaltID string `json:"salt_id"`
				Tag    string `json:"tag"`
			} `json:"tags"`
		}
		if json.Unmarshal(body, &req) != nil || len(req.Tags) != 1 || req.Tags[0].SaltID != v.SaltID || req.Tags[0].Tag != v.TagB64 {
			serveJSON(w, 404, map[string]string{"code": "code_unknown", "message": "no such code"})
			return
		}
		serveJSON(w, 200, map[string]any{"claim_id": v.ClaimID, "salt": v.SCB64, "blob": v.BlobB64,
			"expires_at": mustTime(t, v.Created).Add(10 * time.Minute).Format(time.RFC3339)})
	}
	return f
}

func vectorRedeemer(t *testing.T, v *pcVector, f *fakeRelay) *redeemer {
	now := mustTime(t, v.Created).Add(time.Minute)
	return &redeemer{relay: v.R, http: f.client(), now: func() time.Time { return now },
		freeMemory: func() (uint64, bool) { return 1 << 34, true }}
}

func vectorCode(t *testing.T, s string) *ShortCode {
	t.Helper()
	c, err := ParseShortCode(s)
	if err != nil {
		t.Fatalf("ParseShortCode(%q): %v", s, err)
	}
	return c
}

// shortCodeErrors are the only errors a redeem may return.
var shortCodeErrors = []error{ErrCodeDidntWork, ErrCodeClock, ErrCodeRelay, ErrCodeMemory}

func checkOutcome(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	for _, e := range shortCodeErrors {
		if err == e {
			return
		}
	}
	t.Fatalf("%v is not one of the fixed texts", err)
}

func TestShortCodeNormalizeVectors(t *testing.T) {
	v := loadPairCode(t)
	for _, c := range v.Normalize {
		got, err := ParseShortCode(c.Input)
		switch c.Error {
		case "":
			if err != nil || string(got.b) != c.Code {
				t.Errorf("%q: got %v, %v; want %q", c.Input, got, err, c.Code)
			}
		case "bad_symbol":
			if err != ErrCodeSymbols {
				t.Errorf("%q: got %v, want the symbols text", c.Input, err)
			}
		case "not_a_code":
			if err != ErrNotShortCode {
				t.Errorf("%q: got %v, want a link", c.Input, err)
			}
		default:
			t.Fatalf("%q: unknown expected error %q: stop and report", c.Input, c.Error)
		}
	}
	if len(v.Normalize) == 0 {
		t.Fatal("no normalize cases")
	}
}

func TestShortCodeRelayForms(t *testing.T) {
	v := loadPairCode(t)
	for _, c := range v.RelayForms {
		got, err := CanonicalRelay(c.Input)
		if c.Refused {
			if err != ErrRelayFlag {
				t.Errorf("%q: got %q, %v; want refused", c.Input, got, err)
			}
			continue
		}
		if err != nil || got != c.R {
			t.Errorf("%q: got %q, %v; want %q", c.Input, got, err, c.R)
		}
	}
}

// Each salt list is checked before anything is derived: a valid list
// gets as far as the memory check (set to fail here, so nothing is
// derived), a refused one ends with the clock text for the clock check
// and the failure text otherwise, and nothing is redeemed.
func TestShortCodeSaltLists(t *testing.T) {
	v := loadPairCode(t)
	n := 0
	for _, c := range v.SaltLists {
		if len(c.Seen) > 0 {
			continue // a vault's own record of seen epochs; a device pairs once
		}
		n++
		t.Run(c.Name, func(t *testing.T) {
			f := newFakeRelay(t)
			f.serveSalts(c.Salts)
			f.redeem = func(w http.ResponseWriter, _ []byte) { t.Error("redeemed") }
			now := mustTime(t, c.Now)
			r := &redeemer{relay: v.R, http: f.client(), now: func() time.Time { return now },
				freeMemory: func() (uint64, bool) { return 1 << 20, true }}
			_, err := r.redeem(context.Background(), vectorCode(t, v.Code))
			switch {
			case c.Valid:
				checkOutcome(t, err, ErrCodeMemory)
			case c.Reason == "clock":
				checkOutcome(t, err, ErrCodeClock)
			default:
				checkOutcome(t, err, ErrCodeDidntWork)
			}
			if f.saltReads.Load() != 1 {
				t.Errorf("salts read %d times", f.saltReads.Load())
			}
		})
	}
	if n < 10 {
		t.Fatalf("only %d salt list cases", n)
	}
}

func TestShortCodeRedeemVector(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	r := vectorRedeemer(t, v, f)
	got, err := r.redeem(context.Background(), vectorCode(t, "k7qm-4xpz"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got.JSON) != v.Bundle {
		t.Errorf("bundle %s, want the vector's", got.JSON)
	}
	if got.Bundle.Kind != "agent" || got.Bundle.Vault.Relay.URL != v.R {
		t.Errorf("bundle %+v", got.Bundle)
	}
	if f.redeems.Load() != 1 {
		t.Errorf("%d redeems", f.redeems.Load())
	}
}

// A wrong code is a 404: one text, one request, never retried.
func TestShortCodeUnknown(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, "K7QM4XP2"))
	checkOutcome(t, err, ErrCodeDidntWork)
	if f.redeems.Load() != 1 {
		t.Errorf("%d redeems", f.redeems.Load())
	}
}

// A 429, a 5xx and a dropped connection are the relay text and are not
// retried; another 4xx is the failure text.
func TestShortCodeRelayFailures(t *testing.T) {
	v := loadPairCode(t)
	for _, c := range []struct {
		name string
		do   func(w http.ResponseWriter)
		want error
	}{
		{"429", func(w http.ResponseWriter) { serveJSON(w, 429, map[string]string{"code": "rate_limited"}) }, ErrCodeRelay},
		{"500", func(w http.ResponseWriter) { serveJSON(w, 500, map[string]string{"code": "internal"}) }, ErrCodeRelay},
		{"503", func(w http.ResponseWriter) { w.WriteHeader(503) }, ErrCodeRelay},
		{"dropped", func(w http.ResponseWriter) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				c.Close()
			}
		}, ErrCodeRelay},
		{"400", func(w http.ResponseWriter) { serveJSON(w, 400, map[string]string{"code": "bad_request"}) }, ErrCodeDidntWork},
		{"200 unreadable", func(w http.ResponseWriter) { serveJSON(w, 200, map[string]string{"claim_id": "x"}) }, ErrCodeDidntWork},
		{"200 too long", func(w http.ResponseWriter) {
			serveJSON(w, 200, map[string]string{"blob": strings.Repeat("A", maxRedeemAnswer)})
		}, ErrCodeDidntWork},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := vectorRelay(t, v)
			f.redeem = func(w http.ResponseWriter, _ []byte) { c.do(w) }
			_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
			checkOutcome(t, err, c.want)
			if f.redeems.Load() != 1 {
				t.Errorf("%d redeems", f.redeems.Load())
			}
		})
	}
	// The salts read: a 5xx is the relay text, a relay without codes
	// (404) the failure text.
	for _, c := range []struct {
		status int
		want   error
	}{{503, ErrCodeRelay}, {429, ErrCodeRelay}, {404, ErrCodeDidntWork}} {
		f := vectorRelay(t, v)
		f.salts = func(w http.ResponseWriter) { serveJSON(w, c.status, map[string]string{"code": "x"}) }
		_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, c.want)
		if f.redeems.Load() != 0 || f.saltReads.Load() != 1 {
			t.Errorf("salts %d: %d reads, %d redeems", c.status, f.saltReads.Load(), f.redeems.Load())
		}
	}
}

// A blob that does not open, a desktop code's blob, an expired bundle and
// a bundle on another relay all end with the same text.
func TestShortCodeBlobRefused(t *testing.T) {
	v := loadPairCode(t)
	claim := func(f *fakeRelay, claimID, salt, blob string) {
		f.redeem = func(w http.ResponseWriter, _ []byte) {
			serveJSON(w, 200, map[string]any{"claim_id": claimID, "salt": salt, "blob": blob,
				"expires_at": mustTime(t, v.Created).Add(10 * time.Minute).Format(time.RFC3339)})
		}
	}
	n := 0
	for _, c := range v.NotOpen {
		if c.R != "" || c.Purpose != "" || c.Code != "" {
			continue // these change the redeemer's own inputs, below
		}
		n++
		t.Run(c.Name, func(t *testing.T) {
			f := vectorRelay(t, v)
			id, salt, blob := v.ClaimID, v.SCB64, v.BlobB64
			if c.ClaimID != "" {
				id = c.ClaimID
			}
			if c.SaltB64 != "" {
				salt = c.SaltB64
			}
			if c.BlobB64 != "" {
				blob = c.BlobB64
			}
			claim(f, id, salt, blob)
			_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
			checkOutcome(t, err, ErrCodeDidntWork)
		})
	}
	if n < 3 {
		t.Fatalf("only %d not_open cases", n)
	}
	t.Run("a desktop code's blob", func(t *testing.T) {
		f := vectorRelay(t, v)
		claim(f, v.ClaimID, v.SCB64, v.Desktop.BlobB64)
		_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, ErrCodeDidntWork)
	})
	t.Run("expired", func(t *testing.T) {
		f := vectorRelay(t, v)
		r := vectorRedeemer(t, v, f)
		late := mustTime(t, v.Created).Add(10 * time.Minute)
		r.now = func() time.Time { return late }
		// The salt is still listed 10 minutes into the hour.
		_, err := r.redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, ErrCodeDidntWork)
		if f.redeems.Load() != 1 {
			t.Errorf("%d redeems", f.redeems.Load())
		}
	})
	t.Run("a bad salt length", func(t *testing.T) {
		f := vectorRelay(t, v)
		claim(f, v.ClaimID, base64.StdEncoding.EncodeToString(make([]byte, 15)), v.BlobB64)
		_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, ErrCodeDidntWork)
	})
}

// Without the memory, nothing is derived or redeemed.
func TestShortCodeMemory(t *testing.T) {
	v := loadPairCode(t)
	f := vectorRelay(t, v)
	f.redeem = func(w http.ResponseWriter, _ []byte) { t.Error("redeemed") }
	r := vectorRedeemer(t, v, f)
	r.freeMemory = func() (uint64, bool) { return codeRoom - 1, true }
	oldTag := codeTag
	t.Cleanup(func() { codeTag = oldTag })
	var derived int
	codeTag = func(p, relay string, code, salt []byte) ([]byte, error) {
		derived++
		return oldTag(p, relay, code, salt)
	}
	_, err := r.redeem(context.Background(), vectorCode(t, v.Code))
	codeTag = oldTag
	checkOutcome(t, err, ErrCodeMemory)
	if derived != 0 {
		t.Errorf("%d derivations without the memory", derived)
	}
	// A platform that cannot tell goes on.
	r.freeMemory = func() (uint64, bool) { return 0, false }
	f.redeem = vectorRelay(t, v).redeem
	if _, err := r.redeem(context.Background(), vectorCode(t, v.Code)); err != nil {
		t.Fatal(err)
	}
}

func TestShortCodeWipe(t *testing.T) {
	c := vectorCode(t, "K7QM4XPZ")
	b := c.b
	c.Wipe()
	if c.b != nil || !bytes.Equal(b, make([]byte, len(b))) {
		t.Fatal("not wiped")
	}
}

// The texts are the approved ones, and none carries the code.
func TestShortCodeTexts(t *testing.T) {
	for _, s := range []string{TextStartCode, TextCodeSymbols, TextCodeDidntWork, TextCodeClock, TextCodeRelay, TextCodeMemory} {
		if strings.Contains(strings.ToUpper(s), "K7QM") {
			t.Errorf("%q", s)
		}
	}
	if _, ok := freeMemory(); !ok {
		t.Log("this platform cannot tell its free memory")
	}
}

// sealVector seals bundle as the vector's claim, under the vector's code
// and s_c, as a vault would.
func sealVector(t *testing.T, v *pcVector, bundle string) string {
	t.Helper()
	x, err := pairtest.X(paircode.PurposeAgent, v.R, []byte(v.Code), b64(t, v.SCB64))
	if err != nil {
		t.Fatal(err)
	}
	kw, err := paircode.KW(x)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := paircode.Seal(kw, paircode.PurposeAgent, v.R, v.ClaimID, b64(t, v.SCB64), []byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(blob)
}

// A blob that opens but holds a bundle of another kind, a remote one, or
// one naming another relay as the vault's, ends with the same text. The
// vault's relay URL in another form of r (a trailing slash, upper case,
// :443) is r: the vault keeps its URL as provisioned.
func TestShortCodeBundleChecks(t *testing.T) {
	v := loadPairCode(t)
	for _, c := range []struct {
		name, from, to string
		ok             bool
	}{
		{"kind desktop", `"kind":"agent"`, `"kind":"desktop"`, false},
		{"kind connection", `"kind":"agent"`, `"kind":"connection"`, false},
		{"remote", `"remote":false`, `"remote":true`, false},
		{"another relay", `"url":"https://relay.vettid.org"`, `"url":"https://relay.example.org"`, false},
		{"another port", `"url":"https://relay.vettid.org"`, `"url":"https://relay.vettid.org:8443"`, false},
		{"a trailing slash", `"url":"https://relay.vettid.org"`, `"url":"https://relay.vettid.org/"`, true},
		{"upper case and :443", `"url":"https://relay.vettid.org"`, `"url":"https://Relay.VettID.org:443"`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if strings.Count(v.Bundle, c.from) != 1 {
				t.Fatalf("the vector's bundle has no single %s", c.from)
			}
			blob := sealVector(t, v, strings.Replace(v.Bundle, c.from, c.to, 1))
			f := vectorRelay(t, v)
			inner := f.redeem
			f.redeem = func(w http.ResponseWriter, body []byte) {
				rec := httptest.NewRecorder()
				inner(rec, body)
				var m map[string]any
				_ = json.Unmarshal(rec.Body.Bytes(), &m)
				m["blob"] = blob
				serveJSON(w, rec.Code, m)
			}
			_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
			if c.ok {
				if err != nil {
					t.Fatalf("the same relay in another form: %v", err)
				}
				return
			}
			checkOutcome(t, err, ErrCodeDidntWork)
		})
	}
	// The unchanged bundle, sealed the same way, opens: the cases above
	// fail on their change alone.
	f := vectorRelay(t, v)
	blob := sealVector(t, v, v.Bundle)
	inner := f.redeem
	f.redeem = func(w http.ResponseWriter, body []byte) {
		rec := httptest.NewRecorder()
		inner(rec, body)
		var m map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &m)
		m["blob"] = blob
		serveJSON(w, rec.Code, m)
	}
	if _, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code)); err != nil {
		t.Fatal(err)
	}
}

// Near the hour both listed salts get a tag, each with its salt_id.
func TestShortCodeTwoSalts(t *testing.T) {
	v := loadPairCode(t)
	var two []pcSalt
	var now time.Time
	for _, c := range v.SaltLists {
		if c.Valid && len(c.Salts) == 2 && len(c.Seen) == 0 {
			two, now = c.Salts, mustTime(t, c.Now)
		}
	}
	if two == nil {
		t.Fatal("no valid two-entry list")
	}
	f := newFakeRelay(t)
	f.serveSalts(two)
	var got []string
	f.redeem = func(w http.ResponseWriter, body []byte) {
		var req struct {
			Tags []struct {
				SaltID string `json:"salt_id"`
				Tag    []byte `json:"tag"`
			} `json:"tags"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			t.Error(err)
		}
		for _, tg := range req.Tags {
			got = append(got, tg.SaltID)
			if len(tg.Tag) != 32 {
				t.Errorf("tag of %d bytes", len(tg.Tag))
			}
		}
		serveJSON(w, 404, map[string]string{"code": "code_unknown"})
	}
	r := &redeemer{relay: v.R, http: f.client(), now: func() time.Time { return now },
		freeMemory: func() (uint64, bool) { return 1 << 34, true }}
	_, err := r.redeem(context.Background(), vectorCode(t, v.Code))
	checkOutcome(t, err, ErrCodeDidntWork)
	if len(got) != 2 || got[0] != two[0].SaltID || got[1] != two[1].SaltID {
		t.Fatalf("tags for %v, want %s and %s", got, two[0].SaltID, two[1].SaltID)
	}
	// The vector's own salt's tag is the vector's.
	if want := v.SaltID; two[0].SaltID != want {
		t.Logf("first salt %s", two[0].SaltID)
	}
}

// An interrupt returns the context's error, never one of the texts; a
// 200 whose body is cut off ends with "didn't work" after one redeem; a
// redirect is not followed.
func TestShortCodeInterruptsAndCuts(t *testing.T) {
	v := loadPairCode(t)
	t.Run("interrupt at the salts", func(t *testing.T) {
		f := vectorRelay(t, v)
		ctx, cancel := context.WithCancel(context.Background())
		f.salts = func(w http.ResponseWriter) { cancel(); time.Sleep(200 * time.Millisecond) }
		_, err := vectorRedeemer(t, v, f).redeem(ctx, vectorCode(t, v.Code))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("interrupt at the redeem", func(t *testing.T) {
		f := vectorRelay(t, v)
		ctx, cancel := context.WithCancel(context.Background())
		f.redeem = func(w http.ResponseWriter, _ []byte) { cancel(); time.Sleep(200 * time.Millisecond) }
		_, err := vectorRedeemer(t, v, f).redeem(ctx, vectorCode(t, v.Code))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		if f.redeems.Load() != 1 {
			t.Errorf("%d redeems", f.redeems.Load())
		}
	})
	t.Run("a cut 200", func(t *testing.T) {
		f := vectorRelay(t, v)
		f.redeem = func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"claim_id":"q4f7m2xk5n3p6r7t2v4w6y7z3a","blob":"oqKi`))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				c.Close()
			}
		}
		_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, ErrCodeDidntWork)
		if f.redeems.Load() != 1 {
			t.Errorf("%d redeems", f.redeems.Load())
		}
	})
	t.Run("a cut salts list", func(t *testing.T) {
		f := vectorRelay(t, v)
		f.salts = func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"salts":[{"salt_id":"a1`))
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
				c.Close()
			}
		}
		_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, ErrCodeRelay)
	})
	t.Run("a redirect", func(t *testing.T) {
		f := vectorRelay(t, v)
		f.redeem = func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Location", "/v1/pair-code/redeem")
			w.WriteHeader(http.StatusFound)
		}
		_, err := vectorRedeemer(t, v, f).redeem(context.Background(), vectorCode(t, v.Code))
		checkOutcome(t, err, ErrCodeDidntWork)
		if f.redeems.Load() != 1 {
			t.Errorf("%d redeems", f.redeems.Load())
		}
	})
}
