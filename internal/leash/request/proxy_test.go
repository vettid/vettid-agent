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
	"testing"
	"time"

	"github.com/vettid/vettid-agent/internal/awake"
	"github.com/vettid/vettid-agent/internal/pairing"
	"github.com/vettid/vettid-agent/internal/vaultconn"
	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vms/envelope"
)

const proxyHost = "api.example.com"

func proxyReq() ProxyRequest { return ProxyRequest{ItemID: itemID, FieldID: "pw", Host: proxyHost} }

// proxyAnswer is item.proxy's answer with each member's JSON text; an
// empty text leaves the member out.
type proxyAnswer struct{ item, field, host, header, prefix, value, expires, extra string }

// expIn is an expires_at d from now, as JSON text (§10.1's form).
func expIn(d time.Duration) string {
	return `"` + time.Now().Add(d).UTC().Format(envelope.TSLayout) + `"`
}

func goodProxy() proxyAnswer {
	return proxyAnswer{item: `"` + itemID + `"`, field: `"pw"`, host: `"` + proxyHost + `"`, header: `"Authorization"`,
		prefix: `"Bearer "`, value: `"` + secret + `"`, expires: expIn(10 * time.Minute)}
}

func (a proxyAnswer) body() string {
	var parts []string
	for _, m := range [][2]string{{"item_id", a.item}, {"field_id", a.field}, {"host", a.host}, {"header", a.header},
		{"prefix", a.prefix}, {"value", a.value}, {"expires_at", a.expires}} {
		if m[1] != "" {
			parts = append(parts, `"`+m[0]+`":`+m[1])
		}
	}
	if a.extra != "" {
		parts = append(parts, a.extra)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// captureBufs records every buffer the value, header and prefix are
// decoded into (valueBuf, called on the request's goroutine), each at
// its full capacity.
func captureBufs(t *testing.T) func() [][]byte {
	t.Helper()
	var mu sync.Mutex
	var bufs [][]byte
	valueBuf = func(n int) []byte {
		b := make([]byte, 0, n)
		mu.Lock()
		bufs = append(bufs, b[:n])
		mu.Unlock()
		return b
	}
	t.Cleanup(func() { valueBuf = func(n int) []byte { return make([]byte, 0, n) } })
	return func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(bufs)
	}
}

func allZero(bufs [][]byte) bool {
	for _, b := range bufs {
		if !bytes.Equal(b, make([]byte, len(b))) {
			return false
		}
	}
	return true
}

// TestProxySendsAndParses: item.proxy is sent with its members (seconds
// only when given); the answer's value, header and prefix are decoded
// into buffers of their own, which Wipe zeroes whole; neither the log
// nor the result's printed forms hold them.
func TestProxySendsAndParses(t *testing.T) {
	bufs := captureBufs(t)
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(goodProxy().body()), nil }, nil)
	out, err := e.c.Proxy(context.Background(), proxyReq())
	if err != nil || out.Result == nil || out.Result.Proxy == nil {
		t.Fatalf("Proxy: %+v, %v", out, err)
	}
	p := out.Result.Proxy
	left := time.Until(p.ExpiresAt)
	if string(p.Value) != secret || string(p.Header) != "Authorization" || string(p.Prefix) != "Bearer " || p.Host != proxyHost ||
		left < 9*time.Minute || left > 10*time.Minute || p.ItemID != itemID || p.FieldID != "pw" || out.Result.Op != OpProxy {
		t.Fatalf("answer: %s %q %q %q", p, p.Value, p.Header, p.Prefix)
	}
	copies := e.conn.copies()
	if len(copies) != 1 || out.RequestID != copies[0].id {
		t.Fatalf("copies %d; the value's request id %q", len(copies), out.RequestID)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(copies[0].body), &m); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(m) != fmt.Sprint(map[string]any{"op": "item.proxy", "item_id": itemID, "field_id": "pw", "host": proxyHost}) {
		t.Errorf("sent %v", m)
	}
	for _, s := range []string{out.Result.String(), fmt.Sprintf("%v %+v %s %#v", *out.Result, out.Result.Proxy, out.Result.Proxy, *p), e.log.String()} {
		noSecretIn(t, "printed", s)
		if strings.Contains(s, "Bearer") || strings.Contains(s, "Authorization") {
			t.Errorf("printed form holds the prefix or the header: %s", s)
		}
	}
	// Every verb gives String, so no form spells the bytes out (%#v
	// and %x would, as []byte{0x73, …} or hex).
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q"} {
		if got := fmt.Sprintf(verb, *p); got != p.String() {
			t.Errorf("%s gives %s", verb, got)
		}
	}
	j, _ := json.Marshal(out.Result.Proxy)
	noSecretIn(t, "JSON", string(j))
	if strings.Contains(string(j), "Bearer") || strings.Contains(string(j), "Authorization") {
		t.Errorf("JSON holds the prefix or the header: %s", j)
	}
	if !strings.Contains(string(j), `"expires_at":"`+p.ExpiresAt.UTC().Format(time.RFC3339)+`"`) {
		t.Errorf("JSON: %s", j)
	}
	// Nor as encoding/json writes a []byte: base64.
	for _, b := range [][]byte{p.Value, p.Prefix, p.Header, append(slices.Clone(p.Prefix), p.Value...)} {
		b64 := base64.StdEncoding.EncodeToString(b)
		if strings.Contains(string(j), b64[:len(b64)-4]) {
			t.Errorf("the JSON form holds %d bytes in base64: %s", len(b), j)
		}
	}
	if !strings.Contains(string(j), `"value_bytes":17`) {
		t.Errorf("JSON: %s", j)
	}
	var lb bytes.Buffer
	slog.New(slog.NewTextHandler(&lb, nil)).Info("x", "res", *out.Result)
	noSecretIn(t, "slog", lb.String())
	if !strings.Contains(lb.String(), "value_bytes=17") || !strings.Contains(lb.String(), "expires_at=") ||
		strings.Contains(lb.String(), "Bearer") || strings.Contains(lb.String(), "Authorization") {
		t.Errorf("slog: %s", lb.String())
	}
	if n := len(bufs()); n != 3 {
		t.Fatalf("%d buffers decoded; want the value, the header and the prefix", n)
	}
	out.Result.Wipe()
	if !allZero(bufs()) {
		t.Error("Wipe left the value, the header or the prefix")
	}

	// seconds, when given; a host with a port.
	r := proxyReq()
	r.Seconds, r.Host = 600, "api.example.com:443"
	if _, err := e.c.Proxy(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	m = nil
	_ = json.Unmarshal([]byte(e.conn.copies()[1].body), &m)
	if m["seconds"] != float64(600) || m["host"] != "api.example.com:443" {
		t.Errorf("sent %v", m)
	}
}

// TestProxyCheckRefuses: a request the vault would refuse for its shape
// is refused bad_request, and nothing is sent.
func TestProxyCheckRefuses(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(goodProxy().body()), nil }, nil)
	bad := map[string]func(*ProxyRequest){
		"item id":        func(r *ProxyRequest) { r.ItemID = "x" },
		"field id":       func(r *ProxyRequest) { r.FieldID = "" },
		"seconds 59":     func(r *ProxyRequest) { r.Seconds = 59 },
		"seconds 3601":   func(r *ProxyRequest) { r.Seconds = 3601 },
		"seconds -1":     func(r *ProxyRequest) { r.Seconds = -1 },
		"no host":        func(r *ProxyRequest) { r.Host = "" },
		"upper case":     func(r *ProxyRequest) { r.Host = "API.example.com" },
		"localhost":      func(r *ProxyRequest) { r.Host = "localhost" },
		"under local":    func(r *ProxyRequest) { r.Host = "api.localhost" },
		"one label":      func(r *ProxyRequest) { r.Host = "intranet" },
		"IPv4":           func(r *ProxyRequest) { r.Host = "127.0.0.1" },
		"IPv4 port":      func(r *ProxyRequest) { r.Host = "127.0.0.1:443" },
		"IPv6":           func(r *ProxyRequest) { r.Host = "[::1]:443" },
		"numeric last":   func(r *ProxyRequest) { r.Host = "0x7f.1" },
		"numeric label":  func(r *ProxyRequest) { r.Host = "example.123" },
		"wildcard":       func(r *ProxyRequest) { r.Host = "*.example.com" },
		"empty label":    func(r *ProxyRequest) { r.Host = "api..example.com" },
		"hyphen":         func(r *ProxyRequest) { r.Host = "-api.example.com" },
		"trailing dot":   func(r *ProxyRequest) { r.Host = "api.example.com." },
		"port 0":         func(r *ProxyRequest) { r.Host = "api.example.com:0" },
		"port 65536":     func(r *ProxyRequest) { r.Host = "api.example.com:65536" },
		"port 0443":      func(r *ProxyRequest) { r.Host = "api.example.com:0443" },
		"empty port":     func(r *ProxyRequest) { r.Host = "api.example.com:" },
		"port +1":        func(r *ProxyRequest) { r.Host = "api.example.com:+1" },
		"a path":         func(r *ProxyRequest) { r.Host = "api.example.com/v1" },
		"user info":      func(r *ProxyRequest) { r.Host = "u@api.example.com" },
		"too long":       func(r *ProxyRequest) { r.Host = strings.Repeat("a.", 127) + "com" },
		"long label":     func(r *ProxyRequest) { r.Host = strings.Repeat("a", 64) + ".com" },
		"non-ASCII host": func(r *ProxyRequest) { r.Host = "äpi.example.com" },
		"hyphen at end":  func(r *ProxyRequest) { r.Host = "api-.example.com" },
		"254 bytes":      func(r *ProxyRequest) { r.Host = name254 },
		"0x TLD":         func(r *ProxyRequest) { r.Host = "example.0x1f" },
	}
	for name, mod := range bad {
		r := proxyReq()
		mod(&r)
		out, err := e.c.Proxy(context.Background(), r)
		var re *Error
		if out != nil || !errors.As(err, &re) || re.Code != "bad_request" {
			t.Errorf("%s: %+v, %v", name, out, err)
		}
	}
	if n := len(e.conn.copies()); n != 0 {
		t.Fatalf("%d requests sent", n)
	}
	for _, h := range []string{"api.example.com:8443", "a.b", "x-1.example.co.uk:1", strings.Repeat("a", 63) + ".com", name253, "1.example.com", "nas.2home", "example.1a", "a.x0"} {
		r := proxyReq()
		r.Host, r.Seconds = h, 60
		// Sent: the answer (for another host) is not this request's.
		before := len(e.conn.copies())
		_, err := e.c.Proxy(context.Background(), r)
		var re *Error
		if errors.As(err, &re) && re.Code == "bad_request" || len(e.conn.copies()) != before+1 {
			t.Errorf("%s: %v", h, err)
		}
	}
	r := proxyReq()
	r.Seconds = 3600
	if _, err := e.c.Proxy(context.Background(), r); err != nil {
		t.Errorf("3600 s: %v", err)
	}
}

// name253 and name254 are host names of 253 and 254 bytes.
var (
	name253 = strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 57) + ".com"
	name254 = strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 58) + ".com"
)

// TestProxyHostParity: the connector accepts a host exactly when the
// vault's binding rule does (features/itemspec at the pinned version).
func TestProxyHostParity(t *testing.T) {
	if len(name253) != 253 || len(name254) != 254 {
		t.Fatal("bad fixtures")
	}
	hosts := []string{"api.example.com", "api.example.com:443", "api.example.com:8443", "a.b", "a.b:1", "a.b:65535",
		"a.b:65536", "a.b:0", "nas.2home", "a.0x1", "a.0X1", "a.12x", "a.x12", "a.b:01", "a.b:", "a.b:+1", "a.b: 1", "x-1.example.co.uk", "-a.b", "a-.b", "a..b", ".a.b",
		"a.b.", "A.b", "a.B", "localhost", "a.localhost", "intranet", "127.0.0.1", "[::1]", "::1", "1.2.3", "0x7f.1",
		"2130706433", "a.1", "a.1a", "a.0x", "a.0xg", "a.x0", "a.b1", "*.a.b", "a_b.c", "a.b/c", "u@a.b", "äpi.a.b",
		name253, name254, strings.Repeat("a", 63) + ".com", strings.Repeat("a", 64) + ".com", "1a.example.com", ""}
	for _, h := range hosts {
		if ours, vaults := ProxyHostProblem(h) == "", itemspec.ValidProxyHost(h); ours != vaults {
			t.Errorf("%q: the connector accepts it: %v; the vault: %v", h, ours, vaults)
		}
	}
}

// TestProxyAnswerRefused: an answer that is not item.proxy's, for this
// request, is a protocol error, and whatever was decoded of it (the
// value, the header, the prefix) is zeroed. The same host with its
// default port made explicit, and no prefix at all, are answers.
func TestProxyAnswerRefused(t *testing.T) {
	cases := map[string]func(*proxyAnswer){
		"another item":        func(a *proxyAnswer) { a.item = `"01JB2Z6V9K3M4N5P6Q7R8S9XY1"` },
		"another field":       func(a *proxyAnswer) { a.field = `"other"` },
		"another host":        func(a *proxyAnswer) { a.host = `"other.example.com"` },
		"another port":        func(a *proxyAnswer) { a.host = `"api.example.com:8443"` },
		"bad host":            func(a *proxyAnswer) { a.host = `"API.example.com"` },
		"no host":             func(a *proxyAnswer) { a.host = "" },
		"value twice":         func(a *proxyAnswer) { a.extra = `"Value":"` + secret + `"` },
		"header twice":        func(a *proxyAnswer) { a.extra = `"HEADER":"X-Api-Key"` },
		"prefix twice":        func(a *proxyAnswer) { a.extra = `"prefix":"Token "` },
		"value CR LF":         func(a *proxyAnswer) { a.value = `"` + secret + `\r\nX-Other: 1"` },
		"value NUL":           func(a *proxyAnswer) { a.value = `"` + secret + `\u0000"` },
		"value non-ASCII":     func(a *proxyAnswer) { a.value = `"` + secret + `é"` },
		"value number":        func(a *proxyAnswer) { a.value = `12345` },
		"value too long":      func(a *proxyAnswer) { a.value = `"` + strings.Repeat("a", MaxRunValue+1) + `"` },
		"no header":           func(a *proxyAnswer) { a.header = "" },
		"header Host":         func(a *proxyAnswer) { a.header = `"Host"` },
		"header cookie":       func(a *proxyAnswer) { a.header = `"Cookie"` },
		"header with space":   func(a *proxyAnswer) { a.header = `"X Api"` },
		"header colon":        func(a *proxyAnswer) { a.header = `"X-Api:"` },
		"header empty":        func(a *proxyAnswer) { a.header = `""` },
		"header too long":     func(a *proxyAnswer) { a.header = `"` + strings.Repeat("X", MaxProxyHeader+1) + `"` },
		"header number":       func(a *proxyAnswer) { a.header = `1` },
		"header far too long": func(a *proxyAnswer) { a.header = `"` + strings.Repeat("X", 6*MaxProxyHeader) + `"` },
		"header escaped long": func(a *proxyAnswer) { a.header = `"` + strings.Repeat(`\u0058`, MaxProxyHeader+1) + `"` },
		"prefix far too long": func(a *proxyAnswer) { a.prefix = `"` + strings.Repeat("p", 6*MaxProxyPrefix) + `"` },
		"prefix control":      func(a *proxyAnswer) { a.prefix = `"Bearer\u0001"` },
		"prefix LF":           func(a *proxyAnswer) { a.prefix = `"Bearer\n"` },
		"prefix too long":     func(a *proxyAnswer) { a.prefix = `"` + strings.Repeat("p", MaxProxyPrefix+1) + `"` },
		"prefix null":         func(a *proxyAnswer) { a.prefix = `null` },
		"no expiry":           func(a *proxyAnswer) { a.expires = "" },
		"bad expiry":          func(a *proxyAnswer) { a.expires = `"tomorrow"` },
		"expiry not ms":       func(a *proxyAnswer) { a.expires = `"` + time.Now().Add(time.Minute).UTC().Format(time.RFC3339) + `"` },
		"expiry offset": func(a *proxyAnswer) {
			a.expires = `"` + time.Now().Add(time.Minute).Format("2006-01-02T15:04:05.000-07:00") + `"`
		},
		"expiry number":            func(a *proxyAnswer) { a.expires = `123` },
		"expiry too far":           func(a *proxyAnswer) { a.expires = expIn(21 * time.Minute) },
		"no prefix":                func(a *proxyAnswer) { a.prefix = "" },
		"item twice":               func(a *proxyAnswer) { a.extra = `"item_id":"` + itemID + `"` },
		"field twice":              func(a *proxyAnswer) { a.extra = `"field_id":"pw"` },
		"host twice":               func(a *proxyAnswer) { a.extra = `"host":"` + proxyHost + `"` },
		"expiry twice":             func(a *proxyAnswer) { a.extra = `"expires_at":` + expIn(time.Minute) },
		"VALUE":                    func(a *proxyAnswer) { a.extra = `"VALUE":"` + secret + `"` },
		"value null":               func(a *proxyAnswer) { a.value = `null` },
		"withheld false, no value": func(a *proxyAnswer) { a.value, a.extra = "", `"withheld":false` },
		"Header":                   func(a *proxyAnswer) { a.header, a.extra = "", `"Header":"Authorization"` },
		"unknown member":           func(a *proxyAnswer) { a.extra = `"note":"x"` },
		"host number":              func(a *proxyAnswer) { a.host = `443` },
		"item null":                func(a *proxyAnswer) { a.item = `null` },
		"value DEL":                func(a *proxyAnswer) { a.value = `"` + secret + `\u007f"` },
		"value 0x1f":               func(a *proxyAnswer) { a.value = `"` + secret + `\u001f"` },
		"value TAB":                func(a *proxyAnswer) { a.value = `"` + secret + `\t"` },
		"prefix DEL":               func(a *proxyAnswer) { a.prefix = `"Bearer\u007f"` },
		"prefix 0x1f":              func(a *proxyAnswer) { a.prefix = `"Bearer\u001f"` },
		"prefix TAB":               func(a *proxyAnswer) { a.prefix = `"Bearer\t"` },
		"not an object":            func(a *proxyAnswer) { *a = proxyAnswer{extra: "x"} },
	}
	// Every refused header name (§10.11's list, written out here, not
	// taken from the code), in another case.
	for _, h := range []string{"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "host", "content-length", "cookie"} {
		cases["header "+h] = func(a *proxyAnswer) { a.header = `"` + strings.ToUpper(h[:1]) + h[1:] + `"` }
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			bufs := captureBufs(t)
			a := goodProxy()
			mod(&a)
			body := a.body()
			if name == "not an object" {
				body = `["` + secret + `"]`
			}
			e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(body), nil }, nil)
			out, err := e.c.Proxy(context.Background(), proxyReq())
			var re *Error
			if out != nil || !errors.As(err, &re) || re.Code != ErrProtocol.Code {
				if out != nil && out.Result != nil {
					out.Result.Wipe()
				}
				t.Fatalf("%+v, %v; want protocol_error", out, err)
			}
			if !allZero(bufs()) {
				t.Error("a refused answer's decoded value, header or prefix was left")
			}
			noSecretIn(t, "log", e.log.String())
		})
	}
	for name, mod := range map[string]func(*proxyAnswer){
		"explicit port":   func(a *proxyAnswer) { a.host = `"api.example.com:443"` },
		"empty prefix":    func(a *proxyAnswer) { a.prefix = `""` },
		"header case":     func(a *proxyAnswer) { a.header = `"x-api-key"` },
		"header Te-Foo":   func(a *proxyAnswer) { a.header = `"Te-Foo"` },
		"header Hosts":    func(a *proxyAnswer) { a.header = `"Hosts"` },
		"under 60 s left": func(a *proxyAnswer) { a.expires = expIn(30 * time.Second) },
		"within the skew": func(a *proxyAnswer) { a.expires = expIn(19 * time.Minute) },
		"spaces":          func(a *proxyAnswer) { a.value = `" ` + secret + ` "` },
		"empty value":     func(a *proxyAnswer) { a.value = `""` },
	} {
		a := goodProxy()
		mod(&a)
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
		out, err := e.c.Proxy(context.Background(), proxyReq())
		if err != nil || out.Result == nil {
			t.Errorf("%s: %+v, %v", name, out, err)
			continue
		}
		want := map[string]string{"spaces": " " + secret + " ", "empty value": ""}[name]
		if _, special := map[string]bool{"spaces": true, "empty value": true}[name]; !special {
			want = secret
		}
		if got := string(out.Result.Proxy.Value); got != want {
			t.Errorf("%s: value %q", name, got)
		}
		out.Result.Wipe()
	}
	// A proxy asked for 3,600 seconds may end an hour ahead.
	a := goodProxy()
	a.expires = expIn(time.Hour)
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
	r := proxyReq()
	r.Seconds = 3600
	if out, err := e.c.Proxy(context.Background(), r); err != nil {
		t.Errorf("an hour: %v", err)
	} else {
		out.Result.Wipe()
	}
}

// TestProxyWithheldAskedAgain: the vault's cached copy (§8.2's
// backstop; VAULT-MESSAGING §10.11's order) is asked again once, and the
// value comes from that one: an answer with "withheld": true, whatever
// else it carries (a value, an unknown member), and one with no
// "withheld" and no member spelled `value` (whatever else it carries: a
// case variant of it, an unknown member, a member missing).
func TestProxyWithheldAskedAgain(t *testing.T) {
	for name, mod := range map[string]func(a *proxyAnswer){
		"withheld":             func(a *proxyAnswer) { a.value, a.extra = "", `"withheld":true` },
		"withheld, value":      func(a *proxyAnswer) { a.extra = `"withheld":true` },
		"withheld, unknown":    func(a *proxyAnswer) { a.extra = `"withheld":true,"note":"x"` },
		"no value":             func(a *proxyAnswer) { a.value = "" },
		"no value, VALUE":      func(a *proxyAnswer) { a.value, a.extra = "", `"VALUE":"`+secret+`"` },
		"no value, unknown":    func(a *proxyAnswer) { a.value, a.extra = "", `"note":"x"` },
		"no value, no prefix":  func(a *proxyAnswer) { a.value, a.prefix = "", "" },
		"no value, item twice": func(a *proxyAnswer) { a.value, a.extra = "", `"item_id":"`+itemID+`"` },
	} {
		extra := name
		e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				a := goodProxy()
				mod(&a)
				return ok(a.body()), nil
			}
			return ok(goodProxy().body()), nil
		}, nil)
		out, err := e.c.Proxy(context.Background(), proxyReq())
		if err == nil && out.Pending {
			out, err = status(t, e, out.RequestID)
		}
		if err != nil || out.Result == nil || string(out.Result.Proxy.Value) != secret || len(e.conn.copies()) != 2 {
			t.Fatalf("%q: %+v, %v, %d copies", extra, out, err, len(e.conn.copies()))
		}
		out.Result.Wipe()
	}
}

// TestProxyExpiredOnArrival: an answer whose expires_at has passed when
// it arrives (a delayed grant), and one both expired and malformed,
// open nothing: within the call, and through Late after a referral, it is
// exactly ErrProtocol (AGENT-PLAN §4.9 "The end"), and nothing of the
// value, header or prefix is decoded.
func TestProxyExpiredOnArrival(t *testing.T) {
	expired := goodProxy()
	expired.expires = expIn(-time.Second)
	isExpired := func(err error) bool {
		var re *Error
		return errors.As(err, &re) && re == ErrProtocol
	}
	for _, mod := range []func(a *proxyAnswer){
		func(a *proxyAnswer) { a.header = `"Bad Name"` },
		func(a *proxyAnswer) { a.value = `"` + secret + `\u0000"` },
		func(a *proxyAnswer) { a.expires = expIn(0) },
	} {
		a := goodProxy()
		a.expires = expIn(-time.Second)
		mod(&a)
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
		if out, err := e.c.Proxy(context.Background(), proxyReq()); out != nil || !isExpired(err) {
			t.Errorf("expired and %s: %+v, %v", a.body(), out, err)
		}
	}
	bufs := captureBufs(t)
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(expired.body()), nil }, nil)
	if out, err := e.c.Proxy(context.Background(), proxyReq()); out != nil || !isExpired(err) {
		t.Errorf("within the call: %+v, %v", out, err)
	}

	approve := make(chan struct{})
	approveNow := sync.OnceFunc(func() { close(approve) })
	t.Cleanup(approveNow)
	var e2 *env
	e2 = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e2, id, time.Now().Add(5*time.Second))
		<-approve
		return ok(expired.body()), nil
	}, nil)
	type got struct {
		res *Result
		err *Error
	}
	lates := make(chan got, 1)
	r := proxyReq()
	r.Late = func(_ string, res *Result, err *Error) { lates <- got{res, err} }
	out, err := e2.c.Proxy(context.Background(), r)
	if err != nil || !out.Pending {
		t.Fatalf("Proxy: %+v, %v", out, err)
	}
	approveNow()
	select {
	case g := <-lates:
		if g.res != nil || !isExpired(g.err) {
			t.Errorf("Late: %+v, %v", g.res, g.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Late was not called")
	}
	if n := len(bufs()); n != 0 {
		t.Errorf("%d buffers decoded for an expired answer", n)
	}
}

// TestProxyCloseBeforeCollect: Close that drops a success between its
// arrival and its collection by the call gives the call ErrStopped,
// never success without a result; the value, header and prefix are
// zeroed.
func TestProxyCloseBeforeCollect(t *testing.T) {
	bufs := captureBufs(t)
	beforeCollect = func(c *Client) { c.Close() }
	t.Cleanup(func() { beforeCollect = nil })
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(goodProxy().body()), nil }, nil)
	out, err := e.c.Proxy(context.Background(), proxyReq())
	if out != nil || !errors.Is(err, ErrStopped) {
		t.Fatalf("%+v, %v; want ErrStopped", out, err)
	}
	if len(bufs()) != 3 || !allZero(bufs()) {
		t.Errorf("%d buffers, zeroed: %v", len(bufs()), allZero(bufs()))
	}
}

// TestProxyLate: a proxy referred to the phone returns pending with the
// proxy's text. What its approval brings goes where it may, and the
// value, header and prefix are zeroed on every other path:
//   - with Late: to Late, with the request's id (Status keeps only
//     ErrProxyHandedOn); a refusal or a lapse goes to Late too;
//   - without Late: zeroed on arrival, and Status says so
//     (proxy_not_opened);
//   - as the client closes: zeroed, and Late told ErrStopped;
//   - with RunsApart: Status gives nothing of it (ErrExpired).
func TestProxyLate(t *testing.T) {
	for _, how := range []string{"late", "no late", "refused", "lapsed", "at close", "apart"} {
		t.Run(how, func(t *testing.T) {
			bufs := captureBufs(t)
			approve := make(chan struct{})
			approveNow := sync.OnceFunc(func() { close(approve) })
			t.Cleanup(approveNow)
			var e *env
			e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
				waiting(e, id, time.Now().Add(5*time.Second))
				switch how {
				case "at close":
					<-e.c.life.Done()
				default:
					<-approve
				}
				switch how {
				case "refused":
					return refused("denied"), nil
				case "lapsed":
					return refused("approval_timeout"), nil
				}
				return ok(goodProxy().body()), nil
			}, func(o *Options) { o.RunsApart = how == "apart" })
			type got struct {
				id  string
				res *Result
				err *Error
			}
			lates := make(chan got, 2)
			r := proxyReq()
			if how != "no late" {
				r.Late = func(id string, res *Result, err *Error) { lates <- got{id, res, err} }
			}
			out, err := e.c.Proxy(context.Background(), r)
			if err != nil || !out.Pending || out.RequestID == "" || out.Text != TextProxyPending {
				t.Fatalf("Proxy: %+v, %v", out, err)
			}
			if how == "at close" {
				e.c.Close()
			} else {
				approveNow()
			}
			if how == "no late" {
				eventually(t, "the value's arrival", func() bool { return len(bufs()) == 3 })
				res, err := status(t, e, out.RequestID)
				var re *Error
				if res != nil || !errors.As(err, &re) || re.Code != "proxy_not_opened" || re.Text != TextProxyNotOpened {
					t.Errorf("Status: %+v, %v", res, err)
				}
				if !allZero(bufs()) {
					t.Error("a value with no proxy to go to was kept")
				}
				return
			}
			var g got
			select {
			case g = <-lates:
			case <-time.After(10 * time.Second):
				t.Fatal("Late was not called")
			}
			if g.id != out.RequestID {
				t.Errorf("Late was given the id %q, Proxy answered %q", g.id, out.RequestID)
			}
			switch how {
			case "late", "apart":
				if g.err != nil || g.res == nil || string(g.res.Proxy.Value) != secret {
					t.Fatalf("Late: %+v, %v", g.res, g.err)
				}
				// Late owns it: Status keeps nothing of it.
				g.res.Wipe()
				if !allZero(bufs()) {
					t.Error("Wipe left the value, the header or the prefix")
				}
			case "refused", "lapsed":
				want := map[string]string{"refused": "denied", "lapsed": "approval_timeout"}[how]
				if g.res != nil || g.err == nil || g.err.Code != want || len(bufs()) != 0 {
					t.Errorf("Late: %+v, %v, %d buffers", g.res, g.err, len(bufs()))
				}
			case "at close":
				if g.res != nil || g.err != ErrStopped {
					t.Errorf("Late: %+v, %v", g.res, g.err)
				}
				if !allZero(bufs()) {
					t.Error("a value that came as the client closed was kept")
				}
			}
			if how == "at close" {
				return
			}
			res, err := e.c.Status(context.Background(), out.RequestID)
			want := error(ErrProxyHandedOn)
			if how == "apart" {
				want = ErrExpired
			}
			if res != nil || !errors.Is(err, want) {
				t.Errorf("Status: %+v, %v; want %v", res, err, want)
			}
		})
	}
}

// A late value with no Late, and no referral (a slow vault), is zeroed
// too, and Status says the proxy was not opened (ErrProxyLate).
func TestProxySlowValueZeroed(t *testing.T) {
	bufs := captureBufs(t)
	release := make(chan struct{})
	releaseNow := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseNow)
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) {
		<-release
		return ok(goodProxy().body()), nil
	}, nil)
	out, err := e.c.Proxy(context.Background(), proxyReq())
	if err == nil && !out.Pending {
		t.Fatalf("Proxy: %+v", out)
	}
	id := out.RequestID
	releaseNow()
	eventually(t, "the value's arrival", func() bool { return len(bufs()) == 3 })
	res, err := status(t, e, id)
	var re *Error
	if res != nil || !errors.As(err, &re) || re.Code != "proxy_not_opened" || re.Text != TextProxyLate {
		t.Errorf("Status: %+v, %v", res, err)
	}
	if !allZero(bufs()) {
		t.Error("a slow value was kept")
	}
}

// TestProxyWipeClearsCapacity: Wipe clears each buffer whole, past its
// length.
func TestProxyWipeClearsCapacity(t *testing.T) {
	v, h, p := []byte("0123456789"), []byte("Authorization"), []byte("Bearer xyz")
	r := &Result{Op: OpProxy, Proxy: &ProxyValue{Value: v[:3], Header: h[:2], Prefix: p[:1]}}
	r.Wipe()
	for _, b := range [][]byte{v, h, p} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("after Wipe: %q", b)
		}
	}
}

// TestProxyTooFarClock: a grant further ahead than asked, plus the skew,
// is a protocol error; while the relay refuses this computer's
// timestamps (ClockSuspect) its text is the clock's.
func TestProxyTooFarClock(t *testing.T) {
	for _, suspect := range []bool{false, true} {
		a := goodProxy()
		a.expires = expIn(21 * time.Minute)
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
		e.conn.mu.Lock()
		e.conn.clockStale = suspect
		e.conn.mu.Unlock()
		out, err := e.c.Proxy(context.Background(), proxyReq())
		want := ErrProtocol.Text
		if suspect {
			want = ErrClockWrong.Text
		}
		var re *Error
		if out != nil || !errors.As(err, &re) || re.Code != ErrProtocol.Code || re.Text != want {
			t.Errorf("suspect %v: %+v, %v", suspect, out, err)
		}
	}
}

// TestProxyExpiredAtCollection: a proxy whose time runs out between its
// answer's arrival and its collection by the call is zeroed, and the
// call answers ErrProxyExpired.
func TestProxyExpiredAtCollection(t *testing.T) {
	bufs := captureBufs(t)
	beforeCollect = func(*Client) { time.Sleep(1500 * time.Millisecond) }
	t.Cleanup(func() { beforeCollect = nil })
	a := goodProxy()
	a.expires = expIn(time.Second)
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
	out, err := e.c.Proxy(context.Background(), proxyReq())
	var re *Error
	if out != nil || !errors.As(err, &re) || re.Text != TextProxyExpired {
		t.Fatalf("%+v, %v", out, err)
	}
	if len(bufs()) != 3 || !allZero(bufs()) {
		t.Errorf("%d buffers, zeroed: %v", len(bufs()), allZero(bufs()))
	}
}

// proxyResult is a decoded proxy, in buffers bufs records.
func proxyResult(t *testing.T, exp time.Time) (*Result, func() [][]byte) {
	t.Helper()
	bufs := captureBufs(t)
	p := &ProxyValue{ItemID: itemID, FieldID: "pw", Host: proxyHost, ExpiresAt: exp}
	var ok1, ok2, ok3 bool
	p.Value, ok1 = decodeValue([]byte(`"` + secret + `"`))
	p.Header, ok2 = decodeShort([]byte(`"Authorization"`), MaxProxyHeader)
	p.Prefix, ok3 = decodeShort([]byte(`"Bearer "`), MaxProxyPrefix)
	if !ok1 || !ok2 || !ok3 || len(bufs()) != 3 {
		t.Fatal("decoding failed")
	}
	return &Result{Op: OpProxy, Proxy: p}, bufs
}

// TestHandOff: Late gets the value as it is; one whose time has run out
// by the hand-off is zeroed and handed on as ErrProxyExpired; and if
// Late panics, the value is zeroed as the panic unwinds.
func TestHandOff(t *testing.T) {
	res, bufs := proxyResult(t, time.Now().Add(time.Minute))
	var got *Result
	handOff(func(_ string, r *Result, _ *Error) { got = r }, "id", res, nil, nil)()
	if got != res || allZero(bufs()) {
		t.Fatal("a live proxy was not handed on whole")
	}
	got.Wipe()

	res, bufs = proxyResult(t, time.Now().Add(-time.Millisecond))
	var gerr *Error
	handOff(func(_ string, r *Result, e *Error) { got, gerr = r, e }, "id", res, nil, nil)()
	if got != nil || gerr != ErrProxyExpired || !allZero(bufs()) {
		t.Errorf("expired: %+v, %v, zeroed %v", got, gerr, allZero(bufs()))
	}

	// With this computer's clock suspect, the same proxy is the clock's
	// text, under the same code; a clock not suspect keeps the plain one.
	for _, suspect := range []bool{true, false} {
		res, bufs = proxyResult(t, time.Now().Add(-time.Millisecond))
		got, gerr = nil, nil
		handOff(func(_ string, r *Result, e *Error) { got, gerr = r, e }, "id", res, nil, func() bool { return suspect })()
		want := ErrProxyExpired
		if suspect {
			want = errProxyExpiredClock
		}
		if got != nil || gerr != want || !allZero(bufs()) {
			t.Errorf("expired, clock suspect %v: %+v, %v, zeroed %v", suspect, got, gerr, allZero(bufs()))
		}
	}
	if errProxyExpiredClock.Code != ErrProxyExpired.Code || errProxyExpiredClock.Text != ErrClockWrong.Text {
		t.Errorf("errProxyExpiredClock = %+v", errProxyExpiredClock)
	}

	res, bufs = proxyResult(t, time.Now().Add(time.Minute))
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		handOff(func(string, *Result, *Error) { panic("late") }, "id", res, nil, nil)()
	}()
	if !allZero(bufs()) {
		t.Error("a value handed to a Late that panicked was left")
	}
}

// TestWithheldExactName: only "withheld", spelled so, marks the cached
// copy; a case variant is an unknown member, which item.proxy refuses;
// two of them, or one not true, are not an answer.
func TestWithheldExactName(t *testing.T) {
	for name, extra := range map[string]string{
		"case variant": `"Withheld":true`,
		"twice":        `"withheld":true,"withheld":true`,
		"false":        `"withheld":false`,
		"null":         `"withheld":null`,
		"string":       `"withheld":"true"`,
	} {
		a := goodProxy()
		a.extra = extra
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
		out, err := e.c.Proxy(context.Background(), proxyReq())
		var re *Error
		if out != nil || !errors.As(err, &re) || re.Code != ErrProtocol.Code || len(e.conn.copies()) != 1 {
			t.Errorf("%s: %+v, %v, %d copies", name, out, err, len(e.conn.copies()))
		}
	}
}

// TestProxySkewBound: with the clock fixed, an expires_at exactly the
// seconds asked plus 5 minutes ahead is accepted, and one a millisecond
// later is refused; for the default (900 s) and for an asked 600 s.
func TestProxySkewBound(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	proxyNow = func() time.Time { return now }
	t.Cleanup(func() { proxyNow = time.Now })
	for _, asked := range []int{0, 600} {
		ahead := time.Duration(asked) * time.Second
		if asked == 0 {
			ahead = DefaultProxySeconds * time.Second
		}
		for extra, want := range map[time.Duration]bool{0: true, time.Millisecond: false} {
			a := goodProxy()
			a.expires = `"` + now.Add(ahead+5*time.Minute+extra).Format(envelope.TSLayout) + `"`
			e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(a.body()), nil }, nil)
			r := proxyReq()
			r.Seconds = asked
			out, err := e.c.Proxy(context.Background(), r)
			if got := err == nil; got != want {
				t.Errorf("asked %d, %v past the bound: %+v, %v", asked, extra, out, err)
			}
			if err == nil {
				out.Result.Wipe()
			}
		}
	}
}

// TestProxyLateExpiredAtHandOff: a referred proxy whose time runs out
// between its answer's arrival and the call of Late (through finish)
// reaches Late as ErrProxyExpired, with its buffers zeroed.
func TestProxyLateExpiredAtHandOff(t *testing.T) {
	bufs := captureBufs(t)
	// The first reading of the clock is parseProxy's, at arrival; every
	// later one is an hour on.
	var mu sync.Mutex
	calls := 0
	proxyNow = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls == 1 {
			return time.Now()
		}
		return time.Now().Add(time.Hour)
	}
	t.Cleanup(func() { proxyNow = time.Now })
	approve := make(chan struct{})
	approveNow := sync.OnceFunc(func() { close(approve) })
	t.Cleanup(approveNow)
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(5*time.Second))
		<-approve
		return ok(goodProxy().body()), nil
	}, nil)
	type got struct {
		res *Result
		err *Error
	}
	lates := make(chan got, 1)
	r := proxyReq()
	r.Late = func(_ string, res *Result, err *Error) { lates <- got{res, err} }
	out, err := e.c.Proxy(context.Background(), r)
	if err != nil || !out.Pending {
		t.Fatalf("Proxy: %+v, %v", out, err)
	}
	approveNow()
	select {
	case g := <-lates:
		if g.res != nil || g.err != ErrProxyExpired {
			g.res.Wipe()
			t.Errorf("Late: %+v, %v", g.res, g.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Late was not called")
	}
	if len(bufs()) != 3 || !allZero(bufs()) {
		t.Errorf("%d buffers, zeroed: %v", len(bufs()), allZero(bufs()))
	}
}

// TestProxySentIn: the answer names the access session its request was
// sent in; asked again (the vault's cached copy) in a session that
// replaced it, the second sending's.
func TestProxySentIn(t *testing.T) {
	var e *env
	e = newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
		if n == 1 {
			e.acc.mu.Lock()
			e.acc.snap = pairing.Access{State: pairing.AccessActive, SessionID: "s2"}
			e.acc.mu.Unlock()
			a := goodProxy()
			a.value, a.extra = "", `"withheld":true`
			return ok(a.body()), nil
		}
		return ok(goodProxy().body()), nil
	}, nil)
	e.acc.snap = pairing.Access{State: pairing.AccessActive, SessionID: "s1"}
	out, err := e.c.Proxy(context.Background(), proxyReq())
	if err == nil && out.Pending {
		out, err = status(t, e, out.RequestID)
	}
	if err != nil || out.Result == nil || out.Result.Proxy.SentIn != "s2" {
		t.Fatalf("asked again: %+v, %v", out, err)
	}
	out.Result.Wipe()

	e2 := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(goodProxy().body()), nil }, nil)
	e2.acc.snap = pairing.Access{State: pairing.AccessActive, SessionID: "s7"}
	out, err = e2.c.Proxy(context.Background(), proxyReq())
	if err != nil || out.Result == nil || out.Result.Proxy.SentIn != "s7" {
		t.Fatalf("%+v, %v", out, err)
	}
	out.Result.Wipe()
}

// TestProxyPending: with RunsApart, Pending gives a proxy's request in
// flight: pending (Waiting while held for approval) until it is done,
// then ErrExpired, as for an unknown id; while the vault is silent,
// vault_unreachable with its id.
func TestProxyPending(t *testing.T) {
	approve := make(chan struct{})
	var e *env
	e = newEnv(t, func(n int, id string) (*vaultconn.Response, error) {
		waiting(e, id, time.Now().Add(5*time.Second))
		<-approve
		return refused("denied"), nil
	}, func(o *Options) { o.RunsApart = true })
	lates := make(chan *Error, 1)
	r := proxyReq()
	r.Late = func(_ string, _ *Result, err *Error) { lates <- err }
	out, err := e.c.Proxy(context.Background(), r)
	if err != nil || !out.Pending {
		t.Fatalf("Proxy: %+v, %v", out, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		o, err := e.c.Pending(out.RequestID)
		if err == nil && o.Pending && o.Waiting && o.RequestID == out.RequestID {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Pending: %+v, %v", o, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := e.c.Status(context.Background(), out.RequestID); !errors.Is(err, ErrExpired) {
		t.Errorf("Status with RunsApart: %v", err)
	}
	close(approve)
	if got := <-lates; !errors.Is(got, ErrDenied) {
		t.Fatalf("late: %v", got)
	}
	if _, err := e.c.Pending(out.RequestID); !errors.Is(err, ErrExpired) {
		t.Errorf("done: %v", err)
	}
	if _, err := e.c.Pending("01JB2Z6V9K3M4N5P6Q7R8S9XYZ"); !errors.Is(err, ErrExpired) {
		t.Errorf("unknown: %v", err)
	}

	s, _ := silentEnv(t, func(o *Options) { o.RunsApart = true })
	r = proxyReq()
	r.Late = func(string, *Result, *Error) {}
	_, err = s.c.Proxy(context.Background(), r)
	id := inFlight(t, "Proxy", err)
	if _, err := s.c.Pending(id); err == nil {
		t.Fatal("silent: no error")
	} else {
		inFlight(t, "Pending", err)
	}
}

// TestProxySentAt: a proxy's SentAt is when its request was made, before
// its first copy, with a monotonic reading, and SentAwake the reading of
// the clock that counts sleep then; a copy sent again keeps both, and a
// new request after a withheld value has its own. With no reading of
// that clock, SentAwakeOK is false.
func TestProxySentAt(t *testing.T) {
	t.Run("sent again", func(t *testing.T) {
		var first time.Time
		var firstAwake time.Duration
		e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				first = time.Now()
				firstAwake, _ = awake.Now()
				time.Sleep(20 * time.Millisecond)
				return nil, errors.New("lost on the way")
			}
			return ok(goodProxy().body()), nil
		}, nil)
		out, err := e.c.Proxy(context.Background(), proxyReq())
		if err == nil && out.Pending {
			out, err = status(t, e, out.RequestID)
		}
		if err != nil || out.Result == nil {
			t.Fatalf("%+v, %v", out, err)
		}
		defer out.Result.Wipe()
		at := out.Result.Proxy.SentAt
		if len(e.conn.copies()) != 2 || at.After(first) || !strings.Contains(at.String(), "m=") {
			t.Errorf("%d copies; SentAt %v, first copy %v", len(e.conn.copies()), at, first)
		}
		if p := out.Result.Proxy; !p.SentAwakeOK || p.SentAwake == 0 || p.SentAwake > firstAwake {
			t.Errorf("SentAwake %v (ok %v), first copy at %v", p.SentAwake, p.SentAwakeOK, firstAwake)
		}
	})
	t.Run("asked again", func(t *testing.T) {
		var second time.Time
		var secondAwake time.Duration
		e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				time.Sleep(20 * time.Millisecond)
				second = time.Now()
				secondAwake, _ = awake.Now()
				a := goodProxy()
				a.value, a.extra = "", `"withheld":true`
				return ok(a.body()), nil
			}
			return ok(goodProxy().body()), nil
		}, nil)
		out, err := e.c.Proxy(context.Background(), proxyReq())
		if err == nil && out.Pending {
			out, err = status(t, e, out.RequestID)
		}
		if err != nil || out.Result == nil {
			t.Fatalf("%+v, %v", out, err)
		}
		defer out.Result.Wipe()
		if at := out.Result.Proxy.SentAt; at.Before(second) {
			t.Errorf("SentAt %v is the first request's (answered at %v)", at, second)
		}
		if p := out.Result.Proxy; !p.SentAwakeOK || p.SentAwake < secondAwake {
			t.Errorf("SentAwake %v (ok %v) is the first request's (answered at %v)", p.SentAwake, p.SentAwakeOK, secondAwake)
		}
	})
	t.Run("no reading", func(t *testing.T) {
		old := awakeNow
		awakeNow = func() (time.Duration, bool) { return 0, false }
		t.Cleanup(func() { awakeNow = old })
		e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(goodProxy().body()), nil }, nil)
		out, err := e.c.Proxy(context.Background(), proxyReq())
		if err == nil && out.Pending {
			out, err = status(t, e, out.RequestID)
		}
		if err != nil || out.Result == nil {
			t.Fatalf("%+v, %v", out, err)
		}
		defer out.Result.Wipe()
		if out.Result.Proxy.SentAwakeOK {
			t.Error("SentAwakeOK with no reading")
		}
	})
}

// TestProxyOutcomeDeadline: a value answered within the call carries the
// end of the call's budget (Wait from the call's start), for what the
// connector still does with it before answering.
func TestProxyOutcomeDeadline(t *testing.T) {
	e := newEnv(t, func(int, string) (*vaultconn.Response, error) { return ok(goodProxy().body()), nil }, nil)
	start := time.Now()
	out, err := e.c.Proxy(context.Background(), proxyReq())
	if err != nil || out.Result == nil {
		t.Fatalf("%+v, %v", out, err)
	}
	defer out.Result.Wipe()
	if d := out.Deadline; d.Before(start.Add(e.c.o.Wait)) || d.After(time.Now().Add(e.c.o.Wait)) {
		t.Errorf("Deadline %v, want the call's start %v plus %v", d, start, e.c.o.Wait)
	}
}
