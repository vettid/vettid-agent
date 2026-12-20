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
		if strings.Contains(s, "Bearer") {
			t.Errorf("printed form holds the prefix: %s", s)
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
	// Nor as encoding/json writes a []byte: base64.
	for _, b := range [][]byte{p.Value, p.Prefix, append(slices.Clone(p.Prefix), p.Value...)} {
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
	if !strings.Contains(lb.String(), "value_bytes=17") || strings.Contains(lb.String(), "Bearer") {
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
		"digit TLD":      func(r *ProxyRequest) { r.Host = "example.1a" },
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
	for _, h := range []string{"api.example.com:8443", "a.b", "x-1.example.co.uk:1", strings.Repeat("a", 63) + ".com", name253, "1.example.com"} {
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

// TestProxyHostParity: whatever host the connector accepts, the vault's
// binding rule accepts too (features/itemspec at the pinned version);
// the connector refuses a few more, each a last label that starts with
// a digit.
func TestProxyHostParity(t *testing.T) {
	if len(name253) != 253 || len(name254) != 254 {
		t.Fatal("bad fixtures")
	}
	hosts := []string{"api.example.com", "api.example.com:443", "api.example.com:8443", "a.b", "a.b:1", "a.b:65535",
		"a.b:65536", "a.b:0", "a.b:01", "a.b:", "a.b:+1", "a.b: 1", "x-1.example.co.uk", "-a.b", "a-.b", "a..b", ".a.b",
		"a.b.", "A.b", "a.B", "localhost", "a.localhost", "intranet", "127.0.0.1", "[::1]", "::1", "1.2.3", "0x7f.1",
		"2130706433", "a.1", "a.1a", "a.0x", "a.0xg", "a.x0", "a.b1", "*.a.b", "a_b.c", "a.b/c", "u@a.b", "äpi.a.b",
		name253, name254, strings.Repeat("a", 63) + ".com", strings.Repeat("a", 64) + ".com", "1a.example.com", ""}
	for _, h := range hosts {
		ours, vaults := ProxyHostProblem(h) == "", itemspec.ValidProxyHost(h)
		switch {
		case ours && !vaults:
			t.Errorf("%q: the connector accepts it, the vault refuses it", h)
		case !ours && vaults:
			name := h
			if i := strings.LastIndexByte(h, ':'); i >= 0 {
				name = h[:i]
			}
			last := name[strings.LastIndexByte(name, '.')+1:]
			if last == "" || last[0] < '0' || last[0] > '9' {
				t.Errorf("%q: refused by the connector only, not for a digit-led last label", h)
			}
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
		"expiry number":  func(a *proxyAnswer) { a.expires = `123` },
		"expiry too far": func(a *proxyAnswer) { a.expires = expIn(17 * time.Minute) },
		"no prefix":      func(a *proxyAnswer) { a.prefix = "" },
		"item twice":     func(a *proxyAnswer) { a.extra = `"item_id":"` + itemID + `"` },
		"field twice":    func(a *proxyAnswer) { a.extra = `"field_id":"pw"` },
		"host twice":     func(a *proxyAnswer) { a.extra = `"host":"` + proxyHost + `"` },
		"expiry twice":   func(a *proxyAnswer) { a.extra = `"expires_at":` + expIn(time.Minute) },
		"VALUE":          func(a *proxyAnswer) { a.value, a.extra = "", `"VALUE":"`+secret+`"` },
		"Header":         func(a *proxyAnswer) { a.header, a.extra = "", `"Header":"Authorization"` },
		"unknown member": func(a *proxyAnswer) { a.extra = `"note":"x"` },
		"host number":    func(a *proxyAnswer) { a.host = `443` },
		"item null":      func(a *proxyAnswer) { a.item = `null` },
		"value DEL":      func(a *proxyAnswer) { a.value = `"` + secret + `\u007f"` },
		"value 0x1f":     func(a *proxyAnswer) { a.value = `"` + secret + `\u001f"` },
		"value TAB":      func(a *proxyAnswer) { a.value = `"` + secret + `\t"` },
		"prefix DEL":     func(a *proxyAnswer) { a.prefix = `"Bearer\u007f"` },
		"prefix 0x1f":    func(a *proxyAnswer) { a.prefix = `"Bearer\u001f"` },
		"prefix TAB":     func(a *proxyAnswer) { a.prefix = `"Bearer\t"` },
		"not an object":  func(a *proxyAnswer) { *a = proxyAnswer{extra: "x"} },
	}
	// Every refused header name, in another case.
	for _, h := range refusedProxyHeaders {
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

// TestProxyWithheldAskedAgain: an answer without `value` (the vault's
// cached copy, marked withheld or not: §8.2's backstop) is asked again
// once; the value comes from that one.
func TestProxyWithheldAskedAgain(t *testing.T) {
	for _, extra := range []string{`"withheld":true`, ""} {
		e := newEnv(t, func(n int, _ string) (*vaultconn.Response, error) {
			if n == 1 {
				a := goodProxy()
				a.value, a.extra = "", extra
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
// it arrives (a delayed grant) opens nothing: within the call, and
// through Late after a referral, it is proxy_not_opened with
// TextProxyExpired, and nothing of the value, header or prefix is
// decoded.
func TestProxyExpiredOnArrival(t *testing.T) {
	expired := goodProxy()
	expired.expires = expIn(-time.Second)
	isExpired := func(err error) bool {
		var re *Error
		return errors.As(err, &re) && re.Code == "proxy_not_opened" && re.Text == TextProxyExpired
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
