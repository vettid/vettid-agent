// Package proxy is the connector's local proxy for an API key
// (AGENT-PLAN §4.9 "Proxy", AG13 way 3): a listener on 127.0.0.1 that
// takes plain HTTP requests for base_url + path from the agent and sends
// each to https://<host>/ + path, with the item's header added, over TLS
// verified for that host. The agent never sees the value: it is written
// only into the request to the bound host, and every response is
// redacted before the agent reads it.
//
// HTTP is parsed only by net/http (the request by its server, the
// response by http.ReadResponse); anything unusual it lets through is
// refused against a fail-closed allowlist, never emulated. The request
// sent on is framed by this package from what net/http parsed, so how
// the agent framed its request (chunked or not, folded or not) never
// reaches the host.
//
// The value is held in the Binding's three buffers, in the redaction
// forms, and in the one buffer each request's head is written from; the
// proxy zeroes all of them, and every raw buffer of a response it reads
// into. Copies it cannot reach remain: the strings net/textproto makes of
// a response's header fields (an echo of the value in a header of the
// answer), the bufio buffer the answer is read through, the TLS
// connection's record buffers, and the kernel's socket buffers.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-agent/internal/leash/request"
)

// Limits (§4.9 "Forwarding", "Limits on both sides").
const (
	MaxRequestBody  = 16 << 20
	MaxResponseBody = 64 << 20
	RequestTimeout  = 120 * time.Second
	// maxHeaderBytes bounds a request's head as net/http counts it (it
	// allows 4,096 bytes more); past it, net/http's 431.
	maxHeaderBytes = 64 << 10
	// maxResponseHead bounds the host's answer heads, interim (1xx) ones
	// included, together.
	maxResponseHead = 1 << 20
	// maxInFlight bounds a proxy's requests in flight; more are refused
	// with 503 proxy_busy.
	maxInFlight = 8
	// tokenBytes is the token's length before base64url (§4.9).
	tokenBytes = 32
)

// readHeaderTimeout bounds how long the agent may take to send a
// request's head; idleTimeout closes a kept-alive connection from the
// agent that has carried no request for that long (§4.9 "Limits on both
// sides"). clockEvery is how often an open proxy compares the time of day
// with its expiry (§4.9 "The end": once a minute). closeGrace is how long
// Close lets the requests it ended finish their 503 before it cuts every
// connection (chosen; not in the spec). Tests shorten them.
var (
	readHeaderTimeout = 30 * time.Second
	idleTimeout       = 30 * time.Second
	clockEvery        = time.Minute
	closeGrace        = time.Second
)

// now is the time of day a proxy's expiry is judged by, without a
// monotonic reading (§4.9 "The end"). The timer that closes a proxy does
// not run while the machine sleeps, so each request, and CheckClock, also
// compares the time of day with ExpiresAt.
func now() time.Time {
	if f := testClock.Load(); f != nil {
		return (*f)()
	}
	return time.Now().Round(0)
}

// testClock replaces the time of day in this package's tests; it is
// read by requests on the server's goroutines, so it is atomic.
var testClock atomic.Pointer[func() time.Time]

// Binding is what a proxy sends: the bound host and the item's header,
// prefix and value (VAULT-MESSAGING §10.11), until ExpiresAt. Open takes
// the header, prefix and value: from then on the proxy owns them and
// zeroes them when it closes.
type Binding struct {
	// Host is the bound host: a lower-case DNS name with an optional
	// :port (443 when absent), as request.ProxyHostProblem accepts it.
	Host string
	// Header is the header's name; the proxy sends Header: Prefix+Value.
	Header, Prefix, Value []byte
	ExpiresAt             time.Time
	// Seconds is how long the agent asked the proxy to last: 60 to 3,600,
	// or 0 for the default, 900 (§4.9 "The end"). The timer that closes
	// the proxy never runs longer.
	Seconds int
}

// DefaultSeconds is a proxy's time when the agent asked for none (§4.9
// "The end"); proxySkew is how much later than that ExpiresAt may be
// (the clock difference with the vault, §5.3).
const (
	DefaultSeconds = 900
	MinSeconds     = 60
	MaxSeconds     = 3600
	proxySkew      = 5 * time.Minute
)

// Options are a proxy's settings. The unexported fields are for this
// package's tests: a member's build never sets them.
type Options struct {
	Log *slog.Logger

	// roots replaces the system roots (a test's own root).
	roots *x509.CertPool
	// dialAddr is the address dialled in place of the host's (a test
	// server); the TLS name and Host stay the bound host's.
	dialAddr string
}

// ErrBinding: the binding is not one a proxy can use.
var ErrBinding = errors.New("proxy: the binding is not valid")

// Proxy is one open proxy. Its base URL is the only way in.
type Proxy struct {
	log      *slog.Logger
	ln       net.Listener
	srv      *http.Server
	listen   string // "127.0.0.1:<port>", the only Host accepted
	base     string // base_url
	path     []byte // "/<token>/", compared in constant time
	hostName string // the bound host's name
	hostPort string // its port ("443" when absent)
	hostHdr  string // the Host sent: the name, with the port unless 443
	expires  time.Time
	opts     Options

	ctx    context.Context
	cancel context.CancelFunc
	timer  *time.Timer
	life   time.Duration // the timer's: until ExpiresAt, never past the seconds asked

	mu       sync.Mutex
	closed   bool
	inflight sync.WaitGroup
	busy     int // requests in flight, at most maxInFlight
	done     chan struct{}

	// The secret and its redaction; read by requests in flight, zeroed by
	// Close once none is.
	header, prefix, value []byte
	red                   *redactor
}

// refusedForms is given the redactor Open refused for a form too long,
// once cleared; tests set it.
var refusedForms = func(*redactor) {}

// Open opens a proxy for b on a random port of 127.0.0.1. On success the
// proxy owns b's header, prefix and value; on an error the caller still
// does. It closes at b.ExpiresAt, or at Close.
func Open(b Binding, o Options) (*Proxy, error) {
	name, port, ok := splitHost(b.Host)
	asked := time.Duration(b.Seconds) * time.Second
	if b.Seconds == 0 {
		asked = DefaultSeconds * time.Second
	}
	t := now()
	if !ok || request.ProxyHostProblem(b.Host) != "" || !validHeaderName(b.Header) || !headerSafe(b.Prefix) ||
		!headerSafe(b.Value) || b.Seconds != 0 && (b.Seconds < MinSeconds || b.Seconds > MaxSeconds) ||
		!b.ExpiresAt.After(t) || b.ExpiresAt.After(t.Add(asked+proxySkew)) {
		return nil, ErrBinding
	}
	// A value one of whose forms is longer than a stream can hold as one
	// run is refused, not redacted by cutting every answer that echoes it.
	red := newRedactor(b.Prefix, b.Value)
	if red.set.Longest() > runRoom {
		red.clear()
		refusedForms(red)
		return nil, ErrBinding
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	tok := make([]byte, tokenBytes)
	if _, err := rand.Read(tok); err != nil {
		red.clear()
		return nil, err
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		red.clear()
		return nil, err
	}
	p := &Proxy{
		log: o.Log, ln: ln, listen: ln.Addr().String(), hostName: name, hostPort: port, hostHdr: name,
		expires: b.ExpiresAt, opts: o, done: make(chan struct{}),
		header: b.Header, prefix: b.Prefix, value: b.Value,
	}
	if port != "443" {
		p.hostHdr = net.JoinHostPort(name, port)
	}
	token := base64.RawURLEncoding.EncodeToString(tok)
	clear(tok)
	p.path = []byte("/" + token + "/")
	p.base = "http://" + p.listen + "/" + token + "/"
	p.red = red
	p.ctx, p.cancel = context.WithCancel(context.Background())
	p.srv = &http.Server{
		Handler:                      p,
		ReadHeaderTimeout:            readHeaderTimeout,
		IdleTimeout:                  idleTimeout,
		MaxHeaderBytes:               maxHeaderBytes,
		DisableGeneralOptionsHandler: true, // OPTIONS * is refused here, not answered by net/http
		ErrorLog:                     log.New(io.Discard, "", 0),
		BaseContext:                  func(net.Listener) context.Context { return p.ctx },
	}
	go func() { _ = p.srv.Serve(ln) }()
	// Under the lock: the timer may fire, and Close read p.timer, before
	// AfterFunc has returned.
	p.mu.Lock()
	p.life = min(b.ExpiresAt.Sub(t), asked)
	p.timer = time.AfterFunc(p.life, p.Close)
	p.mu.Unlock()
	go p.watchClock(clockEvery)
	p.log.Info("proxy opened", "host", b.Host, "expires_at", b.ExpiresAt.UTC().Format(time.RFC3339))
	return p, nil
}

// BaseURL is base_url (§4.9): http://127.0.0.1:<port>/<token>/. It holds
// the token: it goes to the agent and nowhere else (never a log).
func (p *Proxy) BaseURL() string { return p.base }

// ExpiresAt is when the proxy closes by itself.
func (p *Proxy) ExpiresAt() time.Time { return p.expires }

// Done is closed once the proxy has closed and its value is zeroed.
func (p *Proxy) Done() <-chan struct{} { return p.done }

// Close closes the listener, ends the requests in flight and waits for
// them, closes every connection, and then zeroes the header, the prefix,
// the value and their redaction forms. A request whose final answer's
// head is not yet written gets 503 proxy_closed, its host connection
// closed; one whose answer has started is cut (§4.9 "Limits on both
// sides"). It is safe to call more than once and from any goroutine but
// a request's own.
func (p *Proxy) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.done
		return
	}
	p.closed = true
	timer := p.timer
	p.mu.Unlock()
	timer.Stop()
	p.cancel()
	// Shutdown closes the listener and idle connections, and lets each
	// request it ended finish its answer (its 503, and a body the agent is
	// still sending discarded) for up to closeGrace; then every connection
	// is cut.
	sctx, stop := context.WithTimeout(context.Background(), closeGrace)
	_ = p.srv.Shutdown(sctx)
	stop()
	_ = p.srv.Close()
	p.inflight.Wait()
	clear(p.header)
	clear(p.prefix)
	clear(p.value)
	p.red.clear()
	p.log.Info("proxy closed")
	close(p.done)
}

var (
	refuseClosed = &refusal{status: http.StatusServiceUnavailable, code: "proxy_closed"}
	// refuseExpired is refuseClosed for a request that found the proxy
	// past its expiry: the proxy closes once the refusal is written.
	refuseExpired = &refusal{status: http.StatusServiceUnavailable, code: "proxy_closed"}
	refuseBusy    = &refusal{status: http.StatusServiceUnavailable, code: "proxy_busy"}
)

// CheckClock closes the proxy if the time of day has reached ExpiresAt,
// and says whether it did. The proxy calls it every clockEvery while it
// is open, so it is closed within a minute of the machine waking even
// with no request (§4.9 "The end").
func (p *Proxy) CheckClock() bool {
	if now().Before(p.expires) {
		return false
	}
	p.Close()
	return true
}

// watchClock calls CheckClock every d until the proxy closes.
func (p *Proxy) watchClock(d time.Duration) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
			if p.CheckClock() {
				return
			}
		}
	}
}

// enter counts a request in flight, or says why it is refused: the proxy
// is closing, or past its expiry by the clock (refuseExpired: the caller
// closes it once the refusal is written, as its timer may have slept
// through ExpiresAt), or has maxInFlight requests already.
func (p *Proxy) enter() *refusal {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		return refuseClosed
	case !now().Before(p.expires):
		return refuseExpired
	case p.busy >= maxInFlight:
		return refuseBusy
	}
	p.busy++
	p.inflight.Add(1)
	return nil
}

// leave ends a request entered.
func (p *Proxy) leave() {
	p.mu.Lock()
	p.busy--
	p.mu.Unlock()
	p.inflight.Done()
}

// splitHost splits a bound host into its name and port (443 when
// absent). The host was checked by the request client; this checks only
// what the proxy relies on.
func splitHost(h string) (name, port string, ok bool) {
	name, port = h, "443"
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		name, port = h[:i], h[i+1:]
	}
	n, err := strconv.Atoi(port)
	if name == "" || err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || strings.ContainsAny(name, "/@[]") ||
		strings.ToLower(name) != name || net.ParseIP(name) != nil {
		return "", "", false
	}
	return name, port, true
}

// validHeaderName reports whether h may be a proxy's header: a name the
// request client accepts for a binding (VAULT-MESSAGING §10.11, which
// already refuses Host, the framing and the hop-by-hop names), and not
// Accept-Encoding, which the proxy sends itself (identity), so the host
// would get it twice. Other names the proxy drops from the agent's
// request (Expect, Referer and the rest) are only the agent's copies:
// the item's own line is the proxy's.
func validHeaderName(h []byte) bool {
	return request.ValidProxyHeader(h) && !foldEqual("accept-encoding", h)
}

// headerSafe reports whether b can go in a header's value: visible ASCII
// and spaces only.
func headerSafe(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// tokenMatch reports, in time that does not depend on where they differ,
// whether target starts with the proxy's "/<token>/".
func (p *Proxy) tokenMatch(target string) bool {
	if len(target) < len(p.path) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(target[:len(p.path)]), p.path) == 1
}
