package proxy

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// allowedMethods are the methods passed on (§4.9 "The listener"): those
// an HTTP API uses. CONNECT, TRACE (a full echo by design), a lower-case
// or unknown method, and the HTTP/2 preface's PRI are refused (405).
var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

// refusal is why a request is not passed on: its status, and for most a
// fixed code in a JSON body. 403 and 405 have no detail (§4.9 "The
// proxy's own answers").
type refusal struct {
	status int
	code   string
}

var (
	refuseForbidden = &refusal{status: http.StatusForbidden}
	refuseMethod    = &refusal{status: http.StatusMethodNotAllowed}
	refuseUnusual   = &refusal{status: http.StatusBadRequest, code: "request_refused"}
	refuseTooLarge  = &refusal{status: http.StatusRequestEntityTooLarge, code: "request_too_large"}
	// refuseVersion is net/http's 505 for a version it does not speak,
	// given here to HTTP/1.2 to HTTP/1.9, which net/http takes as 1.1 (it
	// refuses a two-digit minor itself).
	refuseVersion = &refusal{status: http.StatusHTTPVersionNotSupported}
)

// The order of checks is §4.9's: net/http's own answers (400, 417, 431,
// 501, 505) first, its general OPTIONS * answer turned off (Open); then
// form (405), sender (403), expiry (503 proxy_closed), requests in flight
// (503 proxy_busy), header names and framing (400), size (413), then
// forwarding. checkSender makes the first two, enter the next two,
// checkRequest the last two.
//
// Duplicate Host headers, differing Content-Lengths, invalid header
// names and values with CR, LF or NUL never get here: net/http refuses
// them (400), as it refuses a Transfer-Encoding other than chunked alone
// (501), an Expect whose first line is not empty and has no
// 100-continue (417), and an HTTP version it does not speak (505). An
// obs-fold, Transfer-Encoding with Content-Length, bare LF
// line ends, chunk extensions and two equal Content-Lengths are
// normalized by net/http before here (a folded value joined with a
// space; Content-Length dropped for chunked; the equal ones merged), and
// the request sent on is framed afresh from what it parsed, so none of
// them reaches the host as sent (the tests pin each).

// checkSender refuses a request by its form (405): a method outside
// allowedMethods; a target that is not origin-form (absolute-form,
// asterisk-form, authority-form); an Upgrade header, or Connection naming
// upgrade (a protocol upgrade). Then by who sent it (403, no detail): Host
// other than exactly 127.0.0.1:<port>; any Origin header, or a browser's
// Sec-Fetch-* header (a web page, DNS rebinding included); a target that
// does not start with /<token>/.
func (p *Proxy) checkSender(r *http.Request) *refusal {
	if r.ProtoMajor == 1 && r.ProtoMinor > 1 {
		return refuseVersion
	}
	if !allowedMethods[r.Method] || r.ProtoMajor != 1 || !strings.HasPrefix(r.RequestURI, "/") ||
		r.URL.IsAbs() || r.URL.Host != "" {
		return refuseMethod
	}
	if _, up := r.Header["Upgrade"]; up || headerHasToken(r.Header, "Connection", "upgrade") {
		return refuseMethod
	}
	if r.Host != p.listen {
		return refuseForbidden
	}
	if _, o := r.Header["Origin"]; o {
		return refuseForbidden
	}
	for name := range r.Header {
		if strings.HasPrefix(name, "Sec-Fetch-") {
			return refuseForbidden
		}
	}
	if !p.tokenMatch(r.RequestURI) {
		return refuseForbidden
	}
	return nil
}

// checkRequest refuses a request by its header names (400,
// request_refused): every name the agent sent, before anything is
// dropped, must be letters, digits and "-" only. Then by its target and
// framing (400), what net/http passes but this proxy does not send on: a
// target with a character RFC 3986 does not allow (plainTarget; a
// fragment among them; "[" and "]" pass in the query only); declared
// trailers (a Trailer header, whether net/http left it among the headers
// or moved it to the request's trailers); and, as backstops for what net/http refuses or
// merges today, Content-Length given more than once and a
// Transfer-Encoding other than chunked alone (trailers sent without being
// declared are refused once the body has been read: send). Then by its
// size (413, request_too_large): a Content-Length over MaxRequestBody.
func (p *Proxy) checkRequest(r *http.Request) *refusal {
	for name := range r.Header {
		if !plainName(name) {
			return refuseUnusual
		}
	}
	if !plainTarget(r.RequestURI) || len(r.Header["Content-Length"]) > 1 || r.Trailer != nil || len(r.Header["Trailer"]) > 0 ||
		(r.TransferEncoding != nil && !(len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked")) {
		return refuseUnusual
	}
	if r.ContentLength > MaxRequestBody {
		return refuseTooLarge
	}
	return nil
}

// plainTarget reports whether a request target is made only of what RFC
// 3986 allows in a path and query: unreserved and sub-delims characters,
// ":", "@", "/", "?", and "%" followed by two hex digits; and "[" and "]"
// in the query, after the first "?" as sent (an encoded %3F opens none),
// since many clients send them there unencoded. Anything else
// ("#" for a fragment, which HTTP does not send, a space, a quote, a
// brace, a byte past ASCII) is refused (the owner's rule: fail closed on
// anything unusual).
func plainTarget(t string) bool {
	query := false
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0:
		case c == '?':
			query = true
		case query && (c == '[' || c == ']'):
			// Unencoded in many clients' queries (expand[]=x,
			// filter[name]=y), so allowed there; never in the path.
		case c == '%' && i+2 < len(t) && isHex(t[i+1]) && isHex(t[i+2]):
			i += 2
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// plainName reports whether a header name has only letters, digits and
// "-" (§4.9 "Which request headers pass").
func plainName(name string) bool {
	if name == "" {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// headerHasToken reports whether any of the named header's values lists
// token, compared without case, among its comma-separated items.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, item := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(item), token) {
				return true
			}
		}
	}
	return false
}

// served is called as each request the proxy took ends; tests set it to
// see that Close waits for them.
var served = func() {}

// ServeHTTP checks a request and passes it on. One deadline runs from the
// end of the request's head (net/http calls the handler then) to the last
// byte written back (RequestTimeout), covering the agent's body, the host
// and the answer (§4.9 "Limits on both sides"); a proxy that closes first
// ends the request (forward).
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	deadline := time.Now().Add(requestTimeout)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	if f := p.checkSender(r); f != nil {
		p.log.Info("proxy: request refused", "status", f.status)
		p.refuse(w, f)
		return
	}
	if f := p.enter(); f != nil {
		p.refuse(w, f)
		if f == refuseExpired {
			go p.Close() // the refusal is written: closing cuts every connection
		}
		return
	}
	defer p.leave()
	defer served()
	if f := p.checkRequest(r); f != nil {
		p.log.Info("proxy: request refused", "status", f.status, "code", f.code)
		p.refuse(w, f)
		return
	}
	p.forward(w, r, deadline)
}

// refuse answers a refusal: no detail for 403 and 405, a fixed code
// otherwise. It is written out at once, with its own length, so a Close
// that follows does not cut it; the connection is closed after it.
func (p *Proxy) refuse(w http.ResponseWriter, f *refusal) {
	body := ""
	if f.code != "" {
		body = `{"code":"` + f.code + `"}`
		w.Header().Set("Content-Type", "application/json")
	}
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(f.status)
	_, _ = io.WriteString(w, body)
	_ = http.NewResponseController(w).Flush()
}
