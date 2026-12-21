package proxy

import (
	"net/http"
	"strings"
)

// allowedMethods are the methods passed on (chosen; not in the spec):
// those an HTTP API uses. CONNECT, TRACE, a lower-case or unknown method,
// and the HTTP/2 preface's PRI are refused (405).
var allowedMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

// refusal is why a request is not passed on: its status, and for 400
// and 413 a fixed code in a JSON body. 403 has no detail (§4.9).
type refusal struct {
	status int
	code   string
}

var (
	refuseForbidden = &refusal{status: http.StatusForbidden}
	refuseMethod    = &refusal{status: http.StatusMethodNotAllowed}
	refuseUnusual   = &refusal{status: http.StatusBadRequest, code: "request_refused"}
	refuseTooLarge  = &refusal{status: http.StatusRequestEntityTooLarge, code: "request_too_large"}
)

// check decides whether r may be passed on, in this order:
//
//   - its form (405): a method outside allowedMethods (CONNECT and PRI
//     among them); a target that is not origin-form (absolute-form,
//     asterisk-form, authority-form); an Upgrade header, or Connection
//     naming upgrade (a protocol upgrade);
//   - who sent it (403, no detail): Host other than exactly
//     127.0.0.1:<port>; any Origin header, or a browser's Sec-Fetch-*
//     header (a web page, DNS rebinding included); a target that does
//     not start with /<token>/;
//   - its framing (400, request_refused), what net/http passes but this
//     proxy does not frame again: declared trailers; and, as backstops
//     for what net/http refuses or merges today, Content-Length given
//     more than once and a Transfer-Encoding other than chunked alone;
//   - its size (413, request_too_large): a Content-Length over
//     MaxRequestBody.
//
// Duplicate Host headers, differing Content-Lengths, invalid header
// names and values with CR, LF or NUL never get here: net/http refuses
// them (400). An obs-fold, Transfer-Encoding with Content-Length, bare LF
// line ends, chunk extensions and two equal Content-Lengths are
// normalized by net/http before here (a folded value joined with a
// space; Content-Length dropped for chunked; the equal ones merged), and the request sent on is framed afresh from what it
// parsed, so none of them reaches the host as sent (the tests pin each).
func (p *Proxy) check(r *http.Request) *refusal {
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
	if len(r.Header["Content-Length"]) > 1 || r.Trailer != nil || len(r.Header["Trailer"]) > 0 ||
		(r.TransferEncoding != nil && !(len(r.TransferEncoding) == 1 && r.TransferEncoding[0] == "chunked")) {
		return refuseUnusual
	}
	if r.ContentLength > MaxRequestBody {
		return refuseTooLarge
	}
	return nil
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

// ServeHTTP checks a request and passes it on.
// served is called as each request the proxy took ends; tests set it to
// see that Close waits for them.
var served = func() {}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.enter() {
		p.refuse(w, &refusal{status: http.StatusServiceUnavailable, code: "proxy_closed"})
		return
	}
	defer p.inflight.Done()
	defer served()
	if f := p.check(r); f != nil {
		p.log.Info("proxy: request refused", "status", f.status, "code", f.code)
		p.refuse(w, f)
		return
	}
	p.forward(w, r)
}

// refuse answers a refusal: no detail for 403 and 405, a fixed code
// otherwise. The connection is closed after it.
func (p *Proxy) refuse(w http.ResponseWriter, f *refusal) {
	w.Header().Set("Connection", "close")
	if f.code == "" {
		w.WriteHeader(f.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.status)
	_, _ = w.Write([]byte(`{"code":"` + f.code + `"}`))
}
