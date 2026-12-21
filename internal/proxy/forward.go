package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Refusals once a request has been checked (502 unless said): a fixed
// code in a JSON body (§4.9 "The proxy's own answers").
var (
	refuseUnreachable = &refusal{status: http.StatusBadGateway, code: "host_unreachable"}
	refuseCertificate = &refusal{status: http.StatusBadGateway, code: "certificate_invalid"}
	refuseUnreadable  = &refusal{status: http.StatusBadGateway, code: "response_unreadable"}
	refuseUpgrade     = &refusal{status: http.StatusBadGateway, code: "upgrade_refused"}
	refuseRedirect    = &refusal{status: http.StatusBadGateway, code: "redirect_refused"}
	refuseEncoded     = &refusal{status: http.StatusBadGateway, code: "encoded_response"}
	refusePartial     = &refusal{status: http.StatusBadGateway, code: "partial_response"}
	refuseRespTooBig  = &refusal{status: http.StatusBadGateway, code: "response_too_large"}
	refuseTimeout     = &refusal{status: http.StatusGatewayTimeout, code: "host_timeout"}
)

// requestTimeout is RequestTimeout (a test shortens it).
var requestTimeout = RequestTimeout

// refusalGrace is how long a refusal has to be written once the request's
// deadline, which writing to the agent shares, has passed (chosen; not in
// the spec).
const refusalGrace = time.Second

// maxInterim bounds the interim (1xx) answers skipped before the final
// one; one more is 502 response_unreadable (§4.9 "Echoes").
const maxInterim = 8

// droppedRequest are the request headers never passed on, in lower case;
// they are dropped and the request still goes (§4.9 "Which request
// headers pass"): Range, If-Range, Referer, Cookie, Cookie2, Forwarded,
// Via, X-Real-IP; the headers that steer a front end's route or method
// (X-Host, X-Original-Host, X-HTTP-Host-Override, X-Original-URL,
// X-Rewrite-URL, X-HTTP-Method-Override, X-HTTP-Method,
// X-Method-Override); Accept-Charset, the Want-*Digest fields,
// Max-Forwards; the hop-by-hop fields; Expect (net/http answers
// 100-continue itself, as the body is read), Host, Accept-Encoding and
// the framing, which the proxy sets itself. Upgrade, Trailer and Origin
// are refused before here; they are listed so that no binding can name
// them. Any X-Forwarded-* or Proxy-* field, any field Connection names,
// and the item's own header are dropped too (dropRequestHeader).
var droppedRequest = map[string]bool{
	"range": true, "if-range": true, "referer": true, "cookie": true, "cookie2": true, "forwarded": true,
	"via": true, "x-real-ip": true,
	"x-host": true, "x-original-host": true, "x-http-host-override": true, "x-original-url": true,
	"x-rewrite-url": true, "x-http-method-override": true, "x-http-method": true, "x-method-override": true,
	"accept-charset": true, "want-digest": true, "want-content-digest": true,
	"want-repr-digest": true, "max-forwards": true,
	"connection": true, "keep-alive": true, "te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
	"expect": true, "host": true, "accept-encoding": true, "content-length": true, "origin": true,
}

// droppedRequestPrefixes are the prefixes of further dropped names, in
// lower case.
var droppedRequestPrefixes = []string{"x-forwarded-", "proxy-"}

// dropRequestHeader reports whether the agent's header name is never
// passed on. Names compare without case.
func (p *Proxy) dropRequestHeader(r *http.Request, name string) bool {
	lower := strings.ToLower(name)
	if droppedRequest[lower] || foldEqual(name, p.header) || headerHasToken(r.Header, "Connection", name) {
		return true
	}
	for _, pre := range droppedRequestPrefixes {
		if strings.HasPrefix(lower, pre) {
			return true
		}
	}
	return false
}

// droppedResponse are the response headers never passed back (§4.9
// "Echoes"): hop-by-hop fields (Trailer among them: the host's trailers
// are never passed back), the framing (the host's Content-Length never
// passes: redaction can change a body's length, and on a HEAD of an echo
// it would show the value's length), Content-Encoding (only identity
// gets here), Location (rewritten) and the hashes of the body
// (Content-MD5, Digest, Content-Digest, Repr-Digest: a hash of an echo is
// an offline guessing test). ETag passes. Any Proxy-* field and any field
// Connection names are dropped too.
var droppedResponse = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true, "Transfer-Encoding": true,
	"Upgrade": true, "Content-Length": true, "Content-Encoding": true, "Location": true,
	"Content-Md5": true, "Digest": true, "Content-Digest": true, "Repr-Digest": true,
}

// redirects are the statuses whose Location is followed by a client
// (§4.9 "Other hosts and redirects").
var redirects = map[int]bool{300: true, 301: true, 302: true, 303: true, 307: true, 308: true}

// allowedCharsets are the charsets a Content-Type may declare, in lower
// case (§4.9 "Charsets"): UTF-8, US-ASCII, ISO-8859-1 and windows-1252,
// and the common aliases of those four. Redaction knows the value's forms
// only in them.
var allowedCharsets = map[string]bool{
	"utf-8": true, "utf8": true,
	"us-ascii": true, "ascii": true, "us": true, "iso646-us": true, "ansi_x3.4-1968": true,
	"iso-8859-1": true, "latin1": true, "l1": true, "iso_8859-1": true, "iso8859-1": true, "cp819": true, "ibm819": true,
	"windows-1252": true, "cp1252": true,
}

// textHidden reports whether an answer's Content-Type may hide its text
// from redaction (§4.9 "Charsets"): more than one Content-Type; one that
// is present (an empty one included) and does not parse as a media type;
// more than one charset parameter, or any parameter named charset*…
// (mime.ParseMediaType folds the RFC 2231 forms into charset and accepts
// a repeated charset with equal values, so the parameters are counted
// here); or a charset outside allowedCharsets, compared without case. An
// answer with no Content-Type, or no charset, passes.
func textHidden(h http.Header) bool {
	cts := h.Values("Content-Type")
	switch len(cts) {
	case 0:
		return false
	case 1:
	default:
		return true
	}
	_, params, err := mime.ParseMediaType(cts[0])
	if err != nil {
		return true
	}
	n := 0
	for _, name := range paramNames(cts[0]) {
		switch {
		case strings.HasPrefix(name, "charset*"):
			return true
		case name == "charset":
			n++
		}
	}
	if n > 1 {
		return true
	}
	cs, ok := params["charset"]
	return ok && !allowedCharsets[strings.ToLower(cs)]
}

// paramNames gives the names of a media type's parameters, in lower
// case, as written: the text past the first ";", split on ";" outside
// quoted strings. ct has parsed as a media type; this only counts.
func paramNames(ct string) []string {
	var names []string
	i := strings.IndexByte(ct, ';')
	if i < 0 {
		return nil
	}
	s := ct[i:]
	for len(s) > 0 && s[0] == ';' {
		s = s[1:]
		j := strings.IndexAny(s, "=;")
		if j < 0 {
			j = len(s)
		}
		if name := strings.ToLower(strings.TrimSpace(s[:j])); name != "" {
			names = append(names, name)
		}
		s = s[j:]
		if len(s) == 0 || s[0] != '=' {
			continue
		}
		s = strings.TrimLeft(s[1:], " \t")
		if len(s) > 0 && s[0] == '"' {
			k := 1
			for k < len(s) && s[k] != '"' {
				if s[k] == '\\' {
					k++
				}
				k++
			}
			s = s[min(k+1, len(s)):]
		}
		if k := strings.IndexByte(s, ';'); k >= 0 {
			s = s[k:]
		} else {
			s = ""
		}
	}
	return names
}

// partial reports whether an answer is a part of something (§4.9
// "Parts"): a 206; a multipart/byteranges body; a Content-Range whose
// unit is bytes (compared without case), that does not parse, or that is
// given more than once. Another unit passes.
func partial(resp *http.Response) bool {
	if resp.StatusCode == http.StatusPartialContent {
		return true
	}
	for _, ct := range resp.Header.Values("Content-Type") {
		if mt, _, err := mime.ParseMediaType(ct); err == nil && mt == "multipart/byteranges" {
			return true
		}
	}
	crs := resp.Header.Values("Content-Range")
	switch {
	case len(crs) == 0:
		return false
	case len(crs) > 1:
		return true
	}
	unit, rest, ok := strings.Cut(crs[0], " ")
	return !ok || unit == "" || strings.TrimSpace(rest) == "" || !plainName(unit) || strings.EqualFold(unit, "bytes")
}

// bom reports whether b starts with a UTF-16 or UTF-32 byte-order mark
// (§4.9 "Echoes": the text is in a form redaction does not know).
func bom(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0xFF, 0xFE}) || bytes.HasPrefix(b, []byte{0xFE, 0xFF}) ||
		bytes.HasPrefix(b, []byte{0x00, 0x00, 0xFE, 0xFF})
}

// forward sends r on to the bound host and passes the answer back,
// redacted, by deadline. A request that fails before the final answer's
// head is written gets, in this order (§4.9 "Limits on both sides",
// "Echoes"): 503 proxy_closed if the proxy closed; 504 host_timeout if
// the deadline passed, whichever side was slow; else the refusal of the
// rule that ended it (413, the trailer rule's 400, the head limit, the
// interim count), or 502 response_unreadable for any other failure once
// the TLS handshake is done.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, deadline time.Time) {
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	// Ending the request also ends a read of the agent's body: the
	// read deadline is the only thing that stops one.
	rc := http.NewResponseController(w)
	stop := context.AfterFunc(ctx, func() { _ = rc.SetReadDeadline(time.Now()) })
	defer stop()
	// The target past "/<token>", as the agent wrote it: "/" + path and
	// query (a fragment was refused).
	target := r.RequestURI[len(p.path)-1:]
	resp, conn, f := p.exchange(ctx, r, target)
	if f != nil {
		p.refuseAfter(ctx, w, f)
		return
	}
	// The connection closes first, so closing the body never reads the
	// rest of an answer that was refused or cut.
	defer resp.Body.Close()
	defer conn.Close()
	p.respond(ctx, w, r, resp, target)
}

// errHeadTooLarge: the host's answer heads passed maxResponseHead.
var errHeadTooLarge = errors.New("proxy: the answer's head is too large")

// headLimit reads at most n bytes while on: the heads of the host's
// answer are read through it, and it is turned off for the body.
type headLimit struct {
	r  io.Reader
	n  int
	on bool
}

func (h *headLimit) Read(b []byte) (int, error) {
	if !h.on {
		return h.r.Read(b)
	}
	if h.n <= 0 {
		return 0, errHeadTooLarge
	}
	if len(b) > h.n {
		b = b[:h.n]
	}
	k, err := h.r.Read(b)
	h.n -= k
	return k, err
}

// exchange dials the bound host (directly: no proxy variables), checks
// its certificate for that host with TLS 1.2 or later, sends the request
// and reads the final answer's head; the heads read (interim ones
// included) are at most maxResponseHead together. The connection is
// closed when ctx ends.
func (p *Proxy) exchange(ctx context.Context, r *http.Request, target string) (*http.Response, net.Conn, *refusal) {
	addr := p.opts.dialAddr
	if addr == "" {
		addr = net.JoinHostPort(p.hostName, p.hostPort)
	}
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, refuseUnreachable
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName: p.hostName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    p.opts.roots, // nil: the system's roots
		NextProtos: []string{"http/1.1"},
	})
	context.AfterFunc(ctx, func() { _ = tc.Close() })
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) {
			return nil, nil, refuseCertificate
		}
		return nil, nil, refuseUnreachable
	}
	if f := p.send(tc, r, target); f != nil {
		_ = tc.Close()
		return nil, nil, f
	}
	hl := &headLimit{r: tc, n: maxResponseHead, on: true}
	br := bufio.NewReader(hl)
	for range maxInterim + 1 {
		resp, err := http.ReadResponse(br, &http.Request{Method: r.Method})
		switch {
		case err != nil && hl.n <= 0:
			_ = tc.Close()
			return nil, nil, refuseRespTooBig
		case err != nil:
			_ = tc.Close()
			return nil, nil, refuseUnreadable
		case resp.StatusCode < 100 || resp.StatusCode > 599:
			// Only 100-199 is interim, and 100-599 a status at all (§4.9).
			_ = tc.Close()
			return nil, nil, refuseUnreadable
		case resp.StatusCode == http.StatusSwitchingProtocols:
			_ = tc.Close()
			return nil, nil, refuseUpgrade
		case resp.StatusCode < 200:
			_ = resp.Body.Close()
			continue
		case resp.ProtoMajor != 1 || resp.ProtoMinor != 1:
			// Below 1.1 net/http drops the answer's Transfer-Encoding
			// unseen; HTTP/1.1 is all the proxy speaks (§4.9).
			_ = tc.Close()
			return nil, nil, refuseUnreadable
		}
		hl.on = false
		return resp, tc, nil
	}
	_ = tc.Close()
	return nil, nil, refuseUnreadable
}

// sentHead is given each request's head before it is written; a test
// keeps it to see that it is zeroed.
var sentHead = func([]byte) {}

// send writes the request: its head, framed afresh, and its body. A body
// over MaxRequestBody is 413; trailers sent without being declared 400,
// and the host never gets the end of that body. Any other failure
// (writing to the host, or reading the agent's body: a malformed chunk,
// a read ended by the deadline or Close, which forward answers as such)
// is 502 response_unreadable.
func (p *Proxy) send(w io.Writer, r *http.Request, target string) *refusal {
	head := p.head(r, target)
	sentHead(head)
	_, err := w.Write(head)
	clear(head)
	if err != nil {
		return refuseUnreadable
	}
	body := http.MaxBytesReader(nil, r.Body, MaxRequestBody)
	switch {
	case r.ContentLength > 0:
		_, err = io.CopyN(w, body, r.ContentLength)
	case r.ContentLength < 0:
		cw := httputil.NewChunkedWriter(w)
		if _, err = io.Copy(cw, body); err == nil {
			if len(r.Trailer) > 0 {
				return refuseUnusual
			}
			if err = cw.Close(); err == nil {
				_, err = io.WriteString(w, "\r\n")
			}
		}
	}
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &mbe):
		return refuseTooLarge
	case err != nil:
		return refuseUnreadable
	}
	return nil
}

// head is the request's head: the request line with the agent's method
// and target; Host (the bound host); the agent's end-to-end headers,
// written by net/http's Header.Write (which turns any CR or LF in a
// value into a space); Accept-Encoding: identity; Connection: close; the
// framing; and last the item's header line, Header: Prefix+Value,
// written here from the proxy's own bytes. Go's header map would keep
// copies of the value it could not zero, so the line never goes through
// one: the returned buffer is the only copy, made at its final size (no
// growth leaves a copy behind), and the caller zeroes it once written.
func (p *Proxy) head(r *http.Request, target string) []byte {
	pass := http.Header{}
	for name, vals := range r.Header {
		if !p.dropRequestHeader(r, name) {
			pass[name] = vals
		}
	}
	var b bytes.Buffer
	b.WriteString(r.Method + " " + target + " HTTP/1.1\r\nHost: " + p.hostHdr + "\r\n")
	_ = pass.Write(&b)
	b.WriteString("Accept-Encoding: identity\r\nConnection: close\r\n")
	switch {
	case r.ContentLength > 0:
		b.WriteString("Content-Length: " + strconv.FormatInt(r.ContentLength, 10) + "\r\n")
	case r.ContentLength < 0:
		b.WriteString("Transfer-Encoding: chunked\r\n")
	case r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch:
		b.WriteString("Content-Length: 0\r\n")
	}
	out := make([]byte, 0, b.Len()+len(p.header)+2+len(p.prefix)+len(p.value)+4)
	out = append(out, b.Bytes()...)
	out = append(out, p.header...)
	out = append(out, ": "...)
	out = append(out, p.prefix...)
	out = append(out, p.value...)
	out = append(out, "\r\n\r\n"...)
	return out
}

// foldEqual reports whether name equals h with ASCII case folded,
// without copying h.
func foldEqual(name string, h []byte) bool {
	if len(name) != len(h) {
		return false
	}
	for i := range len(h) {
		a, b := name[i], h[i]
		if 'A' <= a && a <= 'Z' {
			a += 'a' - 'A'
		}
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

// respond passes the host's answer back (§4.9 "Other hosts and
// redirects", "Echoes", "A cut answer"), redacted:
//
//   - a Content-Encoding other than identity, a Content-Type that may hide
//     the text from redaction (textHidden), or a body starting with a
//     UTF-16 or UTF-32 byte-order mark is 502 encoded_response;
//   - a part of something (partial) is 502 partial_response: ranges of an
//     echo could each pass redaction;
//   - Location follows one rule on any status (location);
//   - a declared body over MaxResponseBody is 502 response_too_large
//     before any of it is read (not for a HEAD, 204 or 304: they carry
//     none);
//   - the headers in droppedResponse (the host's Content-Length and the
//     hashes among them) are dropped, every other header redacted, and one
//     whose name holds a form, with case folded (net/http canonicalizes
//     names), dropped;
//   - an answer with a body goes back chunked, an empty one included: its
//     head is flushed before any of it, so net/http adds no length of its
//     own. Every body, of declared length or not, goes through the
//     redaction window (respondBody).
//
// The buffers the proxy owns that held the answer's raw bytes are
// zeroed. Those it does not own are not: the bufio reader under the
// answer, the TLS connection's record buffers, and the strings net/http
// makes of the answer's head.
func (p *Proxy) respond(ctx context.Context, w http.ResponseWriter, r *http.Request, resp *http.Response, target string) {
	for _, v := range resp.Header.Values("Content-Encoding") {
		for _, item := range strings.Split(v, ",") {
			if e := strings.TrimSpace(item); e != "" && !strings.EqualFold(e, "identity") {
				p.refuse(w, refuseEncoded)
				return
			}
		}
	}
	if textHidden(resp.Header) {
		p.refuse(w, refuseEncoded)
		return
	}
	if partial(resp) {
		p.refuse(w, refusePartial)
		return
	}
	location, f := p.location(resp, target)
	if f != nil {
		p.refuse(w, f)
		return
	}
	noBody := r.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusNotModified
	if !noBody && resp.ContentLength > MaxResponseBody {
		p.refuse(w, refuseRespTooBig)
		return
	}
	out := w.Header()
	for name, vals := range resp.Header {
		if droppedResponse[name] || strings.HasPrefix(name, "Proxy-") || headerHasToken(resp.Header, "Connection", name) ||
			p.red.hidesIn(name) {
			continue
		}
		for _, v := range vals {
			out.Add(name, p.red.text(v))
		}
	}
	if location != "" {
		out.Set("Location", location)
	}
	if noBody {
		w.WriteHeader(resp.StatusCode)
		return
	}
	p.respondBody(ctx, w, resp)
}

// location applies the Location rule (§4.9 "Other hosts and
// redirects"), on any status: more than one Location is 502
// redirect_refused. One is redacted as received, then resolved against
// the request's URL on the host and judged (rewriteLocation). On the same
// host it is rewritten to base_url and redacted again; for another host
// it is 502 redirect_refused on a redirect (redirects) and dropped on any
// other answer (the action may already be done). It gives the Location
// to send back ("" for none), or the refusal.
func (p *Proxy) location(resp *http.Response, target string) (string, *refusal) {
	locs := resp.Header.Values("Location")
	switch len(locs) {
	case 0:
		return "", nil
	case 1:
	default:
		return "", refuseRedirect
	}
	rest, ok := p.rewriteLocation(p.red.text(locs[0]), target)
	switch {
	case ok:
		return p.red.text(strings.TrimSuffix(p.base, "/") + rest), nil
	case redirects[resp.StatusCode]:
		return "", refuseRedirect
	}
	return "", nil
}

// timedOut reports whether the request's deadline has passed. The
// context may say Canceled instead: at the deadline the server's own
// read of the agent's connection times out too, and cancels it first.
func timedOut(ctx context.Context) bool {
	dl, ok := ctx.Deadline()
	return ctx.Err() == context.DeadlineExceeded || ok && !time.Now().Before(dl)
}

// refuseAfter answers a request that failed before the final answer's
// head was written, in forward's order: 503 proxy_closed if the proxy
// closed, 504 host_timeout once the deadline has passed, else f. Headers
// already copied are cleared. Past the deadline, which writing to the
// agent shares, the refusal is given a moment to be written.
func (p *Proxy) refuseAfter(ctx context.Context, w http.ResponseWriter, f *refusal) {
	clear(w.Header())
	late := timedOut(ctx)
	switch {
	case p.ctx.Err() != nil:
		f = refuseClosed
	case late:
		f = refuseTimeout
	}
	if late {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(refusalGrace))
	}
	p.log.Info("proxy: request not answered", "code", f.code)
	p.refuse(w, f)
}

// bomBytes is how much of a body is read before its head is sent, to
// see whether it starts with a byte-order mark (§4.9 "Charsets").
const bomBytes = 4

// respondBody passes back an answer's body, of declared length or not,
// through the redaction window (stream), piece by piece as it arrives.
// Its head waits for the first bomBytes, or the body's end: a byte-order
// mark, or a host that fails at once, is answered plainly (502). After
// the head, a body that ends before its own end (a declared length not
// reached, a chunked body with no last chunk, the host failing), passes
// MaxResponseBody read or written, or meets the deadline or Close, is
// cut: the connection to the agent is aborted, and the bytes the window
// holds are never sent.
func (p *Proxy) respondBody(ctx context.Context, w http.ResponseWriter, resp *http.Response) {
	buf := make([]byte, 32<<10)
	defer clear(buf)
	s := newStream(p.red, len(buf))
	defer s.wipe() // a cut answer's held bytes are never sent
	// The first bytes, before the head goes: a byte-order mark, or a
	// host that fails at once, can still be answered plainly.
	first := make([]byte, 0, bomBytes)
	defer func() { clear(first[:cap(first)]) }()
	var err error
	for len(first) < bomBytes && err == nil {
		var n int
		n, err = resp.Body.Read(first[len(first):bomBytes])
		first = first[:len(first)+n]
	}
	if err != nil && err != io.EOF {
		p.refuseAfter(ctx, w, refuseUnreadable)
		return
	}
	if bom(first) {
		p.refuseAfter(ctx, w, refuseEncoded)
		return
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush() // the head alone: the body then goes chunked
	}
	read, written := len(first), 0
	// The head is gone: the only way to say the answer is cut is to cut
	// the connection, so the agent sees an incomplete answer.
	pass := func(piece []byte) {
		defer clear(piece)
		written += len(piece)
		if written > MaxResponseBody {
			p.log.Warn("proxy: a streamed answer passed the size limit and was cut off")
			panic(http.ErrAbortHandler)
		}
		if _, err := w.Write(piece); err != nil {
			panic(http.ErrAbortHandler) // the agent stopped reading
		}
		if flusher != nil {
			flusher.Flush()
		}
	}
	feed := func(b []byte) {
		piece, err := s.feed(b)
		if err != nil {
			p.log.Warn("proxy: a streamed answer was cut off", "reason", err.Error())
			panic(http.ErrAbortHandler)
		}
		if len(piece) > 0 {
			pass(piece)
		}
	}
	feed(first)
	for err == nil {
		var n int
		n, err = resp.Body.Read(buf)
		read += n
		if read > MaxResponseBody {
			p.log.Warn("proxy: a streamed answer passed the size limit and was cut off")
			panic(http.ErrAbortHandler)
		}
		if n > 0 {
			feed(buf[:n])
		}
	}
	if err != io.EOF {
		panic(http.ErrAbortHandler)
	}
	piece, err := s.end()
	if err != nil {
		p.log.Warn("proxy: a streamed answer was cut off", "reason", err.Error())
		panic(http.ErrAbortHandler)
	}
	if len(piece) > 0 {
		pass(piece)
	}
}

// rewriteLocation resolves loc against the request's URL on the bound
// host and, if it names the same host, gives its path and query, to go
// after base_url. "The same host" is https, the same name compared
// without case and without a trailing dot, and the same port, an absent
// port meaning 443 (§4.9); anything else, a reference that does not
// parse or one with user info included, is another host (false). The
// path and query are given as loc wrote them, never re-encoded: whole
// when loc gives them (an absolute URL, or a path from the root), and a
// relative reference resolved against the target as written
// (resolveRaw). The fragment is dropped.
func (p *Proxy) rewriteLocation(loc, target string) (string, bool) {
	base, err := url.Parse("https://" + p.hostHdr + target)
	if err != nil {
		return "", false
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	u := base.ResolveReference(ref)
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), p.hostName) || port != p.hostPort {
		return "", false
	}
	raw, _, _ := strings.Cut(loc, "#")
	switch {
	case ref.Host != "":
		// "https://name/…" or "//name/…": what follows the authority.
		after := raw[strings.Index(raw, "//")+2:]
		if i := strings.IndexAny(after, "/?"); i >= 0 {
			raw = after[i:]
		} else {
			raw = ""
		}
	case strings.HasPrefix(raw, "/"):
	default:
		raw = resolveRaw(target, raw)
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	return raw, true
}

// resolveRaw resolves the relative reference ref (no scheme, no
// authority, no path from the root, no fragment) against base, the
// request's target ("/path?query"), as RFC 3986 §5.2 does, on the text
// as written: nothing is decoded or encoded again.
func resolveRaw(base, ref string) string {
	bpath, bquery, bq := strings.Cut(base, "?")
	rpath, rquery, rq := strings.Cut(ref, "?")
	path, query, hasQuery := bpath, bquery, bq
	switch {
	case rpath != "":
		path = removeDotSegments(bpath[:strings.LastIndexByte(bpath, '/')+1] + rpath)
		query, hasQuery = rquery, rq
	case rq:
		query, hasQuery = rquery, true
	}
	if hasQuery {
		return path + "?" + query
	}
	return path
}

// removeDotSegments removes "." and ".." segments from a path that
// starts with "/" (RFC 3986 §5.2.4).
func removeDotSegments(p string) string {
	segs := strings.Split(p, "/")[1:]
	var out []string
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			out = append(out, s)
			continue
		}
		if last {
			out = append(out, "")
		}
	}
	return "/" + strings.Join(out, "/")
}
