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
	"os"
	"strconv"
	"strings"
	"time"
)

// Refusals once a request has been checked (502 unless said): a fixed
// code in a JSON body (§4.9 names redirect_refused and encoded_response,
// and the owner's choice of 2026-12-21 the refusal of a partial answer;
// the codes but those two are chosen; not in the spec).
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
// Via, X-Real-IP, Accept-Charset, the Want-*Digest fields, Max-Forwards;
// the hop-by-hop fields; Expect, Host, Accept-Encoding and the framing,
// which the proxy sets itself; and Origin (refused before here). Any
// X-Forwarded-* or Proxy-* field, any field Connection names, and the
// item's own header are dropped too (dropRequestHeader).
var droppedRequest = map[string]bool{
	"range": true, "if-range": true, "referer": true, "cookie": true, "cookie2": true, "forwarded": true,
	"via": true, "x-real-ip": true, "accept-charset": true, "want-digest": true, "want-content-digest": true,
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

// droppedResponse are the response headers never passed back:
// hop-by-hop fields (Trailer among them: the host's trailers are never
// passed back), the framing (recomputed), Content-Encoding (only
// identity gets here) and Location (rewritten). Any Proxy-* field and
// any field Connection names are dropped too.
var droppedResponse = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true, "Transfer-Encoding": true,
	"Upgrade": true, "Content-Length": true, "Content-Encoding": true, "Location": true,
}

// hashHeaders are dropped from an answer redaction changed (§4.9
// "Echoes": a hash of an echo is a guessing test). A streamed answer's
// headers go before its body is read, so a stream drops them always
// (chosen; not in the spec).
var hashHeaders = []string{"Etag", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest"}

// redirects are the statuses whose Location is followed by a client
// (§4.9 "Other hosts and redirects").
var redirects = map[int]bool{300: true, 301: true, 302: true, 303: true, 307: true, 308: true}

// allowedCharsets are the charsets a Content-Type may declare (§4.9
// "Echoes"); redaction knows the value's forms only in them.
var allowedCharsets = map[string]bool{"utf-8": true, "us-ascii": true, "iso-8859-1": true, "windows-1252": true}

// textHidden reports whether an answer's Content-Type hides its text
// from redaction: a charset outside allowedCharsets, compared without
// case. A Content-Type that does not parse but names a charset counts
// (chosen; not in the spec).
func textHidden(h http.Header) bool {
	for _, ct := range h.Values("Content-Type") {
		_, params, err := mime.ParseMediaType(ct)
		if err != nil {
			if strings.Contains(strings.ToLower(ct), "charset") {
				return true
			}
			continue
		}
		if cs, ok := params["charset"]; ok && !allowedCharsets[strings.ToLower(cs)] {
			return true
		}
	}
	return false
}

// partial reports whether an answer is a part of something (§4.9
// "Echoes"): a 206; a multipart/byteranges body; a Content-Range whose
// unit is bytes or that does not parse (more than one counts as not
// parsing; chosen, not in the spec). Another unit passes.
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
// redacted, by deadline.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, deadline time.Time) {
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	// The target past "/<token>", as the agent wrote it: "/" + path and
	// query; a fragment, which has no place in a request, is dropped.
	target := r.RequestURI[len(p.path)-1:]
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target = target[:i]
	}
	resp, conn, f := p.exchange(ctx, r, target)
	if f != nil {
		if timedOut(ctx) && f != refuseSlow {
			f = refuseTimeout
		}
		if !time.Now().Before(deadline) {
			// The deadline has passed for writing too: give the few bytes
			// of the refusal a moment.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(refusalGrace))
		}
		p.log.Info("proxy: request not answered", "method", r.Method, "code", f.code)
		p.refuse(w, f)
		return
	}
	defer conn.Close()
	defer resp.Body.Close()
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
		case resp.StatusCode == http.StatusSwitchingProtocols:
			_ = tc.Close()
			return nil, nil, refuseUpgrade
		case resp.StatusCode < 200:
			_ = resp.Body.Close()
			continue
		}
		hl.on = false
		return resp, tc, nil
	}
	_ = tc.Close()
	return nil, nil, refuseUnreadable
}

// agentBody reads the agent's request body, keeping the error reading it
// gave (so a slow or broken upload is told from a failing host).
type agentBody struct {
	r   io.Reader
	err error
}

func (a *agentBody) Read(b []byte) (int, error) {
	n, err := a.r.Read(b)
	if err != nil && err != io.EOF {
		a.err = err
	}
	return n, err
}

// sentHead is given each request's head before it is written; a test
// keeps it to see that it is zeroed.
var sentHead = func([]byte) {}

// send writes the request: its head, framed afresh, and its body. A body
// over MaxRequestBody is 413; one the agent sends too slowly (past the
// read deadline) 408; trailers sent without being declared 400, and the
// host never gets the end of that body.
func (p *Proxy) send(w io.Writer, r *http.Request, target string) *refusal {
	head := p.head(r, target)
	sentHead(head)
	_, err := w.Write(head)
	clear(head)
	if err != nil {
		return refuseUnreachable
	}
	body := &agentBody{r: http.MaxBytesReader(nil, r.Body, MaxRequestBody)}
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
	case errors.As(body.err, &mbe):
		return refuseTooLarge
	case errors.Is(body.err, os.ErrDeadlineExceeded):
		return refuseSlow
	case body.err != nil:
		return refuseUnusual
	case err != nil:
		return refuseUnreachable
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
//   - a Content-Encoding other than identity, a charset redaction does
//     not know (textHidden), or a body starting with a UTF-16 or UTF-32
//     byte-order mark is 502 encoded_response;
//   - a part of something (partial) is 502 partial_response: ranges of an
//     echo could each pass redaction;
//   - a Location is resolved against the request's URL on the host; on
//     the same host it is redacted and rewritten to base_url (its
//     fragment dropped). On a redirect (redirects) one for another host,
//     or more than one, is 502 redirect_refused; on any other answer such
//     a Location is dropped and the answer passes;
//   - hop-by-hop headers are dropped, every header redacted, one whose
//     name would be redacted dropped, and the hash headers dropped when
//     redaction changed the answer;
//   - a body of known length is read whole (at most MaxResponseBody),
//     redacted and sent with its new Content-Length (502
//     response_too_large if redaction made it longer than that); one of
//     unknown length (chunked, or ended by the connection: a stream) is
//     redacted through a sliding window and sent chunked, piece by piece;
//     a stream cut short (past MaxResponseBody read or written, the
//     deadline, Close, the host failing, or the agent no longer reading)
//     aborts the connection to the agent, and the bytes the window holds
//     are never sent.
//
// Every buffer that held the answer's raw bytes is zeroed.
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
	var location string
	locs := resp.Header.Values("Location")
	if redirects[resp.StatusCode] && len(locs) > 1 {
		p.refuse(w, refuseRedirect)
		return
	}
	if len(locs) == 1 {
		rest, ok := p.rewriteLocation(locs[0], target)
		switch {
		case ok:
			location = strings.TrimSuffix(p.base, "/") + string(p.red.all([]byte(rest)))
		case redirects[resp.StatusCode]:
			p.refuse(w, refuseRedirect)
			return
		}
	}
	if resp.ContentLength > MaxResponseBody {
		p.refuse(w, refuseRespTooBig)
		return
	}
	out := w.Header()
	changed := false
	for name, vals := range resp.Header {
		if droppedResponse[name] || strings.HasPrefix(name, "Proxy-") || headerHasToken(resp.Header, "Connection", name) {
			continue
		}
		if string(p.red.all([]byte(name))) != name {
			changed = true
			continue
		}
		for _, v := range vals {
			red := string(p.red.all([]byte(v)))
			changed = changed || red != v
			out.Add(name, red)
		}
	}
	if location != "" {
		out.Set("Location", location)
	}
	switch {
	case r.Method == http.MethodHead:
		if resp.ContentLength >= 0 {
			out.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
		}
		dropHashes(out, changed)
		w.WriteHeader(resp.StatusCode)
		return
	case resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified:
		dropHashes(out, changed)
		w.WriteHeader(resp.StatusCode)
		return
	case resp.ContentLength >= 0:
		p.respondWhole(ctx, w, resp, changed)
		return
	}
	p.respondStream(ctx, w, resp)
}

// dropHashes drops the hash headers when redaction changed the answer.
func dropHashes(h http.Header, changed bool) {
	if changed {
		for _, k := range hashHeaders {
			delete(h, k)
		}
	}
}

// timedOut reports whether the request's deadline has passed. The
// context may say Canceled instead: at the deadline the server's own
// read of the agent's connection times out too, and cancels it first.
func timedOut(ctx context.Context) bool {
	dl, ok := ctx.Deadline()
	return ctx.Err() == context.DeadlineExceeded || ok && !time.Now().Before(dl)
}

// refuseAfter answers a refusal for an answer that could not be read:
// 504 host_timeout once the deadline has passed (the refusal is given a
// moment to be written), else f. Headers already copied are cleared.
func (p *Proxy) refuseAfter(ctx context.Context, w http.ResponseWriter, f *refusal) {
	clear(w.Header())
	if timedOut(ctx) {
		f = refuseTimeout
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(refusalGrace))
	}
	p.refuse(w, f)
}

// respondWhole passes back a body of known length.
func (p *Proxy) respondWhole(ctx context.Context, w http.ResponseWriter, resp *http.Response, changed bool) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, resp.ContentLength))
	defer clear(data)
	if err != nil || int64(len(data)) != resp.ContentLength {
		p.refuseAfter(ctx, w, refuseUnreadable)
		return
	}
	if bom(data) {
		p.refuseAfter(ctx, w, refuseEncoded)
		return
	}
	red, err := p.red.allMax(data, MaxResponseBody)
	if err != nil {
		p.refuseAfter(ctx, w, refuseRespTooBig)
		return
	}
	if !sameStart(red, data) {
		changed = true
		defer clear(red)
	}
	dropHashes(w.Header(), changed)
	w.Header().Set("Content-Length", strconv.Itoa(len(red)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(red)
}

// bomBytes is how much of a stream is read before its head is sent, to
// see whether it starts with a byte-order mark.
const bomBytes = 4

// respondStream passes back a body of unknown length.
func (p *Proxy) respondStream(ctx context.Context, w http.ResponseWriter, resp *http.Response) {
	s := &stream{r: p.red}
	defer s.wipe() // a cut answer's held bytes are never sent
	buf := make([]byte, 32<<10)
	defer clear(buf)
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
	dropHashes(w.Header(), true)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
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
	if piece := s.feed(first); len(piece) > 0 {
		pass(piece)
	}
	for err == nil {
		var n int
		n, err = resp.Body.Read(buf)
		read += n
		if read > MaxResponseBody {
			p.log.Warn("proxy: a streamed answer passed the size limit and was cut off")
			panic(http.ErrAbortHandler)
		}
		if n > 0 {
			if piece := s.feed(buf[:n]); len(piece) > 0 {
				pass(piece)
			}
		}
	}
	if err != io.EOF {
		panic(http.ErrAbortHandler)
	}
	if piece := s.end(); len(piece) > 0 {
		pass(piece)
	}
}

// rewriteLocation resolves loc against the request's URL on the bound
// host and, if it names the same host, gives its path and query, to go
// after base_url. "The same host" is https, the same name compared
// without case and without a trailing dot, and the same port, an absent
// port meaning 443 (§4.9); anything else, user info included, is another
// host (false). The fragment is dropped.
func (p *Proxy) rewriteLocation(loc, target string) (string, bool) {
	base, err := url.Parse("https://" + p.hostHdr + target)
	if err != nil {
		return "", false
	}
	u, err := base.Parse(loc)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), p.hostName) || port != p.hostPort {
		return "", false
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.ForceQuery || u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return path, true
}
