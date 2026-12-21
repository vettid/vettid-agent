package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// Refusals once a request has been checked (502 unless said): a fixed
// code in a JSON body (§4.9 names redirect_refused and encoded_response;
// the others are chosen; not in the spec).
var (
	refuseUnreachable = &refusal{status: http.StatusBadGateway, code: "host_unreachable"}
	refuseCertificate = &refusal{status: http.StatusBadGateway, code: "certificate_invalid"}
	refuseUnreadable  = &refusal{status: http.StatusBadGateway, code: "response_unreadable"}
	refuseUpgrade     = &refusal{status: http.StatusBadGateway, code: "upgrade_refused"}
	refuseRedirect    = &refusal{status: http.StatusBadGateway, code: "redirect_refused"}
	refuseEncoded     = &refusal{status: http.StatusBadGateway, code: "encoded_response"}
	refuseRespTooBig  = &refusal{status: http.StatusBadGateway, code: "response_too_large"}
	refuseTimeout     = &refusal{status: http.StatusGatewayTimeout, code: "host_timeout"}
)

// requestTimeout is RequestTimeout (a test shortens it).
var requestTimeout = RequestTimeout

// maxInterim bounds the 1xx answers skipped before the final one
// (chosen; not in the spec).
const maxInterim = 8

// droppedRequest are the request headers never passed on (§4.9
// "Forwarding"): hop-by-hop fields, those the proxy sets itself (Host,
// the framing, Accept-Encoding, Connection), Expect (net/http answers it
// to the agent), and Origin (refused before here). Any Proxy-* field,
// any field Connection names, and the item's own header in any case are
// dropped too.
var droppedRequest = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true, "Transfer-Encoding": true,
	"Upgrade": true, "Host": true, "Content-Length": true, "Accept-Encoding": true, "Expect": true,
	"Origin": true,
}

// droppedResponse are the response headers never passed back:
// hop-by-hop fields, the framing (recomputed), Content-Encoding (only
// identity gets here) and Location (rewritten). Any Proxy-* field and
// any field Connection names are dropped too.
var droppedResponse = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true, "Transfer-Encoding": true,
	"Upgrade": true, "Content-Length": true, "Content-Encoding": true, "Location": true,
}

// forward sends r on to the bound host and passes the answer back,
// redacted, within RequestTimeout.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	// The target past "/<token>", as the agent wrote it: "/" + path and
	// query.
	target := r.RequestURI[len(p.path)-1:]
	resp, conn, f := p.exchange(ctx, r, target)
	if f != nil {
		if ctx.Err() == context.DeadlineExceeded {
			f = refuseTimeout
		}
		p.log.Info("proxy: request not answered", "method", r.Method, "code", f.code)
		p.refuse(w, f)
		return
	}
	defer conn.Close()
	defer resp.Body.Close()
	p.respond(w, r, resp, target)
}

// exchange dials the bound host (directly: no proxy variables), checks
// its certificate for that host with TLS 1.2 or later, sends the request
// and reads the final answer's head. The connection is closed when ctx
// ends.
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
	br := bufio.NewReader(tc)
	for range maxInterim {
		resp, err := http.ReadResponse(br, &http.Request{Method: r.Method})
		switch {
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
		return resp, tc, nil
	}
	_ = tc.Close()
	return nil, nil, refuseUnreadable
}

// send writes the request: its head, framed afresh, and its body.
func (p *Proxy) send(w io.Writer, r *http.Request, target string) *refusal {
	head := p.head(r, target)
	_, err := w.Write(head)
	clear(head)
	if err != nil {
		return refuseUnreachable
	}
	body := http.MaxBytesReader(nil, r.Body, MaxRequestBody)
	switch {
	case r.ContentLength > 0:
		_, err = io.CopyN(w, body, r.ContentLength)
	case r.ContentLength < 0:
		cw := httputil.NewChunkedWriter(w)
		if _, err = io.Copy(cw, body); err == nil {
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
		if droppedRequest[name] || strings.HasPrefix(name, "Proxy-") || headerHasToken(r.Header, "Connection", name) ||
			foldEqual(name, p.header) {
			continue
		}
		pass[name] = vals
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
// redirects", "Echoes"): refused as encoded_response if its
// Content-Encoding is anything but identity; refused as redirect_refused
// if it has a Location for another host or scheme (or more than one),
// else that Location is rewritten to base_url; hop-by-hop headers
// dropped, and every header and the body redacted. A header whose name
// would be redacted is dropped. A body of known length is read whole
// (at most MaxResponseBody), redacted and sent with its new
// Content-Length; one of unknown length (chunked, or ended by the
// connection: a stream) is redacted through a sliding window and sent
// chunked, piece by piece, and cut off if it passes MaxResponseBody.
func (p *Proxy) respond(w http.ResponseWriter, r *http.Request, resp *http.Response, target string) {
	for _, v := range resp.Header.Values("Content-Encoding") {
		for _, item := range strings.Split(v, ",") {
			if e := strings.TrimSpace(item); e != "" && !strings.EqualFold(e, "identity") {
				p.refuse(w, refuseEncoded)
				return
			}
		}
	}
	var location string
	switch locs := resp.Header.Values("Location"); {
	case len(locs) > 1:
		p.refuse(w, refuseRedirect)
		return
	case len(locs) == 1:
		var ok bool
		if location, ok = p.rewriteLocation(locs[0], target); !ok {
			p.refuse(w, refuseRedirect)
			return
		}
	}
	if resp.ContentLength > MaxResponseBody {
		p.refuse(w, refuseRespTooBig)
		return
	}
	out := w.Header()
	for name, vals := range resp.Header {
		if droppedResponse[name] || strings.HasPrefix(name, "Proxy-") || headerHasToken(resp.Header, "Connection", name) ||
			string(p.red.all([]byte(name))) != name {
			continue
		}
		for _, v := range vals {
			out.Add(name, string(p.red.all([]byte(v))))
		}
	}
	if location != "" {
		out.Set("Location", string(p.red.all([]byte(location))))
	}
	if r.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		w.WriteHeader(resp.StatusCode)
		return
	}
	if resp.ContentLength >= 0 {
		data, err := io.ReadAll(io.LimitReader(resp.Body, resp.ContentLength))
		if err != nil || int64(len(data)) != resp.ContentLength {
			for k := range out {
				delete(out, k)
			}
			p.refuse(w, refuseUnreadable)
			return
		}
		data = p.red.all(data)
		out.Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(data)
		return
	}
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	s := &stream{r: p.red}
	buf := make([]byte, 32<<10)
	total := 0
	for {
		n, err := resp.Body.Read(buf)
		total += n
		if total > MaxResponseBody {
			// The head is gone: the only way to say it is to cut the
			// connection, so the agent sees an incomplete answer.
			p.log.Warn("proxy: a streamed answer passed the size limit and was cut off")
			panic(http.ErrAbortHandler)
		}
		if n > 0 {
			if piece := s.feed(buf[:n]); len(piece) > 0 {
				_, _ = w.Write(piece)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
		switch {
		case err == io.EOF:
			_, _ = w.Write(s.end())
			return
		case err != nil:
			panic(http.ErrAbortHandler)
		}
	}
}

// rewriteLocation resolves loc against the request's URL on the bound
// host and, if it names the same host, gives it on base_url. "The same
// host" is https, the same name compared without case and without a
// trailing dot, and the same port, an absent port meaning 443 (§4.9);
// anything else, user info included, is another host (false).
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
	s := strings.TrimSuffix(p.base, "/") + path
	if u.ForceQuery || u.RawQuery != "" {
		s += "?" + u.RawQuery
	}
	if u.Fragment != "" {
		s += "#" + u.EscapedFragment()
	}
	return s, true
}
