package filexfer

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// The file operation's wire form (channel.OpFile), after the channel's
// hello: the client sends one request line; for an upload, exactly the
// request's length of bytes follows it. The service answers one line:
// for an upload {"ref"} once the bytes are kept, for a download
// {"length","sha256"} followed by the bytes; or {"error"} with a code.

// maxLine bounds a request or answer line.
const maxLine = 4 << 10

// Request is the client's line.
type Request struct {
	Kind string `json:"kind"`
	// Dir is "up" (to the service) or "down" (from it).
	Dir string `json:"dir"`
	// Length and SHA256 describe an upload; Ref names a download.
	Length int64  `json:"length,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Ref    string `json:"ref,omitempty"`
}

// Answer is the service's line.
type Answer struct {
	Ref    string `json:"ref,omitempty"`
	Length int64  `json:"length,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Error  string `json:"error,omitempty"`
}

// ErrBadRequest: a request line not in the form.
var ErrBadRequest = errors.New("bad_request")

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		b, err := r.ReadSlice('\n')
		line = append(line, b...)
		if len(line) > maxLine {
			return nil, ErrBadRequest
		}
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

func strictJSON(line []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return ErrBadRequest
	}
	if d.More() {
		return ErrBadRequest
	}
	return nil
}

func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// conn is the channel as the service holds it.
type conn interface {
	io.ReadWriter
	SetReadDeadline(time.Time) error
}

// bufConn reads through r, a buffer over c, and bounds reads with c's
// deadline.
type bufConn struct {
	r *bufio.Reader
	c conn
}

func (b bufConn) Read(p []byte) (int, error)        { return b.r.Read(p) }
func (b bufConn) SetReadDeadline(t time.Time) error { return b.c.SetReadDeadline(t) }

// writeDeadliner is c's write deadline, if it can set one.
func writeDeadliner(c any) interface{ SetWriteDeadline(time.Time) error } {
	wd, _ := c.(interface{ SetWriteDeadline(time.Time) error })
	return wd
}

// answer writes an answer line to c within Stall, when c can bound its
// writes: no write to the channel waits for ever on a stub that stopped
// reading.
func (s *Store) answer(c conn, a Answer) error {
	if wd := writeDeadliner(c); wd != nil {
		_ = wd.SetWriteDeadline(s.now().Add(Stall))
	}
	return writeLine(c, a)
}

// Serve answers one file request from user on c: an upload is kept and
// its reference answered; a download is sent and deleted. The request
// line must come within Stall. It serves the store's current generation.
func (s *Store) Serve(c conn, user string) error { return s.ServeFor(c, user, s.Gen()) }

// ServeFor is Serve for a channel admitted in generation gen (Gen, read
// at its admission): if the pairing went since (Clear), its request is
// refused, cleared, and it touches no file of the next pairing's.
func (s *Store) ServeFor(c conn, user string, gen uint64) error {
	r := bufio.NewReaderSize(c, maxLine)
	_ = c.SetReadDeadline(s.now().Add(Stall))
	line, err := readLine(r)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return s.answer(c, Answer{Error: ErrBadRequest.Error()})
	}
	var req Request
	if err := strictJSON(line, &req); err != nil {
		return s.answer(c, Answer{Error: ErrBadRequest.Error()})
	}
	if req.Kind != KindBundle {
		return s.answer(c, Answer{Error: ErrUnknownKind.Error()})
	}
	switch req.Dir {
	case "up":
		sum, ok := ParseSum(req.SHA256)
		if !ok || req.Ref != "" || req.Length <= 0 {
			return s.answer(c, Answer{Error: ErrBadRequest.Error()})
		}
		ref, err := s.receive(gen, user, req.Length, sum, bufConn{r: r, c: c})
		if err != nil {
			return s.answer(c, Answer{Error: code(err)})
		}
		return s.answer(c, Answer{Ref: ref})
	case "down":
		if req.Ref == "" || req.Length != 0 || req.SHA256 != "" {
			return s.answer(c, Answer{Error: ErrBadRequest.Error()})
		}
		d, err := s.send(gen, req.Ref, user)
		if err != nil {
			return s.answer(c, Answer{Error: code(err)})
		}
		defer d.Close()
		if err := s.answer(c, Answer{Length: d.Size, SHA256: SumHex(d.Sum)}); err != nil {
			return err
		}
		// A client that stops reading ends the download within Stall.
		wd := writeDeadliner(c)
		buf := make([]byte, 64<<10)
		for left := d.Size; left > 0; {
			k, err := d.Read(buf[:min(int64(len(buf)), left)])
			if k > 0 {
				if wd != nil {
					_ = wd.SetWriteDeadline(s.now().Add(Stall))
				}
				if _, err := c.Write(buf[:k]); err != nil {
					return err
				}
				left -= int64(k)
			}
			if err != nil && left > 0 {
				return err
			}
		}
		return nil
	}
	return s.answer(c, Answer{Error: ErrBadRequest.Error()})
}

// code is err's code on the wire: one of the store's, or io_error.
func code(err error) string {
	for _, e := range []error{ErrTooLarge, ErrTooMany, ErrNoRoom, ErrMismatch, ErrUnknownRef, ErrStalled, ErrExpired, ErrUnknownKind, ErrBadRequest, ErrCleared} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "io_error"
}

// RefusedError is the service's refusal of a file request.
type RefusedError struct{ Code string }

func (e *RefusedError) Error() string { return "the connector service refused the file: " + e.Code }

// Upload sends size bytes from r, whose SHA-256 is sum, on c (the
// channel's file operation, after its hello) and returns the reference
// the service gave.
func Upload(c io.ReadWriter, size int64, sum [32]byte, r io.Reader) (string, error) {
	if err := writeLine(c, Request{Kind: KindBundle, Dir: "up", Length: size, SHA256: SumHex(sum)}); err != nil {
		return "", err
	}
	if _, err := io.CopyN(c, r, size); err != nil {
		return "", fmt.Errorf("sending the file: %w", err)
	}
	var a Answer
	if err := readAnswer(bufio.NewReaderSize(c, maxLine), &a); err != nil {
		return "", err
	}
	if a.Error != "" || a.Ref == "" {
		return "", &RefusedError{Code: a.Error}
	}
	return a.Ref, nil
}

func readAnswer(r *bufio.Reader, a *Answer) error {
	line, err := readLine(r)
	if err != nil {
		return fmt.Errorf("reading the service's answer: %w", err)
	}
	if err := strictJSON(line, a); err != nil {
		return fmt.Errorf("the service's answer is not in the form")
	}
	return nil
}

// Fetch asks for ref on c and writes its bytes to w, at most max of
// them, and checks them against the length and SHA-256 the service
// announced: the caller keeps the file only if Fetch returns no error.
func Fetch(c io.ReadWriter, ref string, max int64, w io.Writer) (int64, error) {
	if err := writeLine(c, Request{Kind: KindBundle, Dir: "down", Ref: ref}); err != nil {
		return 0, err
	}
	r := bufio.NewReaderSize(c, maxLine)
	var a Answer
	if err := readAnswer(r, &a); err != nil {
		return 0, err
	}
	if a.Error != "" {
		return 0, &RefusedError{Code: a.Error}
	}
	sum, ok := ParseSum(a.SHA256)
	if !ok || a.Length <= 0 || a.Length > max {
		return 0, errors.New("the service's answer is not in the form")
	}
	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(w, h), r, a.Length)
	if err != nil {
		return n, fmt.Errorf("receiving the file: %w", err)
	}
	var got [32]byte
	copy(got[:], h.Sum(nil))
	if got != sum {
		return n, ErrMismatch
	}
	return n, nil
}
