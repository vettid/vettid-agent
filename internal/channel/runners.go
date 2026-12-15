package channel

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// The runners op's request (OpRunners): the runner passwords, slot 1
// then slot 2, as one line of the form
//
//	{"runners":["<base64>","<base64>"]}
//
// or, from an upgrade that has restored the run accounts' scheduled-task
// entries, {"runners":[...],"tasks_restored":true} (TasksRestored),
// built and read by hand in buffers the caller can clear, on success and
// on error, so no encoder, decoder or grown buffer keeps a copy of a
// password. Its own type keeps Request comparable.

// RunnersRequest is the runners op's request.
type RunnersRequest struct {
	Runners [][]byte
	// TasksRestored asks the service to end a hold on runs kept because a
	// run account was not denied scheduled tasks, once its own check of
	// the entries passes (AGENT-SEPARATE-ACCOUNT §3).
	TasksRestored bool
}

const (
	runnersPrefix         = `{"runners":[`
	runnersSuffix         = `]}`
	runnersRestoredSuffix = `],"tasks_restored":true}`
	// maxRunnersLine bounds the request's line, and maxRunners the
	// passwords it may carry.
	maxRunnersLine = 4096
	maxRunners     = 4
)

// ErrBadRunners: the runners op's request is not of its form.
var ErrBadRunners = errors.New("the runner passwords' request is not of its form")

// SendRunners writes r as one line, built in a buffer of its own that is
// cleared after the write.
func SendRunners(w io.Writer, r RunnersRequest) error {
	if len(r.Runners) > maxRunners {
		return ErrBadRunners
	}
	suffix := runnersSuffix
	if r.TasksRestored {
		suffix = runnersRestoredSuffix
	}
	n := len(runnersPrefix) + len(suffix) + 1
	for i, pw := range r.Runners {
		n += base64.StdEncoding.EncodedLen(len(pw)) + 2
		if i > 0 {
			n++
		}
	}
	if n > maxRunnersLine {
		return ErrBadRunners
	}
	line := make([]byte, 0, n)
	defer func() { clear(line[:cap(line)]) }()
	line = append(line, runnersPrefix...)
	for i, pw := range r.Runners {
		if i > 0 {
			line = append(line, ',')
		}
		line = append(line, '"')
		start := len(line)
		line = line[:start+base64.StdEncoding.EncodedLen(len(pw))]
		base64.StdEncoding.Encode(line[start:], pw)
		line = append(line, '"')
	}
	line = append(line, suffix...)
	line = append(line, 10)
	_, err := w.Write(line)
	return err
}

// ReadRunners reads a client's RunnersRequest (the service's side) into
// a fixed buffer, read a byte at a time so nothing after the line is
// consumed, and cleared before it returns. The caller clears the
// passwords; on an error none is returned.
func ReadRunners(r io.Reader) (RunnersRequest, error) {
	buf := make([]byte, maxRunnersLine)
	defer clear(buf)
	n := 0
	for {
		if n == len(buf) {
			return RunnersRequest{}, ErrBadRunners
		}
		if _, err := io.ReadFull(r, buf[n:n+1]); err != nil {
			return RunnersRequest{}, fmt.Errorf("%w: %w", ErrBadRunners, err)
		}
		if buf[n] == 10 {
			break
		}
		n++
	}
	line := buf[:n]
	rest, ok := bytes.CutPrefix(line, []byte(runnersPrefix))
	if !ok {
		return RunnersRequest{}, ErrBadRunners
	}
	var req RunnersRequest
	if r, ok := bytes.CutSuffix(rest, []byte(runnersRestoredSuffix)); ok {
		rest, req.TasksRestored = r, true
	} else if rest, ok = bytes.CutSuffix(rest, []byte(runnersSuffix)); !ok {
		return RunnersRequest{}, ErrBadRunners
	}
	fail := func() (RunnersRequest, error) {
		for _, pw := range req.Runners {
			clear(pw)
		}
		return RunnersRequest{}, ErrBadRunners
	}
	for len(rest) > 0 {
		if len(req.Runners) > 0 {
			if rest[0] != ',' {
				return fail()
			}
			rest = rest[1:]
		}
		if len(rest) < 2 || rest[0] != '"' {
			return fail()
		}
		end := bytes.IndexByte(rest[1:], '"')
		if end < 0 || len(req.Runners) == maxRunners {
			return fail()
		}
		enc := rest[1 : 1+end]
		pw := make([]byte, base64.StdEncoding.DecodedLen(len(enc)))
		m, err := base64.StdEncoding.Decode(pw, enc)
		if err != nil {
			clear(pw)
			return fail()
		}
		clear(pw[m:])
		req.Runners = append(req.Runners, pw[:m])
		rest = rest[2+end:]
	}
	return req, nil
}
