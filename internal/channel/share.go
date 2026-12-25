package channel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// The share op's exchange (OpShare, AGENT-PLAN A5.5a), after the hellos:
//
//  1. the client sends one ShareRequest line: the folder, as the
//     administrator named it and as the client found it through a handle
//     it holds, and the mode;
//  2. the service checks it, records the share as pending (a share it
//     can't record is refused, so no access list is ever changed that
//     status and uninstall don't know of), and answers either with text
//     lines and an exit code (a refusal: the client stops), or with one
//     plan line: the two runner accounts' SIDs and the member's;
//  3. the client writes the folder's access list through the handle it
//     holds, and sends one ShareDone line saying whether it did;
//  4. the service makes the record final on a done write, keeps it
//     pending otherwise, and answers with text lines and an exit code, as
//     the other commands do (Relay).

// ShareRequest is what share sends: the folder (a drive path, its final
// path as the client's held handle reads it) and the mode. Write gives the
// runners modify; without it the share is read-only. Remove takes the
// runners' entries away (Write is then false).
type ShareRequest struct {
	Folder string `json:"folder"`
	Write  bool   `json:"write,omitempty"`
	Remove bool   `json:"remove,omitempty"`
	// ID is the folder's identity (share.FolderID) as the client's held
	// handle read it, so that a folder renamed only in case is found under
	// its record (chosen; not in the spec).
	ID string `json:"id,omitempty"`
}

// SharePlan is the service's go-ahead: the SIDs of the pairing's two runner
// accounts (slot 1, then slot 2), which get the folder's entries, and the
// member's, which gets full control of what a runner writes there.
type SharePlan struct {
	Runners []string `json:"runners"`
	Member  string   `json:"member"`
}

// ShareDone is the client's word on its write of the access list: Applied
// when every entry was written as planned (with Remove, taken away).
type ShareDone struct {
	Applied bool `json:"applied"`
}

// maxShareFolder bounds a share's folder, in bytes (as a run's cwd,
// VAULT-MESSAGING §10.11 "Program strings").
const maxShareFolder = 4096

// shareLine is one line from the service in step 2: text, an exit code,
// or the plan.
type shareLine struct {
	Text *string    `json:"text,omitempty"`
	Exit *int       `json:"exit,omitempty"`
	Plan *SharePlan `json:"plan,omitempty"`
}

// SendShare writes r as one line (the client's side).
func SendShare(w io.Writer, r ShareRequest) error {
	if r.Folder == "" || len(r.Folder) > maxShareFolder || (r.Remove && r.Write) {
		return ErrBadHello
	}
	return writeJSONLine(w, r)
}

// ReadShare reads a client's ShareRequest (the service's side). The
// folder's form is the service's to judge; this only bounds it.
func ReadShare(r io.Reader) (ShareRequest, error) {
	var req ShareRequest
	if err := readJSONLine(r, &req); err != nil {
		return ShareRequest{}, err
	}
	if req.Folder == "" || len(req.Folder) > maxShareFolder || (req.Remove && req.Write) {
		return ShareRequest{}, ErrBadHello
	}
	return req, nil
}

// WriteSharePlan sends the plan (the service's side, step 2).
func WriteSharePlan(w io.Writer, p SharePlan) error {
	return writeJSONLine(w, shareLine{Plan: &p})
}

// ReadSharePlan reads the service's answer to a ShareRequest (the
// client's side): text lines go to out until either the plan, which it
// returns, or an exit code (a refusal), which it returns with a nil plan.
// It reads a byte at a time, so nothing after the plan is consumed.
func ReadSharePlan(r io.Reader, out io.Writer) (*SharePlan, int, error) {
	for {
		var l shareLine
		if err := readJSONLine(r, &l); err != nil {
			return nil, 1, err
		}
		set := 0
		for _, b := range []bool{l.Text != nil, l.Exit != nil, l.Plan != nil} {
			if b {
				set++
			}
		}
		switch {
		case set != 1:
			return nil, 1, ErrBadHello
		case l.Text != nil:
			if _, err := fmt.Fprintln(out, *l.Text); err != nil {
				return nil, 1, err
			}
		case l.Exit != nil:
			if *l.Exit < 0 || *l.Exit > 125 {
				return nil, 1, ErrBadHello
			}
			if *l.Exit == 0 {
				// A refusal that says success would leave the client
				// thinking the share was made.
				return nil, 1, ErrBadHello
			}
			return nil, *l.Exit, nil
		default:
			if err := checkPlan(l.Plan); err != nil {
				return nil, 1, err
			}
			return l.Plan, 0, nil
		}
	}
}

// checkPlan checks the plan's form: two runner SIDs and a member SID, each
// "S-" and digits and hyphens (the client parses them again, as SIDs).
func checkPlan(p *SharePlan) error {
	if len(p.Runners) != 2 || p.Runners[0] == p.Runners[1] {
		return ErrBadHello
	}
	for _, s := range append([]string{p.Member}, p.Runners...) {
		if !sidForm(s) {
			return ErrBadHello
		}
	}
	if p.Member == p.Runners[0] || p.Member == p.Runners[1] {
		return ErrBadHello
	}
	return nil
}

// sidForm reports whether s has a SID string's form: "S-1-", then digits
// and single hyphens, at most 200 bytes.
func sidForm(s string) bool {
	rest, ok := strings.CutPrefix(s, "S-1-")
	if !ok || len(s) > 200 || rest == "" {
		return false
	}
	prevHyphen := true
	for _, c := range rest {
		switch {
		case c >= '0' && c <= '9':
			prevHyphen = false
		case c == '-' && !prevHyphen:
			prevHyphen = true
		default:
			return false
		}
	}
	return !prevHyphen
}

// SendShareDone writes the client's word on its write (step 3).
func SendShareDone(w io.Writer, d ShareDone) error {
	return writeJSONLine(w, d)
}

// ReadShareDone reads it (the service's side).
func ReadShareDone(r io.Reader) (ShareDone, error) {
	var d ShareDone
	err := readJSONLine(r, &d)
	return d, err
}

// writeJSONLine writes v as one JSON line.
func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// readJSONLine reads one line a byte at a time (nothing after it is
// consumed) and decodes it into v, refusing unknown fields.
func readJSONLine(r io.Reader, v any) error {
	line, err := readConsoleLine(r)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return ErrBadHello
	}
	if d.More() {
		return ErrBadHello
	}
	return nil
}
