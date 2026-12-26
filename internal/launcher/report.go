package launcher

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// The report channel (§3 (f)): the launcher writes frames to the
// per-run report pipe, each a 4-byte little-endian length and that many
// bytes of JSON. For an env secret or the runner-owned key file it first
// writes an early report and waits for the value on the secret pipe;
// then, always, one final report, and it exits. The report is a claim:
// the service verifies what it can (the ids through the job,
// GetProcessIdOfThread and the image; the logon SID against the token's).

// MaxFrame is the largest frame either side accepts.
const MaxFrame = 64 << 10

// Report kinds.
const (
	KindEarly = "early"
	KindFinal = "final"
)

// Step is one step's result: OK, or the error's text (never a value).
type Step struct {
	Name  string `json:"name"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// Report is one frame.
type Report struct {
	Kind string `json:"kind"`
	// LogonSID is the run's logon SID, read from the launcher's own
	// token's groups through the handle it opened before its lock.
	LogonSID string `json:"logon_sid,omitempty"`
	// Steps are the steps so far, in order; the last failed one, if any,
	// is why the launcher stopped.
	Steps []Step `json:"steps"`

	// The rest is set as the steps run, and a frame carries what is set
	// when it is sent. The early report (sent before the secret is read)
	// carries the working folder's fields, its entry and the read-only
	// check, which the service decides on before it writes the secret;
	// the program's handles and the image are in the final report only.

	// CwdFinal is the working folder's final path, from the held handle.
	CwdFinal string `json:"cwd_final,omitempty"`
	// CwdListable says whether the program's token is granted
	// FILE_LIST_DIRECTORY on the folder (so the held handle holds it).
	CwdListable bool `json:"cwd_listable,omitempty"`
	// CwdID is the held folder's identity, "<volume serial number>:<file
	// id>" in hex (the 128-bit id where the volume gives one), for the
	// service's check before the resume.
	CwdID string `json:"cwd_id,omitempty"`
	// CwdHandle is the value of the held folder's handle in the program
	// (its duplicate), which the service duplicates for its checks.
	CwdHandle uint64 `json:"cwd_handle,omitempty"`
	// CwdEntryHandle, CwdEntryID and CwdEntryKind are the entry of the
	// folder the launcher holds and gave the program (its handle's value
	// there, its id, and EntryFolder, EntryFile or, in a folder holding
	// only reparse points, EntryLink, which `status` does not show);
	// CwdEntryNone, instead, says why none is held (the hold of an entry,
	// AGENT-SEPARATE-ACCOUNT 0.1.7 and 0.1.8 §3 (c)).
	CwdEntryHandle uint64 `json:"cwd_entry_handle,omitempty"`
	CwdEntryID     string `json:"cwd_entry_id,omitempty"`
	CwdEntryKind   string `json:"cwd_entry_kind,omitempty"`
	CwdEntryNone   string `json:"cwd_entry_none,omitempty"`
	// CwdListEnded says the launcher read the folder's listing to its
	// end; with none held, "empty" is given only for such a listing.
	CwdListEnded bool `json:"cwd_list_ended,omitempty"`
	// ReadOnlyChecked says the read-only check ran (the run asked for
	// it); WriteGranted is its result: the program's token is granted
	// one of ReadOnlyWriteRights on the folder itself.
	ReadOnlyChecked bool `json:"readonly_checked,omitempty"`
	WriteGranted    bool `json:"write_granted,omitempty"`
	// ImageVolume and ImageIndex are the program image's volume serial
	// number and file index, read by the launcher before the start (a
	// pre-check; the service's own read decides).
	ImageVolume uint32 `json:"image_volume,omitempty"`
	ImageIndex  uint64 `json:"image_index,omitempty"`
	// PID and TID are the program's process and first-thread ids.
	PID uint32 `json:"pid,omitempty"`
	TID uint32 `json:"tid,omitempty"`
	// TokenListSet says the program's primary token's list differed from
	// ProgramTokenList on read-back and was set (and read back again).
	TokenListSet bool `json:"token_list_set,omitempty"`
}

// Failed is the first failed step, or "" when every step succeeded. A
// report with no steps fails closed, as the report's own step.
func (r *Report) Failed() string {
	if len(r.Steps) == 0 {
		return StepReport
	}
	for _, s := range r.Steps {
		if !knownSteps[s.Name] {
			return StepReport // fails closed, never "" for success
		}
		if !s.OK {
			return s.Name
		}
	}
	return ""
}

// WriteFrame writes r as one frame.
func WriteFrame(w io.Writer, r *Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(b) > MaxFrame {
		return fmt.Errorf("report of %d bytes is over %d", len(b), MaxFrame)
	}
	f := make([]byte, 4+len(b))
	binary.LittleEndian.PutUint32(f, uint32(len(b)))
	copy(f[4:], b)
	_, err = w.Write(f)
	return err
}

// ReadFrame reads one frame and decodes it strictly: unknown fields, a
// kind other than early or final, an empty or oversized frame and
// trailing data are refused, and so is any frame that is not exactly
// what WriteFrame writes for the report it holds (a duplicate key, a key
// in another case, other spacing or order).
func ReadFrame(r io.Reader) (*Report, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(n[:])
	if size == 0 || size > MaxFrame {
		return nil, fmt.Errorf("report frame of %d bytes", size)
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("report frame: %w", err)
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var rep Report
	if err := d.Decode(&rep); err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("report: data after the report")
	}
	if canon, err := json.Marshal(&rep); err != nil || !bytes.Equal(canon, b) {
		return nil, errors.New("report: not in its one written form")
	}
	if rep.Kind != KindEarly && rep.Kind != KindFinal {
		return nil, fmt.Errorf("report: kind %q", rep.Kind)
	}
	for _, st := range rep.Steps {
		if !knownSteps[st.Name] {
			return nil, fmt.Errorf("report: step %q is not a launcher step", st.Name)
		}
	}
	if rep.LogonSID != "" && !ValidLogonSID(rep.LogonSID) {
		return nil, errors.New("report: the logon SID is not S-1-5-5-x-y")
	}
	return &rep, nil
}
