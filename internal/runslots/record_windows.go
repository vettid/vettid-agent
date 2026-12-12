// Package runslots is the run slots of the separate-account mode on
// Windows (AGENT-SEPARATE-ACCOUNT §2, §3 (e), AGENT-PLAN A3.10c): two
// slots per pairing, each with its runner account and its folders; a
// slot is used again only once its last run's end is confirmed and its
// folders removed. It keeps the durable record of §2 step 6 for each
// slot, and at the service's start ends a launcher a crash left
// recorded, then runs the start pass, before any slot is used.
package runslots

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"github.com/vettid/vettid-agent/internal/runfolders"
)

// record is a slot's durable record: "launcher being created", then the
// launcher's process id and creation time once the create has returned.
// Its form is chosen here (the spec names its content, not its form).
type record struct {
	Creating bool   `json:"creating"`
	PID      uint32 `json:"pid,omitempty"`
	// Created is the launcher's creation time, a FILETIME as one number
	// (100 ns since 1601).
	Created uint64 `json:"created,omitempty"`
}

// Records keeps the slots' durable records, one file per slot in a
// folder of the service's own state (runfolders.Store: owned by the
// service, a protected list of SYSTEM, Administrators and the service,
// every file opened relative to it, never following a link). It
// implements runstart.Recorder.
type Records struct {
	store *runfolders.Store
}

// ErrBadSlot: a slot number other than 1 to Count.
var ErrBadSlot = errors.New("runslots: no such slot")

// NewRecords opens the records' folder at dir, a clean absolute path on
// a drive, making it if it is missing, owned by the service SID service
// with its protected list; a folder there that is not so is refused.
func NewRecords(dir, service string) (*Records, error) {
	st, err := runfolders.OpenStore(dir, service)
	if err != nil {
		return nil, fmt.Errorf("runslots: the records' folder: %w", err)
	}
	return &Records{store: st}, nil
}

// Close releases the records' folder.
func (r *Records) Close() error { return r.store.Close() }

func name(slot int) (string, error) {
	if slot < 1 || slot > Count {
		return "", ErrBadSlot
	}
	return fmt.Sprintf("slot%d.record", slot), nil
}

// Creating records "launcher being created, slot N", durably, before the
// launcher's create.
func (r *Records) Creating(slot int) error {
	return r.write(slot, record{Creating: true})
}

// Created adds the launcher's process id and creation time, durably,
// right after the create returns.
func (r *Records) Created(slot int, pid uint32, created windows.Filetime) error {
	if pid == 0 || filetime(created) == 0 {
		return fmt.Errorf("runslots: slot %d's launcher: an incomplete identity", slot)
	}
	return r.write(slot, record{Creating: true, PID: pid, Created: filetime(created)})
}

// Clear removes the slot's record, confirmed gone. A record already gone
// is cleared.
func (r *Records) Clear(slot int) error {
	n, err := name(slot)
	if err != nil {
		return err
	}
	if err := r.store.Remove(n); err != nil {
		return fmt.Errorf("runslots: clearing slot %d's record: %w", slot, err)
	}
	return nil
}

// Has says whether the slot has a record: a create in progress, or one a
// crash left. An error (the record's file cannot be read: a link, a
// folder, the store unreachable) is not "no record": the caller keeps the
// slot out of use.
func (r *Records) Has(slot int) (bool, error) {
	n, err := name(slot)
	if err != nil {
		return false, err
	}
	_, err = r.store.Read(n)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return true, fmt.Errorf("runslots: reading slot %d's record: %w", slot, err)
	}
	return true, nil
}

// Marked says whether the slot carries a key mark (slotN.keymark): its
// key/ was found a link or replaced, and only Repaired clears it.
func (r *Records) Marked(slot int) (bool, error) {
	if slot < 1 || slot > Count {
		return false, ErrBadSlot
	}
	_, err := r.store.Read(keyMarkName(slot))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return true, fmt.Errorf("runslots: reading slot %d's key mark: %w", slot, err)
	}
	return true, nil
}

// read is the slot's record, or nil if there is none. A record that
// cannot be read, or that is not byte for byte one of the two forms
// write makes (creating alone, or creating with both a process id and a
// creation time), is an error, and so is a store that cannot be reached: the slot stays out of
// use.
func (r *Records) read(slot int) (*record, error) {
	n, err := name(slot)
	if err != nil {
		return nil, err
	}
	b, err := r.store.Read(n)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the record: %w", err)
	}
	var rec record
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&rec); err != nil {
		return nil, fmt.Errorf("the record cannot be read as one: %w", err)
	}
	if !rec.Creating || (rec.PID == 0) != (rec.Created == 0) {
		return nil, errors.New("the record is not one of the forms written (its launcher's identity is incomplete)")
	}
	// Only the bytes write makes are a record: no other spelling, order,
	// spacing, null or zero value, repeated name or anything after it.
	if want, err := json.Marshal(rec); err != nil || !bytes.Equal(b, want) {
		return nil, errors.New("the record is not in the form written")
	}
	return &rec, nil
}

// write replaces the slot's record durably (runfolders.Store.Write: a
// new file written and flushed, then renamed over the record and
// flushed).
func (r *Records) write(slot int, rec record) error {
	n, err := name(slot)
	if err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := r.store.Write(n, b); err != nil {
		return fmt.Errorf("runslots: writing slot %d's record: %w", slot, err)
	}
	return nil
}

func filetime(t windows.Filetime) uint64 {
	return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime)
}
