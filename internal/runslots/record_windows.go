// Package runslots is the run slots of the separate-account mode on
// Windows (AGENT-SEPARATE-ACCOUNT §2, §3 (e), AGENT-PLAN A3.10c): two
// slots per pairing, each with its runner account and its folders; a
// slot is used again only once its last run's end is confirmed and its
// folders removed. It keeps the durable record of §2 step 6 for each
// slot, and at the service's start ends a launcher a crash left
// recorded, then runs the start pass, before any slot is used.
package runslots

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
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
// folder of the service's state, and implements runstart.Recorder.
type Records struct {
	dir string
}

// ErrBadSlot: a slot number other than 1 to Count.
var ErrBadSlot = errors.New("runslots: no such slot")

// NewRecords keeps the records in dir, which must be a folder of the
// service's own state (only the service and administrators can write
// there).
func NewRecords(dir string) (*Records, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("runslots: the records' folder: %w", err)
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("runslots: the records' folder is not a folder")
	}
	return &Records{dir: dir}, nil
}

func (r *Records) path(slot int) (string, error) {
	if slot < 1 || slot > Count {
		return "", ErrBadSlot
	}
	return filepath.Join(r.dir, fmt.Sprintf("slot%d.record", slot)), nil
}

// Creating records "launcher being created, slot N", durably, before the
// launcher's create.
func (r *Records) Creating(slot int) error {
	return r.write(slot, record{Creating: true})
}

// Created adds the launcher's process id and creation time, durably,
// right after the create returns.
func (r *Records) Created(slot int, pid uint32, created windows.Filetime) error {
	return r.write(slot, record{Creating: true, PID: pid, Created: filetime(created)})
}

// Clear removes the slot's record. A record already gone is cleared.
func (r *Records) Clear(slot int) error {
	p, err := r.path(slot)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("runslots: clearing slot %d's record: %w", slot, err)
	}
	return nil
}

// read is the slot's record, or nil if there is none. A record that
// cannot be read or parsed is an error: the slot stays out of use.
func (r *Records) read(slot int) (*record, error) {
	p, err := r.path(slot)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the record: %w", err)
	}
	var rec record
	if err := json.Unmarshal(b, &rec); err != nil || !rec.Creating {
		return nil, fmt.Errorf("the record cannot be read as one (%v)", err)
	}
	return &rec, nil
}

// write replaces the slot's record durably: a new file written and
// flushed, then moved over the record with write-through.
func (r *Records) write(slot int, rec record) error {
	p, err := r.path(slot)
	if err != nil {
		return err
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp := p + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("runslots: writing slot %d's record: %w", slot, err)
	}
	_, werr := f.Write(b)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("runslots: writing slot %d's record: %w", slot, err)
	}
	from, _ := windows.UTF16PtrFromString(tmp)
	to, _ := windows.UTF16PtrFromString(p)
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("runslots: writing slot %d's record: %w", slot, err)
	}
	return nil
}

func filetime(t windows.Filetime) uint64 {
	return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime)
}
