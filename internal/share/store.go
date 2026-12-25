// Package share keeps a pairing's record of its shared folders
// (AGENT-PLAN A5.5a): the folders an administrator gave the pairing's
// runner accounts access to with `vettid-agent share`, and whether that
// access may include write. The service keeps the record in its state
// folder; status lists it, a run's cwd is judged against it, and uninstall
// takes the entries it names away.
//
// The record is written before the access list is, and made final only
// once the elevated client says the list was written: a share whose write
// was cut short stays pending, so it is never missing from what status and
// uninstall see, and never used for a run's cwd.
package share

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// The states of a share's record.
const (
	// Pending: written before the client's change of the access list (a
	// new share, or a change of mode), not yet confirmed. Write is then
	// the old mode or the new one, whichever grants more.
	Pending = "pending"
	// Final: the access list was written as recorded.
	Final = "final"
	// Removing: share --remove began, and the entries may still be there.
	Removing = "removing"
)

// Record is one shared folder.
type Record struct {
	// Folder is the folder's final path, as the elevated client's held
	// handle read it.
	Folder string `json:"folder"`
	// Write: the runners' entries may grant write (modify). False only
	// when every entry written for this folder was read-only.
	Write bool `json:"write"`
	// State is Pending, Final or Removing.
	State string `json:"state"`
}

// Usable reports whether a run may start in the folder: its share is
// final. A pending share or one being removed is not used (chosen; not in
// the spec: what its access list holds is not known).
func (r Record) Usable() bool { return r.State == Final }

// MaxShares bounds a pairing's shares (chosen; not in the spec: a
// binding lists at most 16 folders, VAULT-MESSAGING §10.11). A removal of
// a folder with no record may make one more, so that one can always be
// recorded while its entries are taken off; a record holds at most
// MaxShares+1.
const MaxShares = 64

// FileName is the record's file in the state folder.
const FileName = "shares.json"

// MaxFile bounds the file read.
const MaxFile = 1 << 20

// file is the record's form on disk.
type file struct {
	Shares []Record `json:"shares"`
}

// Errors.
var (
	// ErrTooMany: MaxShares are recorded already.
	ErrTooMany = fmt.Errorf("this pairing has %d shared folders already, the most it may have", MaxShares)
	// ErrBadRecord: the file is not of its form.
	ErrBadRecord = errors.New("the record of shared folders is not of its form")
)

// recordMu is held around every read of the record in this process, and
// around Begin's and Finish's read and write together: on Windows a read
// that has the file open makes save's rename over it fail, which would
// leave a share unfinished (status reading the record while a share is
// recorded, say), and two changes must not interleave.
var recordMu sync.Mutex

// Load reads the record in the state folder dir: none when there is no
// file.
func Load(dir string) ([]Record, error) {
	recordMu.Lock()
	defer recordMu.Unlock()
	return load(dir)
}

func load(dir string) ([]Record, error) {
	f, err := os.Open(filepath.Join(dir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse reads the record's file b (Load's check of its form).
func Parse(b []byte) ([]Record, error) {
	if len(b) > MaxFile {
		return nil, ErrBadRecord
	}
	// Every field is required: "shares" an array (empty once the last
	// share is removed), and each record's "write" a boolean, so a record
	// missing one is never read as read-only.
	var v struct {
		Shares *[]struct {
			Folder string `json:"folder"`
			Write  *bool  `json:"write"`
			State  string `json:"state"`
		} `json:"shares"`
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Shares == nil {
		return nil, ErrBadRecord
	}
	if len(*v.Shares) > MaxShares+1 {
		return nil, ErrBadRecord
	}
	rs := []Record{}
	for _, r := range *v.Shares {
		if r.Folder == "" || r.Write == nil || (r.State != Pending && r.State != Final && r.State != Removing) {
			return nil, ErrBadRecord
		}
		for _, o := range rs {
			if SameFolder(o.Folder, r.Folder) {
				return nil, ErrBadRecord
			}
		}
		rs = append(rs, Record{Folder: r.Folder, Write: *r.Write, State: r.State})
	}
	return rs, nil
}

// save writes rs to the state folder dir: a temporary file, flushed, then
// renamed over the record.
func save(dir string, rs []Record) error {
	if rs == nil {
		rs = []Record{} // an array, never null
	}
	b, err := json.Marshal(file{Shares: rs})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, FileName+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(name)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, filepath.Join(dir, FileName)); err != nil {
		return err
	}
	ok = true
	return nil
}

// Find returns the index of folder's record in rs, or -1 (SameFolder:
// case kept, the drive letter aside).
func Find(rs []Record, folder string) int {
	return slices.IndexFunc(rs, func(r Record) bool { return SameFolder(r.Folder, folder) })
}

// Begin records a share's change before the client writes the access
// list, and returns the record as it was (State "" when there was none).
// A share (remove false) is recorded Pending, its Write the new mode or
// the old one, whichever grants more; a removal is recorded Removing, its
// Write kept (a removal of a folder with no record is recorded too, with
// Write true: what its list holds is not known).
func Begin(dir, folder string, write, remove bool) (Record, error) {
	recordMu.Lock()
	defer recordMu.Unlock()
	rs, err := load(dir)
	if err != nil {
		return Record{}, err
	}
	i := Find(rs, folder)
	var prior Record
	if i >= 0 {
		prior = rs[i]
	}
	// Nesting is refused for a share, and for a removal of a folder with
	// no record of its own: taking entries off a folder inside a shared
	// one, or holding one, would say "no longer shared" of a folder that
	// still inherits them, or strip another share's entries under its
	// record.
	if !remove || i < 0 {
		for _, r := range rs {
			switch {
			case under(folder, r.Folder):
				return Record{}, &NestedError{Folder: folder, Other: r.Folder, Inside: true}
			case under(r.Folder, folder):
				return Record{}, &NestedError{Folder: folder, Other: r.Folder}
			}
		}
	}
	next := Record{Folder: folder}
	switch {
	case remove && i >= 0:
		next.Write, next.State = prior.Write, Removing
	case remove:
		next.Write, next.State = true, Removing
	default:
		next.Write, next.State = write || (i >= 0 && prior.Write), Pending
	}
	if i >= 0 {
		rs[i] = next
	} else {
		if limit := MaxShares + boolInt(remove); len(rs) >= limit {
			return Record{}, ErrTooMany
		}
		rs = append(rs, next)
	}
	return prior, save(dir, rs)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// NestedError: a share inside another shared folder, or holding one, is
// refused (chosen; not in the spec): a read-only share or a removal of
// the outer folder walks into the inner one and takes its entries away,
// while its record would still say they are there.
type NestedError struct {
	Folder, Other string
	Inside        bool // Folder is inside Other; else it holds Other
}

func (e *NestedError) Error() string {
	if e.Inside {
		return fmt.Sprintf("it is inside %s, which is shared already; change or remove that share instead", e.Other)
	}
	return fmt.Sprintf("it holds %s, which is shared already; remove that share first", e.Other)
}

// Finish makes the record final once the client confirmed its write: a
// share becomes Final with the mode asked for; a removal's record is
// deleted. A record that is not the one Begin made (gone, or of another
// state) is an error, and nothing is changed.
func Finish(dir, folder string, write, remove bool) error {
	recordMu.Lock()
	defer recordMu.Unlock()
	rs, err := load(dir)
	if err != nil {
		return err
	}
	i := Find(rs, folder)
	want := Pending
	if remove {
		want = Removing
	}
	if i < 0 || rs[i].State != want {
		return errors.New("the share's record changed while its access list was written")
	}
	if remove {
		rs = slices.Delete(rs, i, i+1)
	} else {
		rs[i] = Record{Folder: rs[i].Folder, Write: write, State: Final}
	}
	return save(dir, rs)
}
