//go:build linux

package checker

// The record of the policy-check pass and the pending markers
// (AGENT-LINUX-RUNTIME §11.4, "What an old clear stands for"; AGENT-LINUX-
// CHECKER §2): /var/lib/vettid-policycheck/last-pass holds the boot id and
// the pass's start and end in CLOCK_BOOTTIME, and pending-<n> says that
// pairing n's result is not recorded yet. Both are root's, mode 0600, and
// written through a temporary file, fsync, rename and a sync of the folder,
// so a failed write or a pass that dies, then a reboot, can't let an old
// clear stand. The layout of last-pass is chosen (not in the spec); the
// helper that reads it is not built in this code.

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/vettid/vettid-agent/internal/channel"
)

// The names in the folder.
const (
	StatePath    = "/var/lib/vettid-policycheck"
	RecordName   = "last-pass"
	stateTmpName = ".tmp"
	maxRecord    = 4096
)

// StateChain is the folder as production walks it.
func StateChain() Chain {
	return Chain{Start: "/", Rel: []string{"var", "lib", "vettid-policycheck"}}
}

// PassRecord is last-pass: End is -1 until the pass ends.
type PassRecord struct {
	BootID string `json:"boot_id"`
	Start  int64  `json:"start"`
	End    int64  `json:"end"`
}

// NoEnd is the End of a pass that has not ended.
const NoEnd = -1

// Ended says the pass wrote its end.
func (r PassRecord) Ended() bool { return r.End >= 0 }

func (r PassRecord) valid() bool {
	return bootIDRE.MatchString(r.BootID) && r.Start >= 0 && (r.End == NoEnd || r.End >= r.Start)
}

// Lifts says whether a policy part written in the current boot (boot) lifts
// this record when the record has no end (§11.4): the record is from another
// boot, or both are from this boot and the part was written after the
// record's start. A record that has ended has nothing to lift.
func (r PassRecord) Lifts(p AdminPolicy, boot string) bool {
	if r.Ended() || boot == "" || p.BootID != boot {
		return false
	}
	return r.BootID != boot || p.Written > r.Start
}

// PassState is the folder. Put and Del are the writes (tests replace them to
// make a disk full or read-only); nil is the real one.
type PassState struct {
	Chain Chain
	Put   func(dirfd int, name string, data []byte) error
	Del   func(dirfd int, name string) error
}

func (s *PassState) put(dirfd int, name string, data []byte) error {
	if s.Put != nil {
		return s.Put(dirfd, name, data)
	}
	return WriteOwnedFileAt(dirfd, stateTmpName, dirfd, name, data, 0o600, -1, true)
}

func (s *PassState) del(dirfd int, name string) error {
	if s.Del != nil {
		return s.Del(dirfd, name)
	}
	if err := unix.Unlinkat(dirfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return unix.Fsync(dirfd)
}

// ErrNoRecord is a record that is not there.
var ErrNoRecord = errors.New("no record of a pass")

// ReadRecord reads last-pass: ErrNoRecord if it is not there, any other
// error for one that can't be read or is not what Write makes.
func (s *PassState) ReadRecord() (PassRecord, error) {
	dirfd, err := s.Chain.Open()
	if err != nil {
		return PassRecord{}, err
	}
	defer unix.Close(dirfd)
	b, err := ReadOwnedFileAt(dirfd, RecordName, maxRecord, s.Chain.Owner, -1, 0o600)
	if errors.Is(err, unix.ENOENT) {
		return PassRecord{}, ErrNoRecord
	}
	if err != nil {
		return PassRecord{}, err
	}
	var r PassRecord
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || !r.valid() {
		return PassRecord{}, ErrBadAdmin
	}
	if canon, _ := json.Marshal(r); !bytes.Equal(canon, b) {
		return PassRecord{}, ErrBadAdmin
	}
	return r, nil
}

// WriteRecord writes last-pass.
func (s *PassState) WriteRecord(r PassRecord) error {
	if !r.valid() {
		return ErrBadAdmin
	}
	b, _ := json.Marshal(r)
	dirfd, err := s.Chain.Open()
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	return s.put(dirfd, RecordName, b)
}

// RemoveRecord removes last-pass (a missing one is not an error).
func (s *PassState) RemoveRecord() error { return s.remove(RecordName) }

func (s *PassState) remove(name string) error {
	dirfd, err := s.Chain.Open()
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	return s.del(dirfd, name)
}

// SetMarker sets pending-<n>.
func (s *PassState) SetMarker(n string) error {
	if !channel.ValidName(n) {
		return errors.New("not a pairing's name")
	}
	dirfd, err := s.Chain.Open()
	if err != nil {
		return err
	}
	defer unix.Close(dirfd)
	return s.put(dirfd, PendingPrefix+n, nil)
}

// ClearMarker removes pending-<n> (one that is not there is not an error).
func (s *PassState) ClearMarker(n string) error {
	if !channel.ValidName(n) {
		return errors.New("not a pairing's name")
	}
	return s.remove(PendingPrefix + n)
}

// HasMarker says pending-<n> is there, or that it can't be told: only
// "doesn't exist" (ENOENT) means no marker, and any other error, a folder
// that can't be walked or is missing included, counts as one (§11.4, "The
// pass's record and the pending marker"). It changes nothing.
func (s *PassState) HasMarker(n string) bool {
	if !channel.ValidName(n) {
		return true
	}
	dirfd, err := s.Chain.Open()
	if err != nil {
		return true
	}
	defer unix.Close(dirfd)
	var st unix.Stat_t
	err = unix.Fstatat(dirfd, PendingPrefix+n, &st, unix.AT_SYMLINK_NOFOLLOW)
	return !errors.Is(err, unix.ENOENT)
}

var markerRE = regexp.MustCompile(`^` + PendingPrefix + `(.+)$`)

// Markers lists the pairings that have a marker, by name.
func (s *PassState) Markers() ([]string, error) {
	dirfd, err := s.Chain.Open()
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)
	ents, err := readDirFD(dirfd)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if m := markerRE.FindStringSubmatch(e.Name()); m != nil && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, m[1])
		}
	}
	return out, nil
}
